//! RFC-ILP-2026: Daemon Web de Observabilidad de Capa 8 (`ilp_dashboard`)
//!
//! Binario autónomo e inmutable en Rust puro (`std`-only, cero dependencias externas)
//! con frontend HTML/CSS/JS embebido en tiempo de compilación (`include_str!`).
//! Opera estrictamente en modo **solo lectura** (Observability Plane) sobre los logs
//! forenses SIEM JSONL del Sidecar y del Gateway, sin afectar el Data Plane de Capa 8.

use ilp_core::governance::UserGovernancePolicy;
use std::collections::BTreeSet;
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const INDEX_HTML: &str = include_str!("../../assets/dashboard/index.html");
const STYLE_CSS: &str = include_str!("../../assets/dashboard/style.css");
const APP_JS: &str = include_str!("../../assets/dashboard/app.js");
const GUIDE_HTML: &str = include_str!("../../assets/guide/index.html");
const GUIDE_CSS: &str = include_str!("../../assets/guide/style.css");
const GUIDE_JS: &str = include_str!("../../assets/guide/app.js");

/// Cota máxima de lectura desde el final de cada archivo JSONL (512 KiB) para evitar OOM.
const MAX_LOG_READ_BYTES: u64 = 512 * 1024;
/// Cota máxima de lectura de cabecera HTTP entrante (4 KiB).
const MAX_HTTP_REQ_BYTES: usize = 4096;

static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
extern "C" {
    fn signal(sig: i32, handler: extern "C" fn(i32)) -> usize;
}

#[cfg(unix)]
extern "C" fn handle_posix_signal(_sig: i32) {
    SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
}

#[cfg(unix)]
fn install_signal_handlers() {
    unsafe {
        signal(2, handle_posix_signal); // SIGINT
        signal(15, handle_posix_signal); // SIGTERM
    }
}

#[cfg(not(unix))]
fn install_signal_handlers() {}

#[derive(Debug, Clone)]
struct DashboardConfig {
    listen_addr: SocketAddr,
    allow_non_loopback: bool,
    sidecar_log: Option<String>,
    gateway_log: Option<String>,
    policy_path: Option<String>,
    gateway_probe_addr: Option<SocketAddr>,
    max_events: usize,
    check_config_only: bool,
}

#[derive(Debug, Default)]
struct ThreatCategories {
    taint_policy: usize,
    prompt_injection: usize,
    dlp_exfiltration: usize,
    auth_mac: usize,
    replay: usize,
    other: usize,
}

#[derive(Debug)]
struct ParsedLogEntry {
    timestamp_ms: u64,
    raw_json: String,
    component: String,
    verdict: String,
    error_code: Option<i64>,
    reason: String,
}

fn print_help() {
    println!(
        "ilp_dashboard - Consola Web Inmutable de Observabilidad Capa 8 (RFC-ILP-2026)\n\n\
        Uso:\n  \
          ilp_dashboard [OPCIONES]\n\n\
        Opciones:\n  \
          --listen <IP:PUERTO>      Dirección HTTP de escucha (default: 127.0.0.1:9090)\n  \
          --sidecar-log <RUTA>      Ruta al archivo JSONL de auditoría del Sidecar\n  \
          --gateway-log <RUTA>      Ruta al archivo JSONL de auditoría del Gateway\n  \
          --policy <RUTA>           Ruta al archivo de política MSAC (.conf)\n  \
          --gateway <IP:PUERTO>     Dirección del Gateway para sonda de conectividad (default: 127.0.0.1:9002)\n  \
          --max-events <N>          Máximo de eventos recientes a mostrar (default: 200, rango: 1..2000)\n  \
          --allow-non-loopback      Permite enlazar a interfaces no-loopback (requiere confirmación explícita)\n  \
          --check-config            Valida configuración y política sin iniciar el servidor HTTP\n  \
          -h, --help                Muestra esta ayuda\n"
    );
}

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

/// Extrae un campo de tipo cadena (`"key":"value"`) de una línea JSONL sin dependencias externas.
fn extract_json_str(line: &str, key: &str) -> Option<String> {
    let needle = format!("\"{}\":", key);
    let start = line.find(&needle)? + needle.len();
    let rest = line[start..].trim_start();
    if !rest.starts_with('"') {
        return None;
    }
    let mut chars = rest[1..].chars();
    let mut result = String::new();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                if let Some(escaped) = chars.next() {
                    match escaped {
                        '"' => result.push('"'),
                        '\\' => result.push('\\'),
                        'n' => result.push('\n'),
                        'r' => result.push('\r'),
                        't' => result.push('\t'),
                        other => result.push(other),
                    }
                }
            }
            '"' => return Some(result),
            other => result.push(other),
        }
    }
    None
}

/// Extrae un campo entero con signo (`"key":123` o `"key":-32007`) de una línea JSONL.
fn extract_json_i64(line: &str, key: &str) -> Option<i64> {
    let needle = format!("\"{}\":", key);
    let start = line.find(&needle)? + needle.len();
    let rest = line[start..].trim_start();
    if rest.starts_with("null") {
        return None;
    }
    let end = rest
        .find(|c: char| !c.is_ascii_digit() && c != '-')
        .unwrap_or(rest.len());
    if end == 0 {
        return None;
    }
    rest[..end].parse::<i64>().ok()
}

/// Extrae un campo entero sin signo (`"key":1796245750238`) de una línea JSONL.
fn extract_json_u64(line: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{}\":", key);
    let start = line.find(&needle)? + needle.len();
    let rest = line[start..].trim_start();
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    if end == 0 {
        return None;
    }
    rest[..end].parse::<u64>().ok()
}

/// Lee de forma acotada (últimos `MAX_LOG_READ_BYTES`) un archivo JSONL evitando OOM.
fn read_bounded_jsonl(path: &str) -> Vec<ParsedLogEntry> {
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(_) => return Vec::new(),
    };

    let file_len = match file.metadata() {
        Ok(m) => m.len(),
        Err(_) => return Vec::new(),
    };

    let mut skipped_partial = false;
    if file_len > MAX_LOG_READ_BYTES
        && file
            .seek(SeekFrom::End(-(MAX_LOG_READ_BYTES as i64)))
            .is_ok()
    {
        skipped_partial = true;
    }

    let mut reader = BufReader::new(file);
    if skipped_partial {
        let mut discard = String::new();
        let _ = reader.read_line(&mut discard);
    }

    let mut entries = Vec::new();
    for line_res in reader.lines() {
        let line = match line_res {
            Ok(l) => l,
            Err(_) => continue,
        };
        let trimmed = line.trim();
        if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
            continue;
        }
        let timestamp_ms = extract_json_u64(trimmed, "timestamp_ms").unwrap_or(0);
        let component = extract_json_str(trimmed, "component").unwrap_or_else(|| "unknown".into());
        let verdict = extract_json_str(trimmed, "verdict").unwrap_or_else(|| "UNKNOWN".into());
        let error_code = extract_json_i64(trimmed, "error_code");
        let reason = extract_json_str(trimmed, "reason").unwrap_or_default();

        entries.push(ParsedLogEntry {
            timestamp_ms,
            raw_json: trimmed.to_string(),
            component,
            verdict,
            error_code,
            reason,
        });
    }

    entries
}

fn extract_taint_tags(reason: &str, out: &mut BTreeSet<String>) {
    const KNOWN_TAGS: [&str; 6] = [
        "MEDICAL_PII",
        "FINANCIAL_DATA",
        "BIOMETRIC_DATA",
        "CREDENTIALS",
        "GOVERNMENT_ID",
        "CONFIDENTIAL_IP",
    ];
    for tag in KNOWN_TAGS {
        if reason.contains(tag) {
            out.insert(tag.to_string());
        }
    }
}

fn probe_gateway(addr: Option<SocketAddr>) -> (String, bool, u128) {
    match addr {
        Some(target) => {
            let start = Instant::now();
            let reachable = TcpStream::connect_timeout(&target, Duration::from_millis(150)).is_ok();
            let latency_ms = start.elapsed().as_millis();
            (target.to_string(), reachable, latency_ms)
        }
        None => (String::new(), false, 0),
    }
}

fn build_snapshot_json(cfg: &DashboardConfig) -> String {
    let mut entries = Vec::new();
    if let Some(ref p) = cfg.sidecar_log {
        entries.extend(read_bounded_jsonl(p));
    }
    if let Some(ref p) = cfg.gateway_log {
        entries.extend(read_bounded_jsonl(p));
    }

    // Orden cronológico descendente (más reciente primero)
    entries.sort_by_key(|e| std::cmp::Reverse(e.timestamp_ms));

    let total = entries.len();
    let mut allowed = 0usize;
    let mut dropped = 0usize;
    let mut sidecar_events = 0usize;
    let mut gateway_events = 0usize;
    let mut zero_connect_drops = 0usize;
    let mut cats = ThreatCategories::default();
    let mut taint_tags = BTreeSet::new();

    for ev in &entries {
        if ev.component == "mcp_sidecar" {
            sidecar_events += 1;
        } else if ev.component == "mcp_gateway" {
            gateway_events += 1;
        }

        if ev.verdict == "ALLOW" {
            allowed += 1;
        } else if ev.verdict == "DROP" {
            dropped += 1;
            if ev.component == "mcp_sidecar" {
                zero_connect_drops += 1;
            }
            extract_taint_tags(&ev.reason, &mut taint_tags);

            match ev.error_code {
                Some(-32000) => cats.taint_policy += 1,
                Some(-32007) => cats.prompt_injection += 1,
                Some(-32006) => cats.dlp_exfiltration += 1,
                Some(-32001) => cats.auth_mac += 1,
                Some(-32003) => cats.replay += 1,
                _ => {
                    let lower = ev.reason.to_ascii_lowercase();
                    if lower.contains("replay") {
                        cats.replay += 1;
                    } else if lower.contains("mac") || lower.contains("psk") {
                        cats.auth_mac += 1;
                    } else if lower.contains("tinte") || lower.contains("taint") {
                        cats.taint_policy += 1;
                    } else {
                        cats.other += 1;
                    }
                }
            }
        }
    }

    let (gw_addr, gw_up, gw_latency) = probe_gateway(cfg.gateway_probe_addr);

    let policy_json = match cfg.policy_path {
        Some(ref path) => match std::fs::read_to_string(path) {
            Ok(content) => match UserGovernancePolicy::from_conf_str(&content) {
                Ok(p) => format!(
                    "{{\"loaded\":true,\"user_did\":\"{}\",\"max_budget_cap\":{},\"max_autonomy_tier\":{},\"max_deadline_ms\":{},\"require_sandbox_above_tier\":{},\"deny_external_egress_if_tainted\":{},\"blacklisted_skills\":{},\"custom_dlp_patterns\":{}}}",
                    json_escape(&p.user_did),
                    p.max_budget_cap,
                    p.max_autonomy_tier,
                    p.max_deadline_ms,
                    p.require_sandbox_above_tier,
                    p.deny_external_egress_if_tainted,
                    p.blacklisted_skills.len(),
                    p.custom_dlp_deny_patterns.len()
                ),
                Err(_) => "{\"loaded\":false}".to_string(),
            },
            Err(_) => "{\"loaded\":false}".to_string(),
        },
        None => "null".to_string(),
    };

    let taint_json: Vec<String> = taint_tags
        .iter()
        .map(|t| format!("\"{}\"", json_escape(t)))
        .collect();

    let events_json: Vec<&str> = entries
        .iter()
        .take(cfg.max_events)
        .map(|e| e.raw_json.as_str())
        .collect();

    let sidecar_path_json = cfg
        .sidecar_log
        .as_deref()
        .map(|p| format!("\"{}\"", json_escape(p)))
        .unwrap_or_else(|| "null".to_string());
    let gateway_path_json = cfg
        .gateway_log
        .as_deref()
        .map(|p| format!("\"{}\"", json_escape(p)))
        .unwrap_or_else(|| "null".to_string());

    format!(
        "{{\"gateway\":{{\"addr\":\"{}\",\"reachable\":{},\"latency_ms\":{}}},\"policy\":{},\"stats\":{{\"total\":{},\"allowed\":{},\"dropped\":{},\"sidecar_events\":{},\"gateway_events\":{},\"zero_connect_drops\":{},\"by_category\":{{\"taint_policy\":{},\"prompt_injection\":{},\"dlp_exfiltration\":{},\"auth_mac\":{},\"replay\":{},\"other\":{}}}}},\"taint_tags_seen\":[{}],\"log_paths\":{{\"sidecar\":{},\"gateway\":{}}},\"events\":[{}]}}",
        json_escape(&gw_addr),
        gw_up,
        gw_latency,
        policy_json,
        total,
        allowed,
        dropped,
        sidecar_events,
        gateway_events,
        zero_connect_drops,
        cats.taint_policy,
        cats.prompt_injection,
        cats.dlp_exfiltration,
        cats.auth_mac,
        cats.replay,
        cats.other,
        taint_json.join(","),
        sidecar_path_json,
        gateway_path_json,
        events_json.join(",")
    )
}

fn build_http_response(status: &str, content_type: &str, body: &[u8]) -> Vec<u8> {
    let header = format!(
        "HTTP/1.1 {}\r\n\
         Content-Type: {}\r\n\
         Content-Length: {}\r\n\
         Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\n\
         Referrer-Policy: no-referrer\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n\r\n",
        status,
        content_type,
        body.len()
    );
    let mut out = Vec::with_capacity(header.len() + body.len());
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(body);
    out
}

fn handle_http_client(mut stream: TcpStream, cfg: &DashboardConfig) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

    let mut buf = [0u8; MAX_HTTP_REQ_BYTES];
    let bytes_read = match stream.read(&mut buf) {
        Ok(0) | Err(_) => return,
        Ok(n) => n,
    };

    let req_text = String::from_utf8_lossy(&buf[..bytes_read]);
    let first_line = req_text.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_path = parts.next().unwrap_or("/");
    let path = raw_path.split('?').next().unwrap_or("/");

    let response = if method != "GET" && method != "HEAD" {
        build_http_response(
            "405 Method Not Allowed",
            "application/json; charset=utf-8",
            b"{\"error\":\"Only GET/HEAD allowed (read-only observability plane)\"}",
        )
    } else {
        match path {
            "/" | "/index.html" => {
                build_http_response("200 OK", "text/html; charset=utf-8", INDEX_HTML.as_bytes())
            }
            "/style.css" => {
                build_http_response("200 OK", "text/css; charset=utf-8", STYLE_CSS.as_bytes())
            }
            "/app.js" => build_http_response(
                "200 OK",
                "application/javascript; charset=utf-8",
                APP_JS.as_bytes(),
            ),
            "/guide" | "/guide/" | "/guide/index.html" => {
                build_http_response("200 OK", "text/html; charset=utf-8", GUIDE_HTML.as_bytes())
            }
            "/guide/style.css" => {
                build_http_response("200 OK", "text/css; charset=utf-8", GUIDE_CSS.as_bytes())
            }
            "/guide/app.js" => build_http_response(
                "200 OK",
                "application/javascript; charset=utf-8",
                GUIDE_JS.as_bytes(),
            ),
            "/api/snapshot" => {
                let json = build_snapshot_json(cfg);
                build_http_response("200 OK", "application/json; charset=utf-8", json.as_bytes())
            }
            "/healthz" => build_http_response(
                "200 OK",
                "application/json; charset=utf-8",
                b"{\"status\":\"ok\",\"component\":\"ilp_dashboard\"}",
            ),
            _ => build_http_response(
                "404 Not Found",
                "application/json; charset=utf-8",
                b"{\"error\":\"Not found\"}",
            ),
        }
    };

    let _ = stream.write_all(&response);
    let _ = stream.flush();
}

fn parse_args() -> DashboardConfig {
    let args: Vec<String> = std::env::args().collect();
    let mut listen_str = "127.0.0.1:9090".to_string();
    let mut allow_non_loopback = false;
    let mut sidecar_log: Option<String> = None;
    let mut gateway_log: Option<String> = None;
    let mut policy_path: Option<String> = None;
    let mut gateway_str = "127.0.0.1:9002".to_string();
    let mut max_events = 200usize;
    let mut check_config_only = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_help();
                std::process::exit(0);
            }
            "--check-config" => {
                check_config_only = true;
                i += 1;
            }
            "--allow-non-loopback" => {
                allow_non_loopback = true;
                i += 1;
            }
            "--listen" => {
                if i + 1 < args.len() {
                    listen_str = args[i + 1].clone();
                    i += 2;
                } else {
                    eprintln!("Error: --listen requiere un valor <IP:PUERTO>");
                    std::process::exit(1);
                }
            }
            opt if opt.starts_with("--listen=") => {
                listen_str = opt.trim_start_matches("--listen=").to_string();
                i += 1;
            }
            "--sidecar-log" => {
                if i + 1 < args.len() {
                    sidecar_log = Some(args[i + 1].clone());
                    i += 2;
                } else {
                    eprintln!("Error: --sidecar-log requiere una ruta de archivo");
                    std::process::exit(1);
                }
            }
            opt if opt.starts_with("--sidecar-log=") => {
                sidecar_log = Some(opt.trim_start_matches("--sidecar-log=").to_string());
                i += 1;
            }
            "--gateway-log" => {
                if i + 1 < args.len() {
                    gateway_log = Some(args[i + 1].clone());
                    i += 2;
                } else {
                    eprintln!("Error: --gateway-log requiere una ruta de archivo");
                    std::process::exit(1);
                }
            }
            opt if opt.starts_with("--gateway-log=") => {
                gateway_log = Some(opt.trim_start_matches("--gateway-log=").to_string());
                i += 1;
            }
            "--policy" => {
                if i + 1 < args.len() {
                    policy_path = Some(args[i + 1].clone());
                    i += 2;
                } else {
                    eprintln!("Error: --policy requiere una ruta de archivo .conf");
                    std::process::exit(1);
                }
            }
            opt if opt.starts_with("--policy=") => {
                policy_path = Some(opt.trim_start_matches("--policy=").to_string());
                i += 1;
            }
            "--gateway" => {
                if i + 1 < args.len() {
                    gateway_str = args[i + 1].clone();
                    i += 2;
                } else {
                    eprintln!("Error: --gateway requiere un valor <IP:PUERTO>");
                    std::process::exit(1);
                }
            }
            opt if opt.starts_with("--gateway=") => {
                gateway_str = opt.trim_start_matches("--gateway=").to_string();
                i += 1;
            }
            "--max-events" => {
                if i + 1 < args.len() {
                    max_events = args[i + 1].parse::<usize>().unwrap_or_else(|_| {
                        eprintln!("Error: --max-events debe ser un entero positivo");
                        std::process::exit(1);
                    });
                    i += 2;
                } else {
                    eprintln!("Error: --max-events requiere un entero");
                    std::process::exit(1);
                }
            }
            opt if opt.starts_with("--max-events=") => {
                max_events = opt
                    .trim_start_matches("--max-events=")
                    .parse::<usize>()
                    .unwrap_or_else(|_| {
                        eprintln!("Error: --max-events debe ser un entero positivo");
                        std::process::exit(1);
                    });
                i += 1;
            }
            unknown => {
                eprintln!("Error: argumento desconocido '{}'. Usa --help.", unknown);
                std::process::exit(1);
            }
        }
    }

    if !(1..=2000).contains(&max_events) {
        eprintln!("Error: --max-events debe estar entre 1 y 2000");
        std::process::exit(1);
    }

    let listen_addr: SocketAddr = listen_str.parse().unwrap_or_else(|e| {
        eprintln!("Error: dirección --listen inválida '{}': {}", listen_str, e);
        std::process::exit(1);
    });

    if !listen_addr.ip().is_loopback() && !allow_non_loopback {
        eprintln!(
            "Error de seguridad: el enlace del dashboard a una interfaz no-loopback ({}) requiere --allow-non-loopback explícito.",
            listen_addr
        );
        std::process::exit(1);
    }

    let gateway_probe_addr = gateway_str.parse::<SocketAddr>().ok();

    if policy_path.is_none() && Path::new("policies/default_msac.conf").exists() {
        policy_path = Some("policies/default_msac.conf".to_string());
    }

    if let Some(ref p) = policy_path {
        let content = std::fs::read_to_string(p).unwrap_or_else(|e| {
            eprintln!(
                "Error: no se pudo leer el archivo de política '{}': {}",
                p, e
            );
            std::process::exit(1);
        });
        if let Err(e) = UserGovernancePolicy::from_conf_str(&content) {
            eprintln!("Error: política MSAC inválida en '{}': {}", p, e);
            std::process::exit(1);
        }
    }

    DashboardConfig {
        listen_addr,
        allow_non_loopback,
        sidecar_log,
        gateway_log,
        policy_path,
        gateway_probe_addr,
        max_events,
        check_config_only,
    }
}

fn main() {
    let cfg = parse_args();

    if cfg.check_config_only {
        println!("✓ Configuración válida para ilp_dashboard:");
        println!("  - Listen:       {}", cfg.listen_addr);
        println!("  - Non-Loopback: {}", cfg.allow_non_loopback);
        println!("  - Sidecar Log:  {:?}", cfg.sidecar_log);
        println!("  - Gateway Log:  {:?}", cfg.gateway_log);
        println!("  - Policy:       {:?}", cfg.policy_path);
        println!("  - Max Events:   {}", cfg.max_events);
        std::process::exit(0);
    }

    install_signal_handlers();

    let listener = TcpListener::bind(cfg.listen_addr).unwrap_or_else(|e| {
        eprintln!(
            "[ERROR] No se pudo enlazar ilp_dashboard en {}: {}",
            cfg.listen_addr, e
        );
        std::process::exit(1);
    });
    let _ = listener.set_nonblocking(true);

    println!("╔══════════════════════════════════════════════════════════════════════════════╗");
    println!("║   ILP OBSERVABILITY DASHBOARD - CAPA 8 (RFC-ILP-2026)                        ║");
    println!("╚══════════════════════════════════════════════════════════════════════════════╝");
    println!("• URL Local:       http://{}", cfg.listen_addr);
    println!(
        "• Sidecar JSONL:   {}",
        cfg.sidecar_log.as_deref().unwrap_or("(no configurado)")
    );
    println!(
        "• Gateway JSONL:   {}",
        cfg.gateway_log.as_deref().unwrap_or("(no configurado)")
    );
    println!(
        "• Política MSAC:   {}",
        cfg.policy_path.as_deref().unwrap_or("(no configurada)")
    );
    println!("• Modo:            Solo Lectura (Rust std-only inmutable)");
    println!("Presiona Ctrl+C o envía SIGTERM para detener el servidor.");

    while !SHUTDOWN_REQUESTED.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _peer)) => {
                handle_http_client(stream, &cfg);
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => {
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }

    println!("\n[INFO] Señal de terminación recibida en ilp_dashboard. Apagado limpio.");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dashboard_json_field_extractors() {
        let line = r#"{"timestamp_ms":1796487269603,"component":"mcp_sidecar","session_uuid":12224744043546492129,"verdict":"DROP","error_code":-32006,"reason":"Detectada \"tarjeta\" ****0366"}"#;
        assert_eq!(extract_json_u64(line, "timestamp_ms"), Some(1796487269603));
        assert_eq!(
            extract_json_str(line, "component").as_deref(),
            Some("mcp_sidecar")
        );
        assert_eq!(extract_json_str(line, "verdict").as_deref(), Some("DROP"));
        assert_eq!(extract_json_i64(line, "error_code"), Some(-32006));
        assert_eq!(
            extract_json_str(line, "reason").as_deref(),
            Some("Detectada \"tarjeta\" ****0366")
        );
    }

    #[test]
    fn test_dashboard_snapshot_aggregation_and_taint_detection() {
        let tmp_path =
            std::env::temp_dir().join(format!("ilp_dash_test_{}.jsonl", std::process::id()));
        let sample = concat!(
            "{\"timestamp_ms\":1000,\"component\":\"mcp_sidecar\",\"session_uuid\":1,\"verdict\":\"ALLOW\",\"error_code\":null,\"reason\":\"OK\"}\n",
            "{\"timestamp_ms\":2000,\"component\":\"mcp_sidecar\",\"session_uuid\":2,\"verdict\":\"DROP\",\"error_code\":-32007,\"reason\":\"Prompt Injection\"}\n",
            "{\"timestamp_ms\":3000,\"component\":\"mcp_sidecar\",\"session_uuid\":3,\"verdict\":\"DROP\",\"error_code\":-32000,\"reason\":\"tinte [MEDICAL_PII|GOVERNMENT_ID]\"}\n"
        );
        std::fs::write(&tmp_path, sample).expect("Write temp jsonl");

        let cfg = DashboardConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            allow_non_loopback: false,
            sidecar_log: Some(tmp_path.to_string_lossy().into_owned()),
            gateway_log: None,
            policy_path: None,
            gateway_probe_addr: None,
            max_events: 50,
            check_config_only: false,
        };

        let json = build_snapshot_json(&cfg);
        let _ = std::fs::remove_file(&tmp_path);

        assert!(json.contains("\"total\":3"));
        assert!(json.contains("\"allowed\":1"));
        assert!(json.contains("\"dropped\":2"));
        assert!(json.contains("\"zero_connect_drops\":2"));
        assert!(json.contains("\"prompt_injection\":1"));
        assert!(json.contains("\"taint_policy\":1"));
        assert!(json.contains("\"MEDICAL_PII\""));
        assert!(json.contains("\"GOVERNMENT_ID\""));
    }

    #[test]
    fn test_dashboard_http_response_security_headers() {
        let resp = build_http_response("200 OK", "text/html; charset=utf-8", b"<h1>ok</h1>");
        let text = String::from_utf8(resp).expect("UTF-8 HTTP response");
        assert!(text.contains("Content-Security-Policy: default-src 'self'"));
        assert!(text.contains("X-Content-Type-Options: nosniff"));
        assert!(text.contains("X-Frame-Options: DENY"));
        assert!(text.contains("Cache-Control: no-store"));
    }
}
