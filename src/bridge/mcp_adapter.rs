//! RFC-ILP-2026: Model Context Protocol (MCP / JSON-RPC) Bridge Adapter
//!
//! Este módulo permite la interoperabilidad transparente entre el protocolo binario de
//! Capa 8 (`ilp-core`) y el estándar de la industria **Model Context Protocol (MCP)** de Anthropic,
//! encapsulando tramas JSON-RPC dentro de paquetes binarios `IpduPacket` protegidos por el MSAC.

use crate::ipdu::header::IpduError;
use core::fmt;

#[cfg(feature = "mcp")]
use crate::governance::firewall::{CognitiveFirewall, FilterDecision};
#[cfg(feature = "mcp")]
use crate::governance::taint::ProcessTaintContext;
#[cfg(feature = "mcp")]
use crate::ipdu::flags::CognitivePolicyFlags;
#[cfg(feature = "mcp")]
use crate::ipdu::header::IpduHeader;
#[cfg(feature = "mcp")]
use crate::ipdu::packet::IpduPacket;
#[cfg(feature = "mcp")]
use crate::ipdu::performatives::Performative;
#[cfg(feature = "mcp")]
use serde::{Deserialize, Serialize};
#[cfg(feature = "mcp")]
use std::collections::HashMap;
#[cfg(feature = "mcp")]
use std::sync::{Arc, Mutex};
#[cfg(feature = "mcp")]
use std::time::{Duration, Instant};

/// Constante FNV-1a 64-bit Offset Basis.
const FNV_OFFSET_BASIS_64: u64 = 0xcbf29ce484222325;
/// Constante FNV-1a 64-bit Prime.
const FNV_PRIME_64: u64 = 0x100000001b3;

/// Calcula el hash FNV-1a de 64 bits de forma determinista y sin asignación en memoria heap.
///
/// **Nota de seguridad:** FNV-1a se utiliza estrictamente para derivar `skill_namespace_hash`
/// como identificador de enrutamiento y despacho rápido en $O(1)$ sin asignación en el heap.
/// NO es una función criptográfica ni sustituye las firmas de usuario (`user_rule_sig_hash`).
#[inline]
pub fn fnv1a_64(data: &[u8]) -> u64 {
    let mut hash = FNV_OFFSET_BASIS_64;
    for &byte in data {
        hash ^= byte as u64;
        hash = hash.wrapping_mul(FNV_PRIME_64);
    }
    hash
}

/// Errores específicos del adaptador puente MCP (JSON-RPC).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum McpBridgeError {
    /// Método JSON-RPC no soportado por el puente MCP.
    UnsupportedMethod(String),
    /// Error en la estructura o serialización JSON-RPC.
    InvalidJsonRpc(String),
    /// Error a nivel del protocolo binario I-PDU.
    Protocol(IpduError),
    /// El UUID de sesión de la respuesta no coincide con el registrado o la sesión no existe.
    UnmatchedResponseUuid,
    /// La tabla de correlación ha alcanzado su capacidad máxima permitida.
    CapacityExceeded,
    /// Identificador de petición duplicado ya en vuelo para la misma conexión.
    DuplicateInFlightRequestId,
    /// La sesión agéntica ha expirado (TTL superado).
    SessionExpired,
    /// Fallo de autenticación MAC en trama I-PDU.
    AuthFailed(String),
}

impl From<IpduError> for McpBridgeError {
    fn from(err: IpduError) -> Self {
        Self::Protocol(err)
    }
}

impl fmt::Display for McpBridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedMethod(m) => write!(f, "Método MCP no soportado: {}", m),
            Self::InvalidJsonRpc(msg) => write!(f, "JSON-RPC inválido: {}", msg),
            Self::Protocol(e) => write!(f, "Error de protocolo I-PDU: {}", e),
            Self::UnmatchedResponseUuid => {
                write!(f, "UUID de sesión no coincide con la petición registrada")
            }
            Self::CapacityExceeded => {
                write!(f, "Capacidad máxima de correlación de sesiones excedida")
            }
            Self::DuplicateInFlightRequestId => {
                write!(
                    f,
                    "Identificador de petición ya se encuentra activo en vuelo"
                )
            }
            Self::SessionExpired => {
                write!(f, "La sesión agéntica ha expirado (TTL superado)")
            }
            Self::AuthFailed(msg) => {
                write!(f, "Fallo de autenticación MAC en trama: {}", msg)
            }
        }
    }
}

impl std::error::Error for McpBridgeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Protocol(e) => Some(e),
            _ => None,
        }
    }
}

#[cfg(feature = "mcp")]
fn default_jsonrpc_version() -> String {
    "2.0".to_string()
}

#[cfg(feature = "mcp")]
/// Estructura estándar de una llamada o notificación RPC del Model Context Protocol (JSON-RPC 2.0).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpRpcRequest {
    #[serde(default = "default_jsonrpc_version")]
    pub jsonrpc: String,
    #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
    pub id: serde_json::Value,
    pub method: String,
    #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
    pub params: serde_json::Value,
}

#[cfg(feature = "mcp")]
/// Estructura estándar de respuesta RPC del Model Context Protocol (JSON-RPC 2.0).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpRpcResponse {
    pub jsonrpc: String,
    pub id: serde_json::Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<serde_json::Value>,
}

#[cfg(feature = "mcp")]
impl McpRpcRequest {
    /// Construye una nueva solicitud JSON-RPC para MCP.
    pub fn new_tool_call(
        id: impl Into<serde_json::Value>,
        tool_name: &str,
        arguments: serde_json::Value,
    ) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id: id.into(),
            method: "tools/call".to_string(),
            params: serde_json::json!({
                "name": tool_name,
                "arguments": arguments,
            }),
        }
    }

    /// Indica si el mensaje JSON-RPC 2.0 es una notificación (sin campo `id`).
    #[inline]
    pub fn is_notification(&self) -> bool {
        self.id.is_null()
    }

    /// Retorna el nombre de la herramienta o identificador de recurso si la solicitud lo expone.
    pub fn tool_name(&self) -> Option<&str> {
        match self.method.as_str() {
            "tools/call" => self.params.get("name").and_then(|v| v.as_str()),
            "resources/read" => self.params.get("uri").and_then(|v| v.as_str()),
            "prompts/get" => self.params.get("name").and_then(|v| v.as_str()),
            _ => None,
        }
    }
}

#[cfg(feature = "mcp")]
/// Capacidad máxima acotada para la tabla de correlación de sesiones concurrentes.
pub const MAX_PENDING_SESSIONS: usize = 1024;

#[cfg(feature = "mcp")]
/// Sesión agéntica pendiente de resolución con marcas temporales para expiración.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingSession {
    pub session_uuid: u64,
    pub created_at: Instant,
    pub expires_at: Instant,
}

#[cfg(feature = "mcp")]
/// Tabla de correlación de sesiones en memoria con ámbito de cliente `(client_conn_id, request_id)` y TTL.
///
/// **Invariante de seguridad:** Aísla las sesiones por conexión de cliente impidiendo colisiones entre clientes
/// concurrentes que emitan el mismo `id` JSON-RPC (ej. `id: 1`). Consume y valida atómicamente el `session_uuid`.
#[derive(Debug, Clone)]
pub struct McpSessionCorrelationTable {
    sessions: Arc<Mutex<HashMap<(u64, String), PendingSession>>>,
}

#[cfg(feature = "mcp")]
impl Default for McpSessionCorrelationTable {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "mcp")]
impl McpSessionCorrelationTable {
    /// Crea una nueva tabla de correlación de sesiones.
    pub fn new() -> Self {
        Self {
            sessions: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Retorna la cantidad de sesiones pendientes activas.
    pub fn len(&self) -> usize {
        self.sessions.lock().unwrap().len()
    }

    /// Indica si la tabla de correlación está vacía.
    pub fn is_empty(&self) -> bool {
        self.sessions.lock().unwrap().is_empty()
    }

    /// Limpia las sesiones expiradas cuyo tiempo de creación supera el TTL dado.
    pub fn purge_expired(&self, ttl: Duration) {
        let now = Instant::now();
        let mut map = self.sessions.lock().unwrap();
        map.retain(|_, session| now.duration_since(session.created_at) <= ttl);
    }

    /// Registra una nueva sesión pendiente asociada al cliente y su ID JSON-RPC.
    /// Ejecuta `purge_expired` antes de insertar y rechaza si se supera `MAX_PENDING_SESSIONS`
    /// o si ya existe una petición idéntica activa en vuelo.
    ///
    /// Genera un `session_uuid` criptográfico mediante CSPRNG (entropía del SO + SipHash24),
    /// garantizando que el reinicio de sidecars o sidecars concurrentes no colisionen.
    pub fn register_session(
        &self,
        client_conn_id: u64,
        jsonrpc_id: &serde_json::Value,
        ttl: Duration,
    ) -> Result<u64, McpBridgeError> {
        self.purge_expired(ttl);

        let key_str = match jsonrpc_id {
            serde_json::Value::String(s) => s.clone(),
            _ => jsonrpc_id.to_string(),
        };
        let key = (client_conn_id, key_str);

        let now = Instant::now();
        let mut map = self.sessions.lock().unwrap();
        if let Some(existing) = map.get(&key) {
            if now <= existing.expires_at {
                return Err(McpBridgeError::DuplicateInFlightRequestId);
            }
        }

        if map.len() >= MAX_PENDING_SESSIONS && !map.contains_key(&key) {
            return Err(McpBridgeError::CapacityExceeded);
        }

        let mut session_uuid = crate::ipdu::auth::generate_cryptographic_session_uuid()?;
        while map.values().any(|s| s.session_uuid == session_uuid) {
            session_uuid = crate::ipdu::auth::generate_cryptographic_session_uuid()?;
        }

        map.insert(
            key,
            PendingSession {
                session_uuid,
                created_at: now,
                expires_at: now + ttl,
            },
        );
        Ok(session_uuid)
    }

    /// Resuelve y retira (consume) la sesión registrada, validando estrictamente que el
    /// UUID recibido en la cabecera I-PDU entrante coincida con el registrado y que no haya expirado.
    pub fn resolve_session(
        &self,
        client_conn_id: u64,
        jsonrpc_id: &serde_json::Value,
        incoming_session_uuid: u64,
    ) -> Result<u64, McpBridgeError> {
        let key_str = match jsonrpc_id {
            serde_json::Value::String(s) => s.clone(),
            _ => jsonrpc_id.to_string(),
        };
        let key = (client_conn_id, key_str);

        let now = Instant::now();
        let mut map = self.sessions.lock().unwrap();
        match map.get(&key) {
            Some(pending) if pending.session_uuid == incoming_session_uuid => {
                let is_expired = now > pending.expires_at;
                map.remove(&key);
                if is_expired {
                    Err(McpBridgeError::SessionExpired)
                } else {
                    Ok(incoming_session_uuid)
                }
            }
            Some(_) => Err(McpBridgeError::UnmatchedResponseUuid),
            None => Err(McpBridgeError::UnmatchedResponseUuid),
        }
    }
}

/// Adaptador puente (Bridge) para traducción bidireccional entre MCP JSON-RPC e I-PDU de Capa 8.
pub struct McpBridge;

impl McpBridge {
    /// Deriva el `skill_namespace_hash` determinista a partir del método o nombre de herramienta.
    pub fn derive_skill_hash(method: &str, tool_name: Option<&str>) -> u64 {
        if let Some(tool) = tool_name {
            let combined = format!("{}:{}", method, tool);
            fnv1a_64(combined.as_bytes())
        } else {
            fnv1a_64(method.as_bytes())
        }
    }

    #[cfg(feature = "mcp")]
    /// Deriva determinísticamente el `session_uuid` a partir del identificador `id` de JSON-RPC.
    pub fn derive_session_uuid(id: &serde_json::Value) -> u64 {
        match id {
            serde_json::Value::String(s) => fnv1a_64(s.as_bytes()),
            serde_json::Value::Number(n) => fnv1a_64(n.to_string().as_bytes()),
            _ => fnv1a_64(id.to_string().as_bytes()),
        }
    }

    #[cfg(feature = "mcp")]
    /// Encapsula una petición MCP JSON-RPC con un `session_uuid` explícito (procedente de tabla de correlación).
    pub fn encapsulate_request_with_session(
        req: &McpRpcRequest,
        session_uuid: u64,
        budget_cap: u32,
        deadline_ttl_ms: u32,
    ) -> Result<IpduPacket, McpBridgeError> {
        let performative = match req.method.as_str() {
            "tools/call" | "resources/read" | "prompts/get" => Performative::ProposeIntent,
            "initialize"
            | "notifications/initialized"
            | "notifications/progress"
            | "notifications/roots/list_changed"
            | "ping"
            | "tools/list"
            | "prompts/list"
            | "resources/list"
            | "resources/templates/list" => Performative::DiscoverSkill,
            _ => return Err(McpBridgeError::UnsupportedMethod(req.method.clone())),
        };

        let tool_name = req.tool_name();
        let skill_hash = Self::derive_skill_hash(&req.method, tool_name);

        let header = IpduHeader::new(
            performative,
            1, // Tier 1: Ejecución de herramienta estándar
            CognitivePolicyFlags::REQUIRE_SANDBOXED_INFERENCE,
            skill_hash,
            session_uuid,
            budget_cap,
            deadline_ttl_ms,
            0,
        )?;

        let payload_bytes = serde_json::to_vec(req).map_err(|e| {
            McpBridgeError::InvalidJsonRpc(format!("Error de serialización JSON-RPC: {}", e))
        })?;

        Ok(IpduPacket::try_new(header, payload_bytes)?)
    }

    #[cfg(feature = "mcp")]
    /// Encapsula una petición MCP JSON-RPC dentro de un paquete canónico `IpduPacket`.
    pub fn encapsulate_request(
        req: &McpRpcRequest,
        budget_cap: u32,
        deadline_ttl_ms: u32,
    ) -> Result<IpduPacket, McpBridgeError> {
        let session_uuid = Self::derive_session_uuid(&req.id);
        Self::encapsulate_request_with_session(req, session_uuid, budget_cap, deadline_ttl_ms)
    }

    #[cfg(feature = "mcp")]
    /// Desencapsula una petición MCP JSON-RPC desde un paquete `IpduPacket`.
    pub fn decapsulate_request(packet: &IpduPacket) -> Result<McpRpcRequest, McpBridgeError> {
        let req: McpRpcRequest = serde_json::from_slice(packet.payload()).map_err(|e| {
            McpBridgeError::InvalidJsonRpc(format!("Error al deserializar JSON-RPC: {}", e))
        })?;
        Ok(req)
    }

    #[cfg(feature = "mcp")]
    /// Desencapsula una petición MCP JSON-RPC desde un paquete `IpduPacket` (alias funcional de decapsulate_request).
    #[inline]
    pub fn unwrap_packet(packet: &IpduPacket) -> Result<McpRpcRequest, McpBridgeError> {
        Self::decapsulate_request(packet)
    }

    #[cfg(feature = "mcp")]
    /// Encapsula una respuesta MCP JSON-RPC dentro de un paquete `IpduPacket` con un `session_uuid` validado.
    ///
    /// Mapeo de campos:
    /// - `result != null` -> `Performative::AttestResult`
    /// - `error != null` -> `Performative::RejectPolicy`
    /// - ningún campo -> `Err(McpBridgeError::InvalidJsonRpc)`
    pub fn encapsulate_response(
        resp: &McpRpcResponse,
        skill_hash: u64,
        session_uuid: u64,
        budget_spent: u32,
    ) -> Result<IpduPacket, McpBridgeError> {
        let performative = if resp.error.is_some() {
            Performative::RejectPolicy
        } else if resp.result.is_some() {
            Performative::AttestResult
        } else {
            return Err(McpBridgeError::InvalidJsonRpc(
                "La respuesta JSON-RPC debe contener 'result' o 'error'".to_string(),
            ));
        };

        let header = IpduHeader::new(
            performative,
            1,
            CognitivePolicyFlags::EMPTY,
            skill_hash,
            session_uuid,
            budget_spent,
            5_000,
            0,
        )?;

        let payload_bytes = serde_json::to_vec(resp).map_err(|e| {
            McpBridgeError::InvalidJsonRpc(format!("Error de serialización JSON-RPC: {}", e))
        })?;

        Ok(IpduPacket::try_new(header, payload_bytes)?)
    }

    #[cfg(feature = "mcp")]
    /// Desencapsula una respuesta MCP JSON-RPC desde un paquete `IpduPacket`.
    pub fn decapsulate_response(packet: &IpduPacket) -> Result<McpRpcResponse, McpBridgeError> {
        let resp: McpRpcResponse = serde_json::from_slice(packet.payload()).map_err(|e| {
            McpBridgeError::InvalidJsonRpc(format!(
                "Error al deserializar respuesta JSON-RPC: {}",
                e
            ))
        })?;
        Ok(resp)
    }

    #[cfg(feature = "mcp")]
    /// Encapsula la petición MCP e invoca la auditoría obligatoria en el Firewall Cognitivo (MSAC).
    /// Si el firewall emite `Drop`, el llamador recibe el paquete con la decisión forense sin salir a la red.
    pub fn inspect_and_wrap(
        firewall: &mut CognitiveFirewall,
        taint_context: &ProcessTaintContext,
        req: &McpRpcRequest,
        budget_cap: u32,
        deadline_ttl_ms: u32,
    ) -> Result<(IpduPacket, FilterDecision), McpBridgeError> {
        let packet = Self::encapsulate_request(req, budget_cap, deadline_ttl_ms)?;
        let decision = firewall.inspect_egress(taint_context, &packet);
        Ok((packet, decision))
    }
}
