(() => {
  "use strict";

  const el = {
    gatewayDot: document.getElementById("gateway-dot"),
    gatewayStatus: document.getElementById("gateway-status"),
    autoRefresh: document.getElementById("auto-refresh"),
    btnRefresh: document.getElementById("btn-refresh"),
    kpiTotal: document.getElementById("kpi-total"),
    kpiSources: document.getElementById("kpi-sources"),
    kpiAllow: document.getElementById("kpi-allow"),
    kpiDrop: document.getElementById("kpi-drop"),
    kpiBlockRate: document.getElementById("kpi-block-rate"),
    kpiZeroConnect: document.getElementById("kpi-zero-connect"),
    threatBars: document.getElementById("threat-bars"),
    policyBadge: document.getElementById("policy-badge"),
    policyDetails: document.getElementById("policy-details"),
    taintChips: document.getElementById("taint-chips"),
    lastUpdated: document.getElementById("last-updated"),
    filterComponent: document.getElementById("filter-component"),
    filterVerdict: document.getElementById("filter-verdict"),
    filterSearch: document.getElementById("filter-search"),
    eventsBody: document.getElementById("events-body"),
    logPaths: document.getElementById("log-paths"),
  };

  let latestSnapshot = null;

  function formatTime(ms) {
    if (!ms || typeof ms !== "number") return "—";
    const d = new Date(ms);
    if (Number.isNaN(d.getTime())) return String(ms);
    return d.toLocaleTimeString([], {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  }

  function renderThreatBars(stats) {
    el.threatBars.replaceChildren();
    const cats = stats.by_category || {};
    const items = [
      { label: "Taint / Egress Policy (-32000)", count: cats.taint_policy || 0, cls: "taint" },
      { label: "Prompt Injection (-32007)", count: cats.prompt_injection || 0, cls: "injection" },
      { label: "DLP / Exfiltration (-32006)", count: cats.dlp_exfiltration || 0, cls: "dlp" },
      { label: "Auth MAC / Replay (-32001 / -32003)", count: (cats.auth_mac || 0) + (cats.replay || 0), cls: "crypto" },
      { label: "Otras políticas MSAC", count: cats.other || 0, cls: "" },
    ];
    const maxVal = Math.max(1, ...items.map((i) => i.count));

    for (const item of items) {
      const row = document.createElement("div");
      row.className = "bar-row";

      const meta = document.createElement("div");
      meta.className = "bar-meta";
      const lbl = document.createElement("span");
      lbl.textContent = item.label;
      const val = document.createElement("strong");
      val.className = "mono";
      val.textContent = String(item.count);
      meta.append(lbl, val);

      const track = document.createElement("div");
      track.className = "bar-track";
      const fill = document.createElement("div");
      fill.className = item.cls ? `bar-fill ${item.cls}` : "bar-fill";
      fill.style.width = `${Math.round((item.count / maxVal) * 100)}%`;
      track.appendChild(fill);

      row.append(meta, track);
      el.threatBars.appendChild(row);
    }
  }

  function renderPolicy(policy, taintTags) {
    el.policyDetails.replaceChildren();
    if (!policy) {
      el.policyBadge.textContent = "Sin archivo .conf";
      const item = document.createElement("div");
      item.className = "policy-item";
      const dt = document.createElement("dt");
      dt.textContent = "Estado";
      const dd = document.createElement("dd");
      dd.textContent = "No se especificó --policy";
      item.append(dt, dd);
      el.policyDetails.appendChild(item);
    } else {
      el.policyBadge.textContent = policy.loaded ? "Activa" : "Error";
      const entries = [
        ["Max Budget Cap", String(policy.max_budget_cap)],
        ["Max Autonomy Tier", `Tier ${policy.max_autonomy_tier}`],
        ["Max Deadline TTL", `${policy.max_deadline_ms} ms`],
        ["Sandbox Above Tier", `Tier ${policy.require_sandbox_above_tier}`],
        ["Deny Tainted Egress", policy.deny_external_egress_if_tainted ? "true" : "false"],
        ["Blacklist / Custom DLP", `${policy.blacklisted_skills} / ${policy.custom_dlp_patterns}`],
      ];
      for (const [k, v] of entries) {
        const box = document.createElement("div");
        box.className = "policy-item";
        const dt = document.createElement("dt");
        dt.textContent = k;
        const dd = document.createElement("dd");
        dd.textContent = v;
        box.append(dt, dd);
        el.policyDetails.appendChild(box);
      }
    }

    el.taintChips.replaceChildren();
    if (!taintTags || taintTags.length === 0) {
      const chip = document.createElement("span");
      chip.className = "chip chip-clean";
      chip.textContent = "Sin contaminación registrada";
      el.taintChips.appendChild(chip);
    } else {
      for (const tag of taintTags) {
        const chip = document.createElement("span");
        chip.className = "chip";
        chip.textContent = tag;
        el.taintChips.appendChild(chip);
      }
    }
  }

  function renderEvents(events) {
    el.eventsBody.replaceChildren();
    const compFilter = el.filterComponent.value;
    const verdictFilter = el.filterVerdict.value;
    const query = el.filterSearch.value.trim().toLowerCase();

    const filtered = (events || []).filter((ev) => {
      if (compFilter !== "all" && ev.component !== compFilter) return false;
      if (verdictFilter !== "all" && ev.verdict !== verdictFilter) return false;
      if (query) {
        const hay = `${ev.reason || ""} ${ev.performative || ""} ${ev.session_uuid || ""} ${ev.error_code || ""}`.toLowerCase();
        if (!hay.includes(query)) return false;
      }
      return true;
    });

    if (filtered.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 6;
      td.className = "empty-row";
      td.textContent = "No hay eventos que coincidan con el filtro actual.";
      tr.appendChild(td);
      el.eventsBody.appendChild(tr);
      return;
    }

    for (const ev of filtered) {
      const tr = document.createElement("tr");

      const tdTime = document.createElement("td");
      tdTime.className = "mono";
      tdTime.textContent = formatTime(ev.timestamp_ms);

      const tdComp = document.createElement("td");
      const compBadge = document.createElement("span");
      compBadge.className = "tag tag-comp";
      compBadge.textContent = ev.component || "unknown";
      tdComp.appendChild(compBadge);

      const tdVerdict = document.createElement("td");
      const verdictBadge = document.createElement("span");
      const isDrop = ev.verdict === "DROP";
      verdictBadge.className = isDrop ? "tag tag-drop" : "tag tag-allow";
      verdictBadge.textContent = ev.verdict || "—";
      tdVerdict.appendChild(verdictBadge);

      const tdPerf = document.createElement("td");
      tdPerf.className = "mono";
      const perfText = ev.performative || "I-PDU";
      const codeText = ev.error_code !== null && ev.error_code !== undefined ? ` (${ev.error_code})` : "";
      tdPerf.textContent = `${perfText}${codeText}`;

      const tdUuid = document.createElement("td");
      tdUuid.className = "mono";
      tdUuid.textContent = ev.session_uuid !== undefined ? String(ev.session_uuid) : "—";

      const tdReason = document.createElement("td");
      tdReason.textContent = ev.reason || "—";

      tr.append(tdTime, tdComp, tdVerdict, tdPerf, tdUuid, tdReason);
      el.eventsBody.appendChild(tr);
    }
  }

  function renderSnapshot(data) {
    latestSnapshot = data;

    const gw = data.gateway || {};
    el.gatewayDot.className = gw.reachable ? "dot up" : "dot down";
    el.gatewayStatus.textContent = gw.reachable
      ? `Gateway UP (${gw.addr} · ${gw.latency_ms} ms)`
      : `Gateway DOWN (${gw.addr || "no configurado"})`;

    const s = data.stats || {};
    const total = s.total || 0;
    const dropped = s.dropped || 0;
    const rate = total > 0 ? ((dropped / total) * 100).toFixed(1) : "0.0";

    el.kpiTotal.textContent = String(total);
    el.kpiSources.textContent = `Sidecar: ${s.sidecar_events || 0} · Gateway: ${s.gateway_events || 0}`;
    el.kpiAllow.textContent = String(s.allowed || 0);
    el.kpiDrop.textContent = String(dropped);
    el.kpiBlockRate.textContent = `Tasa de bloqueo: ${rate}%`;
    el.kpiZeroConnect.textContent = String(s.zero_connect_drops || 0);

    renderThreatBars(s);
    renderPolicy(data.policy, data.taint_tags_seen);
    renderEvents(data.events);

    el.lastUpdated.textContent = `Última lectura: ${new Date().toLocaleTimeString()}`;
    const paths = data.log_paths || {};
    el.logPaths.textContent = `Sidecar: ${paths.sidecar || "—"} | Gateway: ${paths.gateway || "—"}`;
  }

  async function fetchSnapshot() {
    try {
      const resp = await fetch("/api/snapshot", { cache: "no-store" });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const data = await resp.json();
      renderSnapshot(data);
    } catch (err) {
      el.gatewayDot.className = "dot down";
      el.gatewayStatus.textContent = `Error de conexión: ${err.message}`;
    }
  }

  el.btnRefresh.addEventListener("click", fetchSnapshot);
  el.filterComponent.addEventListener("change", () => latestSnapshot && renderEvents(latestSnapshot.events));
  el.filterVerdict.addEventListener("change", () => latestSnapshot && renderEvents(latestSnapshot.events));
  el.filterSearch.addEventListener("input", () => latestSnapshot && renderEvents(latestSnapshot.events));

  fetchSnapshot();
  window.setInterval(() => {
    if (el.autoRefresh.checked) {
      fetchSnapshot();
    }
  }, 2000);
})();
