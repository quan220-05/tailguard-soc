let selectedTicketId = null;
let refreshTimer = null;

const el = (id) => document.getElementById(id);

function escapeHtml(str) {
  return String(str ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function formatLocalTime(isoStr) {
  if (!isoStr) return "-";
  const d = new Date(isoStr);
  if (Number.isNaN(d.getTime())) return isoStr;
  return d.toLocaleString("vi-VN", { hour12: false });
}

function getApiKey() {
  return localStorage.getItem("tailguard_api_key") || "";
}

function promptApiKey() {
  const current = getApiKey();
  const next = window.prompt(
    "Nhập X-SOC-API-Key (mặc định demo trong .env: tailguard-demo-2026):",
    current || "tailguard-demo-2026"
  );
  if (next !== null) {
    localStorage.setItem("tailguard_api_key", next.trim());
  }
}

async function ensureApiKey() {
  let apiKey = getApiKey();
  if (!apiKey) {
    promptApiKey();
    apiKey = getApiKey();
  }
  return apiKey;
}

async function fetchStats() {
  const res = await fetch("/api/v1/stats");
  if (!res.ok) return;
  const s = await res.json();
  el("kpi-open").textContent = s.total_open;
  el("kpi-high").textContent = s.high_open;
  el("kpi-medium").textContent = s.medium_open;
  el("kpi-low").textContent = s.low_open;
  el("kpi-ai").textContent = `${s.pending_ai} / ${s.triaged_ai}`;

  const pills = el("node-pills");
  pills.innerHTML = (s.nodes || [])
    .map((n) => {
      const dotClass = n.online ? "dot-on" : "dot-off";
      const ipText = n.tailscale_ip ? ` (${escapeHtml(n.tailscale_ip)})` : "";
      return `<span class="node-pill" title="Last seen: ${escapeHtml(n.last_seen_at)}">
        <span class="dot ${dotClass}"></span>
        ${escapeHtml(n.node_id)}${ipText}
      </span>`;
    })
    .join("");
}

async function fetchTickets() {
  const params = new URLSearchParams();
  const sev = el("filter-severity").value;
  const st = el("filter-status").value;
  const ai = el("filter-ai").value;
  const q = el("search-input").value.trim();
  if (sev) params.set("severity", sev);
  if (st) params.set("status", st);
  if (ai) params.set("ai_status", ai);
  if (q) params.set("q", q);

  const res = await fetch(`/api/v1/tickets?${params.toString()}`);
  if (!res.ok) return;
  const tickets = await res.json();
  el("ticket-count-label").textContent = `${tickets.length} tickets`;

  const tbody = el("ticket-tbody");
  if (!tickets.length) {
    tbody.innerHTML = `<tr><td colspan="7" class="empty-row">Chưa có Ticket nào.</td></tr>`;
    return;
  }

  tbody.innerHTML = tickets
    .map((t) => {
      const cls = t.id === selectedTicketId ? "selected" : "";
      return `<tr class="${cls}" data-id="${t.id}">
        <td>${escapeHtml(formatLocalTime(t.last_seen_at))}</td>
        <td><strong>${escapeHtml(t.ticket_uid)}</strong><br/><span class="muted">${escapeHtml(t.status)}</span></td>
        <td><span class="badge sev-${escapeHtml(t.severity)}">${escapeHtml(t.severity)}</span></td>
        <td>${escapeHtml(t.host)}<br/><span class="muted">${escapeHtml(t.os_type)}</span></td>
        <td>${escapeHtml(t.rule_title)}<br/><span class="muted">${escapeHtml(t.rule_id)} • ${escapeHtml(t.mitre_technique)}</span></td>
        <td>${t.event_count}</td>
        <td><span class="badge ai-${escapeHtml(t.ai_status)}">${escapeHtml(t.ai_status)}</span></td>
      </tr>`;
    })
    .join("");

  tbody.querySelectorAll("tr[data-id]").forEach((row) => {
    row.addEventListener("click", () => loadTicketDetail(Number(row.dataset.id)));
  });
}

async function loadTicketDetail(ticketId) {
  selectedTicketId = ticketId;
  const res = await fetch(`/api/v1/tickets/${ticketId}`);
  if (!res.ok) return;
  const t = await res.json();

  el("detail-placeholder").classList.add("hidden");
  el("detail-content").classList.remove("hidden");

  const sevEl = el("d-severity");
  sevEl.textContent = t.severity;
  sevEl.className = `badge sev-${t.severity}`;

  el("d-status").textContent = t.status;
  el("d-mitre").textContent = `${t.mitre_tactic} • ${t.mitre_technique}`;
  el("d-title").textContent = `${t.ticket_uid} — ${t.rule_title}`;
  el("d-meta").textContent =
    `Host: ${t.host} (${t.os_type}) | Rule: ${t.rule_id} | First: ${formatLocalTime(t.first_seen_at)} | Last: ${formatLocalTime(t.last_seen_at)} | Events: ${t.event_count}`;
  el("d-rule-desc").textContent = t.rule_description || "Cảnh báo từ luật cứng.";

  const aiMeta = el("d-ai-meta");
  const aiBody = el("d-ai-body");
  if (t.ai_status === "COMPLETED") {
    aiMeta.textContent = `${t.ai_model || "Gemma 4 12B"} • ${t.ai_latency_ms ?? 0} ms`;
    const actionsHtml = (t.ai_recommended_actions || [])
      .map((a) => `<li>${escapeHtml(a)}</li>`)
      .join("");
    aiBody.innerHTML = `
      <div class="ai-section"><strong>Tóm tắt sự cố</strong><p>${escapeHtml(t.ai_summary_vi)}</p></div>
      <div class="ai-section"><strong>Diễn giải chi tiết Raw Log</strong><p>${escapeHtml(t.ai_log_explanation_vi)}</p></div>
      <div class="ai-section"><strong>Đánh giá rủi ro &amp; Báo động giả</strong><p>${escapeHtml(t.ai_risk_assessment_vi)}</p></div>
      <div class="ai-section"><strong>Khuyến nghị xử lý</strong><ol class="ai-actions-list">${actionsHtml}</ol></div>
    `;
  } else if (t.ai_status === "FAILED") {
    aiMeta.textContent = "FAILED";
    aiBody.innerHTML = `<div class="ai-pending-banner">Phân tích AI gặp lỗi: ${escapeHtml(t.ai_error || "Unknown error")}. Bạn có thể bấm "Chạy lại AI".</div>`;
  } else {
    aiMeta.textContent = t.ai_status;
    aiBody.innerHTML = `<div class="ai-pending-banner">Đang chờ Main PC (Gemma 4 12B) kết nối qua Tailscale để tóm tắt và diễn giải raw log — Luật cứng đã tạo Ticket bảo vệ tức thì.</div>`;
  }

  const eventsEl = el("d-events");
  eventsEl.innerHTML = (t.events || [])
    .map(
      (ev, i) => `
      <div class="raw-event">
        <div class="raw-event-meta">[${i + 1}] ${escapeHtml(formatLocalTime(ev.event_timestamp))} | source=${escapeHtml(ev.source)} | type=${escapeHtml(ev.event_type)}</div>
        <pre>${escapeHtml(ev.raw_log)}</pre>
      </div>`
    )
    .join("");

  document.querySelectorAll("#ticket-tbody tr[data-id]").forEach((row) => {
    row.classList.toggle("selected", Number(row.dataset.id) === selectedTicketId);
  });
}

async function patchSelectedTicket(payload) {
  if (!selectedTicketId) return;
  const apiKey = await ensureApiKey();
  if (!apiKey) return;
  const res = await fetch(`/api/v1/tickets/${selectedTicketId}`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json", "X-SOC-API-Key": apiKey },
    body: JSON.stringify(payload),
  });
  if (res.status === 401) {
    window.alert("X-SOC-API-Key không đúng. Hãy nhập lại.");
    promptApiKey();
    return;
  }
  if (res.ok) await refreshAll();
}

async function triggerSimulation() {
  const apiKey = await ensureApiKey();
  if (!apiKey) return;
  const res = await fetch("/api/v1/demo/simulate", {
    method: "POST",
    headers: { "X-SOC-API-Key": apiKey },
  });
  if (res.status === 401) {
    window.alert("X-SOC-API-Key không đúng. Hãy nhập lại.");
    promptApiKey();
    return;
  }
  if (res.ok) await refreshAll();
}

async function refreshAll() {
  await Promise.all([fetchStats(), fetchTickets()]);
  if (selectedTicketId) {
    await loadTicketDetail(selectedTicketId);
  }
}

function setupAutoRefresh() {
  if (refreshTimer) clearInterval(refreshTimer);
  if (el("auto-refresh").checked) {
    refreshTimer = setInterval(refreshAll, 5000);
  }
}

el("btn-refresh").addEventListener("click", refreshAll);
el("btn-api-key").addEventListener("click", promptApiKey);
el("btn-simulate").addEventListener("click", triggerSimulation);
el("auto-refresh").addEventListener("change", setupAutoRefresh);
el("filter-severity").addEventListener("change", fetchTickets);
el("filter-status").addEventListener("change", fetchTickets);
el("filter-ai").addEventListener("change", fetchTickets);
el("search-input").addEventListener("input", () => {
  clearTimeout(window._searchDeb);
  window._searchDeb = setTimeout(fetchTickets, 250);
});
el("btn-resolve").addEventListener("click", () => patchSelectedTicket({ status: "RESOLVED" }));
el("btn-fp").addEventListener("click", () => patchSelectedTicket({ status: "FALSE_POSITIVE" }));
el("btn-requeue").addEventListener("click", () => patchSelectedTicket({ requeue_ai: true }));

setupAutoRefresh();
refreshAll();
