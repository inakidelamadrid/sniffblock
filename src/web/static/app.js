// ── DNS status polling ───────────────────────────────────────────────────────

function updateDnsStatus(running) {
  const dot   = document.getElementById("dns-dot");
  const label = document.getElementById("dns-label");
  const stateText = document.getElementById("dns-state-text");
  const btnStart  = document.getElementById("btn-start");
  const btnStop   = document.getElementById("btn-stop");

  if (dot) {
    dot.className = "status-dot " + (running ? "running" : "stopped");
  }
  if (label) {
    label.textContent = running ? "Running" : "Stopped";
  }
  if (stateText) {
    stateText.textContent = running ? "Running" : "Stopped";
    stateText.className = "state " + (running ? "running" : "stopped");
  }
  if (btnStart) btnStart.disabled = running;
  if (btnStop)  btnStop.disabled  = !running;
}

function pollDnsStatus() {
  fetch("/api/dns/status")
    .then(r => r.json())
    .then(data => updateDnsStatus(data.running))
    .catch(() => {});
}

// Poll every 5 seconds
setInterval(pollDnsStatus, 5000);
// Run once immediately
pollDnsStatus();

// ── DNS start / stop ─────────────────────────────────────────────────────────

function dnsAction(action) {
  fetch("/api/dns/" + action, { method: "POST" })
    .then(r => r.json())
    .then(() => pollDnsStatus())
    .catch(() => pollDnsStatus());
}

// ── Blocklist: add domain ────────────────────────────────────────────────────

function addDomain() {
  const domain   = (document.getElementById("new-domain")?.value || "").trim();
  const category = document.getElementById("new-category")?.value || "custom";
  const msg      = document.getElementById("add-msg");

  if (!domain) {
    showMsg(msg, "Please enter a domain.", "error");
    return;
  }

  fetch("/api/blocklist", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ domain, category }),
  })
    .then(r => r.json().then(d => ({ ok: r.ok, data: d })))
    .then(({ ok, data }) => {
      if (ok) {
        showMsg(msg, `Added: ${data.domain}`, "success");
        document.getElementById("new-domain").value = "";
        appendRow(data.domain, data.category);
      } else {
        showMsg(msg, data.error || "Error adding domain.", "error");
      }
    })
    .catch(() => showMsg(msg, "Request failed.", "error"));
}

function appendRow(domain, category) {
  const tbody = document.querySelector("#blocklist-table tbody");
  if (!tbody) {
    location.reload();
    return;
  }
  const emptyMsg = document.getElementById("empty-msg");
  if (emptyMsg) emptyMsg.remove();

  const now = new Date().toISOString().replace("T", " ").split(".")[0];
  const tr = document.createElement("tr");
  tr.innerHTML = `
    <td class="mono">${escHtml(domain)}</td>
    <td><span class="badge badge-${escHtml(category)}">${escHtml(category)}</span></td>
    <td class="mono" style="color:var(--muted)">${now}</td>
    <td><button class="btn btn-danger btn-sm"
        onclick="removeDomain('${escHtml(domain)}', this)">Remove</button></td>
  `;
  tbody.prepend(tr);
  updateCount(1);
}

// ── Blocklist: remove domain ─────────────────────────────────────────────────

function removeDomain(domain, btn) {
  btn.disabled = true;
  fetch("/api/blocklist/" + encodeURIComponent(domain), { method: "DELETE" })
    .then(r => r.json().then(d => ({ ok: r.ok, data: d })))
    .then(({ ok }) => {
      if (ok) {
        btn.closest("tr").remove();
        updateCount(-1);
      } else {
        btn.disabled = false;
      }
    })
    .catch(() => { btn.disabled = false; });
}

function updateCount(delta) {
  const el = document.getElementById("domain-count");
  if (!el) return;
  const match = el.textContent.match(/\d+/);
  if (match) {
    const n = parseInt(match[0], 10) + delta;
    el.textContent = `(${n})`;
  }
}

// ── Log filter ───────────────────────────────────────────────────────────────

function filterLogs(query) {
  const q = query.toLowerCase();
  const rows = document.querySelectorAll("#logs-table tbody tr");
  rows.forEach(row => {
    row.style.display = row.textContent.toLowerCase().includes(q) ? "" : "none";
  });
}

// ── Helpers ──────────────────────────────────────────────────────────────────

function showMsg(el, text, type) {
  if (!el) return;
  el.textContent = text;
  el.className = "flash flash-" + type;
  el.style.display = "block";
  setTimeout(() => { el.style.display = "none"; }, 4000);
}

function escHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}
