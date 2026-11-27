/* MailForensics dashboard (architecture layer 1: browser interface).
 *
 * Security notes:
 *  - Email content is attacker-controlled. Every value is inserted with textContent via h(),
 *    never innerHTML, so HTML/JS inside a message cannot execute (stored-XSS defence).
 *  - All state-changing requests send the X-CSRF-Token header.
 *  - The UI hides actions a role cannot perform, but the SERVER enforces every permission.
 */
"use strict";

const state = { user: null, csrf: null, limits: {} };
const app = document.getElementById("app");

/* ------------------------------------------------------------------ DOM helper */
function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "class") el.className = v;
    // CSP (style-src 'self') blocks style="" attributes; setting via the CSSOM is permitted.
    else if (k === "style") el.style.cssText = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}
const fmtDate = (s) => (s ? new Date(s).toLocaleString() : "—");
const badge = (cls, text) => h("span", { class: `badge ${cls}` }, text);
const verdictBadge = (v) => badge(`v-${v}`, v);
const sevBadge = (s) => badge(`s-${s}`, s);
const can = (...roles) => state.user && roles.includes(state.user.role);

function toast(msg, isErr) {
  const d = h("div", { class: isErr ? "err" : "" }, msg);
  document.getElementById("toast").append(d);
  setTimeout(() => d.remove(), 5000);
}

/* ------------------------------------------------------------------ API client */
async function api(method, path, body, isForm) {
  const opts = { method, headers: {}, credentials: "same-origin" };
  if (method !== "GET" && state.csrf) opts.headers["X-CSRF-Token"] = state.csrf;
  if (body !== undefined) {
    if (isForm) opts.body = body;
    else { opts.headers["Content-Type"] = "application/json"; opts.body = JSON.stringify(body); }
  }
  const res = await fetch(path, opts);
  let data = null;
  try { data = await res.json(); } catch { data = null; }
  if (!res.ok) {
    const err = (data && data.error) || { code: "E_NETWORK", message: "Request failed." };
    if (err.code === "E_AUTH_REQUIRED" && location.hash !== "#/login") { state.user = null; go("#/login"); }
    const e = new Error(err.message); e.code = err.code; e.status = res.status; e.fields = err.fields;
    throw e;
  }
  return data;
}

/* ------------------------------------------------------------------ router */
function go(hash) { if (location.hash === hash) route(); else location.hash = hash; }
window.addEventListener("hashchange", route);

async function boot() {
  try {
    const me = await api("GET", "/api/auth/me");
    state.user = me.user; state.csrf = me.csrf_token; state.limits = me.limits;
  } catch { state.user = null; }
  route();
}

function route() {
  const hash = location.hash || "#/cases";
  if (!state.user && hash !== "#/login") return go("#/login");
  if (state.user && state.user.must_change_password && hash !== "#/password") return go("#/password");
  renderChrome(hash);
  app.replaceChildren();
  const [, page, arg] = hash.split("/");
  const views = { login: viewLogin, password: viewPassword, cases: viewCases, case: () => viewCase(arg),
                  rules: viewRules, users: viewUsers, audit: viewAudit, health: viewHealth };
  (views[page] || viewCases)();
  app.focus();
}

function renderChrome(hash) {
  const top = document.getElementById("topbar");
  top.hidden = !state.user;
  if (!state.user) return;
  const link = (href, text) => h("a", { href, class: hash.startsWith(href) ? "active" : "" }, text);
  const nav = [link("#/cases", "Cases")];
  if (can("admin")) nav.push(link("#/rules", "Rules"), link("#/users", "Users"), link("#/audit", "Audit log"), link("#/health", "Integrity"));
  document.getElementById("nav").replaceChildren(...nav);
  document.getElementById("who").replaceChildren(
    h("span", {}, state.user.username), h("span", { class: "role" }, state.user.role),
    h("a", { href: "#/password", style: "color:#b9c1cd" }, "Password"),
    h("button", { onclick: logout }, "Sign out"));
}

async function logout() {
  try { await api("POST", "/api/auth/logout"); } catch { /* session may already be gone */ }
  state.user = null; state.csrf = null; go("#/login");
}

/* ------------------------------------------------------------------ login */
function viewLogin() {
  const err = h("div", { class: "error", hidden: true });
  const user = h("input", { id: "u", autocomplete: "username", required: true, maxlength: 64 });
  const pass = h("input", { id: "p", type: "password", autocomplete: "current-password", required: true, maxlength: 128 });
  const form = h("form", { class: "panel login", onsubmit: async (e) => {
      e.preventDefault(); err.hidden = true;
      try {
        const r = await api("POST", "/api/auth/login", { username: user.value, password: pass.value });
        state.user = r.user; state.csrf = r.csrf_token;
        const me = await api("GET", "/api/auth/me"); state.limits = me.limits;
        go(r.user.must_change_password ? "#/password" : "#/cases");
      } catch (ex) { err.textContent = ex.message; err.hidden = false; pass.value = ""; }
    } },
    h("h1", {}, "MailForensics"),
    h("p", { class: "muted" }, "Email header and phishing investigator — authorised users only."),
    err,
    h("div", { class: "field" }, h("label", { for: "u" }, "Username"), user),
    h("div", { class: "field" }, h("label", { for: "p" }, "Password"), pass),
    h("button", { class: "primary", type: "submit" }, "Sign in"));
  app.append(form);
  user.focus();
}

function viewPassword() {
  const msg = h("div", { hidden: true });
  const oldp = h("input", { id: "op", type: "password", autocomplete: "current-password", required: true });
  const newp = h("input", { id: "np", type: "password", autocomplete: "new-password", required: true, minlength: 10 });
  const form = h("form", { class: "panel login", onsubmit: async (e) => {
      e.preventDefault();
      try {
        await api("POST", "/api/auth/change-password", { old_password: oldp.value, new_password: newp.value });
        state.user.must_change_password = false; toast("Password changed."); go("#/cases");
      } catch (ex) { msg.className = "error"; msg.textContent = ex.message; msg.hidden = false; }
    } },
    h("h1", {}, "Change password"),
    state.user.must_change_password ? h("p", { class: "muted" }, "You must set a new password before continuing.") : null,
    msg,
    h("div", { class: "field" }, h("label", { for: "op" }, "Current password"), oldp),
    h("div", { class: "field" }, h("label", { for: "np" }, "New password (10+ characters, letters and digits)"), newp),
    h("button", { class: "primary", type: "submit" }, "Save"));
  app.append(form);
}

/* ------------------------------------------------------------------ cases list */
async function viewCases() {
  const head = h("div", { class: "page-head" },
    h("div", {}, h("h1", {}, "Cases"), h("div", { class: "muted" }, "Every analysed message, newest first.")));
  const stats = h("div", { class: "grid cols-4" });
  const filters = { verdict: "", severity: "", triage: "", q: "" };
  const tbody = h("tbody");
  const count = h("span", { class: "muted small" });

  const sel = (key, opts) => h("select", { "aria-label": key, onchange: (e) => { filters[key] = e.target.value; load(); } },
    h("option", { value: "" }, `All ${key}`), ...opts.map((o) => h("option", { value: o }, o.replace("_", " "))));
  const search = h("input", { type: "search", placeholder: "Search file name / hash / case ID", maxlength: 100, "aria-label": "Search",
    oninput: debounce((e) => { filters.q = e.target.value.trim(); load(); }, 300) });

  app.append(head, stats);
  if (can("admin", "analyst")) app.append(uploadPanel());
  const isViewer = state.user.role === "viewer";
  app.append(h("div", { class: "panel" },
    h("div", { class: "row", style: "margin-bottom:10px" },
      sel("verdict", ["clean", "suspicious", "phishing"]), sel("severity", ["info", "low", "medium", "high"]),
      sel("triage", ["open", "confirmed_phishing", "false_positive", "closed"]), isViewer ? null : search,
      h("span", { class: "spacer" }), count),
    h("div", { class: "table-wrap" }, h("table", {},
      h("thead", {}, h("tr", {}, h("th", {}, "Received"), h("th", {}, "Verdict"), h("th", {}, "Score"),
        h("th", {}, "Severity"), isViewer ? null : h("th", {}, "Subject"), isViewer ? null : h("th", {}, "File"),
        h("th", {}, "Triage"))),
      tbody))));

  async function loadStats() {
    try {
      const s = await api("GET", "/api/stats");
      const card = (label, n, cls) => h("div", { class: "panel stat" }, h("div", { class: "muted small" }, label), h("div", { class: `n ${cls || ""}` }, n));
      stats.replaceChildren(card("Total cases", s.total), card("Phishing", s.by_verdict.phishing || 0),
        card("Suspicious", s.by_verdict.suspicious || 0), card("Open for triage", s.open));
    } catch (ex) { toast(ex.message, true); }
  }
  async function load() {
    const qs = new URLSearchParams(Object.entries(filters).filter(([, v]) => v));
    try {
      const r = await api("GET", "/api/cases?" + qs);
      count.textContent = `${r.items.length} of ${r.total}`;
      tbody.replaceChildren(...(r.items.length ? r.items.map((c) => h("tr", { class: "click", tabindex: 0,
          onclick: () => openCase(c.id), onkeydown: (e) => { if (e.key === "Enter") openCase(c.id); } },
        h("td", { class: "small" }, fmtDate(c.created_at)), h("td", {}, verdictBadge(c.verdict)), h("td", {}, c.score),
        h("td", {}, sevBadge(c.severity)), isViewer ? null : h("td", {}, c.subject || "(no subject)"),
        isViewer ? null : h("td", { class: "mono" }, c.original_filename), h("td", { class: "small" }, c.triage_status.replace("_", " "))))
        : [h("tr", {}, h("td", { colspan: 7, class: "muted" }, "No cases match."))]));
    } catch (ex) { toast(ex.message, true); }
  }
  loadStats(); load();
}

function openCase(id) {
  if (state.user.role === "viewer") return viewerSummary(id);
  go(`#/case/${id}`);
}

async function viewerSummary(id) {
  try {
    const s = await api("GET", `/api/cases/${id}/summary`);
    app.replaceChildren(h("div", { class: "panel" },
      h("a", { href: "#/cases" }, "← Back to cases"),
      h("h1", { style: "margin-top:10px" }, "Case summary"),
      h("p", { class: "muted small" }, "Restricted view: evidence details are visible to analysts only."),
      h("div", { class: "verdict" }, verdictBadge(s.verdict), h("span", { class: "score" }, s.score), sevBadge(s.severity)),
      h("p", {}, h("b", {}, "Recommended action: "), s.recommended_action),
      h("ul", {}, s.indicators.map((i) => h("li", {}, sevBadge(i.severity), " ", i.name)))));
  } catch (ex) { toast(ex.message, true); }
}

function uploadPanel() {
  const input = h("input", { type: "file", accept: ".eml,message/rfc822", id: "file", class: "sr-only", multiple: true });
  const status = h("div", { class: "small" });
  const maxKb = Math.round((state.limits.max_upload_bytes || 2097152) / 1024);
  const drop = h("div", { class: "drop" },
    h("p", {}, h("b", {}, "Drop .eml files here"), " or ", h("label", { for: "file", style: "display:inline;color:var(--accent);cursor:pointer;font-size:14px" }, "choose files")),
    h("p", { class: "muted small" }, `Saved emails only (.eml), up to ${maxKb} KiB each. Links are never opened and attachments are never executed.`),
    input, status);
  const send = async (files) => {
    for (const f of files) {
      const fd = new FormData(); fd.append("file", f, f.name);
      status.textContent = `Analysing ${f.name}…`;
      try {
        const r = await api("POST", "/api/cases", fd, true);
        if (r.duplicate) toast(`${f.name}: already analysed — opening existing case.`);
        else toast(`${f.name}: ${r.verdict} (score ${r.score})`);
        if (files.length === 1) return go(`#/case/${r.case_id}`);
      } catch (ex) { toast(`${f.name}: ${ex.message} [${ex.code}]`, true); }
    }
    status.textContent = ""; route();
  };
  input.addEventListener("change", () => send([...input.files]));
  drop.addEventListener("dragover", (e) => { e.preventDefault(); drop.classList.add("over"); });
  drop.addEventListener("dragleave", () => drop.classList.remove("over"));
  drop.addEventListener("drop", (e) => { e.preventDefault(); drop.classList.remove("over"); send([...e.dataTransfer.files]); });
  return h("div", { class: "panel" }, h("h2", {}, "Submit evidence"), drop);
}

/* ------------------------------------------------------------------ case detail */
async function viewCase(id) {
  let data;
  try { data = await api("GET", `/api/cases/${encodeURIComponent(id)}`); }
  catch (ex) { app.append(h("div", { class: "panel" }, h("p", { class: "error" }, ex.message), h("a", { href: "#/cases" }, "← Back"))); return; }
  const { case: c, analysis: a, notes, history } = data;
  const r = a.result;
  const st = r.stages;

  const triage = h("select", { "aria-label": "Triage status", onchange: async (e) => {
      try { await api("PATCH", `/api/cases/${c.id}/status`, { triage_status: e.target.value }); toast("Triage status saved."); }
      catch (ex) { toast(ex.message, true); }
    } }, ...["open", "confirmed_phishing", "false_positive", "closed"].map((s) =>
      h("option", { value: s, selected: s === c.triage_status }, s.replace("_", " "))));

  const reanalyze = h("button", { onclick: async () => {
      try { const x = await api("POST", `/api/cases/${c.id}/reanalyze`);
        toast(`Re-analysed with ruleset v${x.ruleset_version}: ${x.previous.verdict} ${x.previous.score} → ${x.verdict} ${x.score}`); route(); }
      catch (ex) { toast(ex.message, true); }
    } }, "Re-analyse with current rules");

  const pct = (n) => `${Math.min(100, n)}%`;
  const meter = h("div", { class: "meter", title: "score with thresholds" }, h("span", { style: `width:${pct(r.score)}` }),
    h("i", { class: "th", style: `left:${pct(r.thresholds.suspicious)}` }), h("i", { class: "th", style: `left:${pct(r.thresholds.phishing)}` }));

  app.append(
    h("div", { class: "page-head" },
      h("div", {}, h("a", { href: "#/cases" }, "← Cases"),
        h("h1", { style: "margin-top:6px" }, r.summary.subject || "(no subject)"),
        h("div", { class: "muted small" }, "From ", h("span", { class: "mono" }, r.summary.from), " · ", r.summary.date || "no date")),
      h("div", { class: "row" }, reanalyze,
        h("a", { class: "btn", href: `/api/cases/${c.id}/report?format=html` }, "Export HTML report"),
        h("a", { class: "btn", href: `/api/cases/${c.id}/report?format=json` }, "Export JSON"))),
    h("div", { class: "panel" },
      h("div", { class: "verdict" },
        h("div", {}, h("div", { class: "muted small" }, "Verdict"), verdictBadge(r.verdict)),
        h("div", {}, h("div", { class: "muted small" }, "Score"), h("div", { class: "score" }, r.score)),
        h("div", {}, h("div", { class: "muted small" }, `Thresholds ${r.thresholds.suspicious} / ${r.thresholds.phishing}`), meter),
        h("div", {}, h("div", { class: "muted small" }, "Severity"), sevBadge(r.severity)),
        h("div", {}, h("div", { class: "muted small" }, "Triage"), triage),
        h("div", { class: "spacer" }),
        h("div", { class: "small muted" }, `Ruleset v${r.ruleset_version} · engine ${r.engine_version} · ${r.latency_ms} ms`)),
      h("p", { style: "margin:12px 0 0" }, h("b", {}, "Recommended action: "), r.recommended_action),
      h("p", { class: "small muted", style: "margin:6px 0 0" }, "Evidence SHA-256 ", h("span", { class: "mono" }, r.evidence.sha256),
        ` · ${r.evidence.size_bytes} bytes · ${c.evidence_retained ? "raw evidence retained" : "raw evidence purged"}`)));

  const tabs = [
    ["Indicators", () => findingsTab(r)],
    ["Header timeline", () => timelineTab(st.timeline)],
    ["Authentication", () => authTab(st.authentication)],
    [`Links (${st.urls.total_links})`, () => linksTab(st.urls)],
    [`Attachments (${st.attachments.count})`, () => attachmentsTab(st.attachments)],
    [`Notes (${notes.length})`, () => notesTab(c.id, notes)],
    [`History (${history.length})`, () => historyTab(history)],
  ];
  const body = h("div");
  const bar = h("div", { class: "tabs", role: "tablist" });
  tabs.forEach(([label, fn], i) => {
    const b = h("button", { role: "tab", "aria-selected": i === 0 ? "true" : "false", onclick: () => {
        bar.querySelectorAll("button").forEach((x) => x.setAttribute("aria-selected", "false"));
        b.setAttribute("aria-selected", "true"); body.replaceChildren(fn());
      } }, label);
    bar.append(b);
  });
  body.append(tabs[0][1]());
  app.append(h("div", { class: "panel" }, bar, body));
}

function findingsTab(r) {
  if (!r.findings.length) return h("p", { class: "muted" }, "No indicators fired. The message passed every enabled rule.");
  return h("div", {},
    h("p", { class: "small muted" }, "Score = sum of weights of the distinct rules below (capped at 100). Each rule lists the exact evidence it matched."),
    ...r.findings.map((f) => h("div", { class: `finding ${f.severity}` },
      h("div", { class: "row" }, sevBadge(f.severity), h("b", {}, f.name), h("span", { class: "tag" }, f.rule_id),
        h("span", { class: "spacer" }), h("span", { class: "small muted" }, `+${f.weight} · ${f.stage}`)),
      h("div", { style: "margin-top:4px" }, f.explanation),
      f.evidence.length ? h("ul", { class: "mono" }, f.evidence.map((e) => h("li", {}, e))) : null)));
}

function timelineTab(t) {
  return h("div", {},
    h("p", { class: "small muted" }, `${t.hop_count} hop(s) · sent ${t.sent_date || "unknown"} · origin IP ${t.origin_ip || "unknown"} (${t.origin_ip_kind || "—"})` +
      (t.total_transit_seconds !== null ? ` · total transit ${t.total_transit_seconds}s` : "")),
    t.hops.length ? h("div", { class: "table-wrap" }, h("table", {},
      h("thead", {}, h("tr", {}, ["#", "From", "By", "IP", "Protocol", "Timestamp (UTC)", "Delay"].map((x) => h("th", {}, x)))),
      h("tbody", {}, t.hops.map((p) => h("tr", {}, h("td", {}, p.hop), h("td", { class: "mono" }, p.from_host || "—"),
        h("td", { class: "mono" }, p.by_host || "—"), h("td", { class: "mono" }, p.ip ? `${p.ip} (${p.ip_kind})` : "—"),
        h("td", {}, p.protocol || "—"), h("td", { class: "small" }, p.timestamp || p.note || "—"),
        h("td", {}, p.delay_seconds === null ? "—" : `${p.delay_seconds}s`))))))
      : h("p", { class: "muted" }, "No Received headers — the delivery path cannot be reconstructed."));
}

function authTab(a) {
  const res = (v) => badge(v === "pass" ? "v-clean" : ["fail", "permerror", "softfail"].includes(v) ? "v-phishing" : "s-info", v);
  const kv = (k, v) => h("tr", {}, h("th", { style: "width:180px" }, k), h("td", { class: "mono" }, v === undefined || v === null || v === "" ? "—" : v));
  return h("div", { class: "grid cols-2" },
    h("div", {}, h("h3", {}, "SPF / DKIM / DMARC"),
      h("div", { class: "row" }, h("span", {}, "SPF ", res(a.spf)), h("span", {}, "DKIM ", res(a.dkim)), h("span", {}, "DMARC ", res(a.dmarc))),
      h("p", { class: "small muted" }, `Source: ${a.source || "none"}${a.authserv_id ? " · recorded by " + a.authserv_id : ""}. ` +
        "Only the top-most Authentication-Results header (added by the final receiving server) is trusted."),
      a.untrusted_authentication_results.length ? h("p", { class: "small" }, `Ignored ${a.untrusted_authentication_results.length} lower (untrusted) Authentication-Results header(s).`) : null),
    h("div", {}, h("h3", {}, "Sender identity"), h("table", {}, h("tbody", {},
      kv("Display name", a.from_display_name), kv("From address", a.from_address), kv("From domain", a.from_domain),
      kv("Reply-To", a.reply_to.join(", ")), kv("Return-Path", a.return_path)))));
}

function linksTab(u) {
  if (!u.links.length) return h("p", { class: "muted" }, "No links found.");
  return h("div", {},
    h("p", { class: "small muted" }, `${u.total_links} link(s), ${u.flagged_links} flagged. Links are shown as text and are never fetched or made clickable.`),
    h("div", { class: "table-wrap" }, h("table", {},
      h("thead", {}, h("tr", {}, ["Visible text", "Actual destination", "Source", "Features"].map((x) => h("th", {}, x)))),
      h("tbody", {}, u.links.map((l) => h("tr", {}, h("td", {}, l.text || "—"), h("td", { class: "mono" }, l.href),
        h("td", { class: "small" }, l.source), h("td", {}, l.features.length ? l.features.map((f) => h("span", { class: "tag" }, f)) : h("span", { class: "muted small" }, "none"))))))));
}

function attachmentsTab(a) {
  if (!a.items.length) return h("p", { class: "muted" }, "No attachments.");
  return h("div", {},
    h("p", { class: "small muted" }, "Attachments are hashed in memory. They are never saved to disk, opened or executed."),
    h("div", { class: "table-wrap" }, h("table", {},
      h("thead", {}, h("tr", {}, ["File name", "Declared / detected type", "Size", "SHA-256 / MD5", "Flags"].map((x) => h("th", {}, x)))),
      h("tbody", {}, a.items.map((x) => h("tr", {}, h("td", { class: "mono" }, x.filename),
        h("td", { class: "small" }, `${x.declared_type} / ${x.detected_type || "unknown"}`), h("td", {}, `${x.size_bytes} B`),
        h("td", { class: "mono" }, x.sha256, h("br"), h("span", { class: "muted" }, x.md5)),
        h("td", {}, x.flags.length ? x.flags.map((f) => h("span", { class: "tag" }, f)) : h("span", { class: "muted small" }, "none"))))))));
}

function notesTab(caseId, notes) {
  const ta = h("textarea", { maxlength: 5000, placeholder: "Add an investigation note (append-only; passwords and card numbers are redacted automatically)", "aria-label": "New note" });
  const list = h("div", {}, notes.length ? notes.map(noteEl) : h("p", { class: "muted" }, "No notes yet."));
  return h("div", {}, list,
    h("form", { onsubmit: async (e) => {
        e.preventDefault();
        try {
          const n = await api("POST", `/api/cases/${caseId}/notes`, { body: ta.value });
          if (n.redactions) toast(`${n.redactions} sensitive value(s) were redacted from the note.`);
          if (!notes.length) list.replaceChildren();
          notes.push(n); list.append(noteEl(n)); ta.value = "";
        } catch (ex) { toast(ex.message, true); }
      } }, ta, h("div", { class: "row", style: "margin-top:8px" }, h("button", { class: "primary", type: "submit" }, "Add note"))));
}
const noteEl = (n) => h("div", { class: "finding info" }, h("div", { class: "small muted" }, `${n.author} · ${fmtDate(n.created_at)}`),
  h("div", { style: "white-space:pre-wrap" }, n.body));

function historyTab(history) {
  return h("div", {},
    h("p", { class: "small muted" }, "Every analysis is kept. Re-analysing after a rule change adds a row, so old and new decisions can be compared."),
    h("div", { class: "table-wrap" }, h("table", {},
      h("thead", {}, h("tr", {}, ["When", "By", "Ruleset", "Thresholds", "Score", "Verdict", "Rules fired"].map((x) => h("th", {}, x)))),
      h("tbody", {}, history.map((x) => h("tr", {}, h("td", { class: "small" }, fmtDate(x.created_at)), h("td", {}, x.created_by),
        h("td", {}, `v${x.ruleset_version}`), h("td", {}, x.thresholds ? `${x.thresholds.suspicious}/${x.thresholds.phishing}` : "—"),
        h("td", {}, x.score), h("td", {}, verdictBadge(x.verdict)), h("td", {}, x.rules_fired.map((f) => h("span", { class: "tag" }, f)))))))));
}

/* ------------------------------------------------------------------ admin: rules */
async function viewRules() {
  let d;
  try { d = await api("GET", "/api/admin/rules"); } catch (ex) { app.append(h("p", { class: "error" }, ex.message)); return; }
  const cfg = d.config;
  const sus = h("input", { type: "number", min: 1, max: 99, value: cfg.thresholds.suspicious, style: "width:90px", id: "ts" });
  const phi = h("input", { type: "number", min: 2, max: 100, value: cfg.thresholds.phishing, style: "width:90px", id: "tp" });
  const ruleInputs = {};
  const rows = Object.entries(d.catalogue).map(([rid, meta]) => {
    const rc = cfg.rules[rid] || { enabled: true, weight: meta.default_weight };
    const en = h("input", { type: "checkbox", checked: rc.enabled, "aria-label": `enable ${rid}` });
    const w = h("input", { type: "number", min: 0, max: 100, value: rc.weight, style: "width:70px", "aria-label": `weight ${rid}` });
    ruleInputs[rid] = { en, w, orig: rc };
    return h("tr", {}, h("td", {}, en), h("td", { class: "mono" }, rid), h("td", {}, meta.name), h("td", { class: "small" }, meta.stage),
      h("td", {}, sevBadge(meta.severity)), h("td", {}, w), h("td", { class: "small muted" }, meta.default_weight));
  });
  const listArea = (key) => h("textarea", { "aria-label": key, rows: 3 }, cfg[key].join("\n"));
  const lists = { protected_domains: listArea("protected_domains"), url_shorteners: listArea("url_shorteners"),
                  suspicious_tlds: listArea("suspicious_tlds"), urgency_phrases: listArea("urgency_phrases") };
  const reason = h("input", { placeholder: "Reason for this change (required, recorded in audit log)", style: "width:100%", maxlength: 300 });

  async function save() {
    const changes = {};
    const ts = +sus.value, tp = +phi.value;
    if (ts !== cfg.thresholds.suspicious || tp !== cfg.thresholds.phishing) changes.thresholds = { suspicious: ts, phishing: tp };
    const rules = {};
    for (const [rid, x] of Object.entries(ruleInputs)) {
      if (x.en.checked !== x.orig.enabled || +x.w.value !== x.orig.weight) rules[rid] = { enabled: x.en.checked, weight: +x.w.value };
    }
    if (Object.keys(rules).length) changes.rules = rules;
    for (const [k, ta] of Object.entries(lists)) {
      const v = ta.value.split("\n").map((s) => s.trim()).filter(Boolean);
      if (JSON.stringify(v) !== JSON.stringify(cfg[k])) changes[k] = v;
    }
    if (!Object.keys(changes).length) return toast("Nothing changed.", true);
    if (reason.value.trim().length < 5) return toast("Please give a reason (5+ characters).", true);
    const summary = JSON.stringify(changes, null, 1).slice(0, 600);
    if (!window.confirm(`Apply these rule changes as ruleset v${d.version + 1}?\n\n${summary}\n\nNew analyses will use the new rules. Existing results are kept.`)) return;
    try {
      const r = await api("PUT", "/api/admin/rules", { changes, reason: reason.value.trim(), confirm: true });
      toast(`Saved ruleset v${r.version} (${r.changes.length} change(s)).`); route();
    } catch (ex) { toast(ex.message, true); }
  }

  app.append(
    h("div", { class: "page-head" }, h("div", {}, h("h1", {}, `Detection rules — v${d.version}`),
      h("div", { class: "muted" }, "Changes create a new, versioned ruleset. Every analysis records which version produced it.")),
      h("button", { class: "primary", onclick: save }, "Save as new version")),
    h("div", { class: "panel" }, h("h2", {}, "Verdict thresholds"),
      h("div", { class: "row" }, h("label", { for: "ts", style: "display:inline" }, "Suspicious at score ≥ "), sus,
        h("label", { for: "tp", style: "display:inline" }, "Phishing at score ≥ "), phi),
      h("div", { class: "field", style: "margin-top:12px" }, reason)),
    h("div", { class: "panel table-wrap" }, h("h2", {}, "Rules"), h("table", {},
      h("thead", {}, h("tr", {}, ["On", "Rule ID", "Name", "Stage", "Severity", "Weight", "Default"].map((x) => h("th", {}, x)))),
      h("tbody", {}, rows))),
    h("div", { class: "panel grid cols-2" }, ...Object.entries(lists).map(([k, ta]) =>
      h("div", {}, h("label", {}, k.replace(/_/g, " ") + " (one per line)"), ta))),
    h("div", { class: "panel" }, h("h2", {}, "Change history"), h("table", {},
      h("thead", {}, h("tr", {}, ["Version", "Changed at", "By", "Reason"].map((x) => h("th", {}, x)))),
      h("tbody", {}, d.history.map((x) => h("tr", {}, h("td", {}, `v${x.version}`), h("td", { class: "small" }, fmtDate(x.changed_at)),
        h("td", {}, x.changed_by), h("td", {}, x.reason)))))));
}

/* ------------------------------------------------------------------ admin: users */
async function viewUsers() {
  let d;
  try { d = await api("GET", "/api/admin/users"); } catch (ex) { app.append(h("p", { class: "error" }, ex.message)); return; }
  const un = h("input", { placeholder: "username", maxlength: 32, "aria-label": "username" });
  const pw = h("input", { type: "password", placeholder: "temporary password", "aria-label": "password", autocomplete: "new-password" });
  const role = h("select", { "aria-label": "role" }, ["analyst", "viewer", "admin"].map((r) => h("option", { value: r }, r)));
  const update = async (u, body, question) => {
    if (!window.confirm(question)) return;
    try { await api("PATCH", `/api/admin/users/${u.id}`, { ...body, confirm: true }); toast("User updated."); route(); }
    catch (ex) { toast(ex.message, true); }
  };
  app.append(
    h("div", { class: "page-head" }, h("h1", {}, "Users")),
    h("form", { class: "panel row", onsubmit: async (e) => {
        e.preventDefault();
        try { await api("POST", "/api/admin/users", { username: un.value, password: pw.value, role: role.value });
          toast("User created (must change password at first login)."); route(); }
        catch (ex) { toast(ex.message, true); }
      } }, h("b", {}, "Add user"), un, pw, role, h("button", { class: "primary", type: "submit" }, "Create")),
    h("div", { class: "panel table-wrap" }, h("table", {},
      h("thead", {}, h("tr", {}, ["Username", "Role", "Status", "Failed logins", "Created", "Actions"].map((x) => h("th", {}, x)))),
      h("tbody", {}, d.items.map((u) => {
        const rs = h("select", { "aria-label": `role for ${u.username}`, onchange: (e) => update(u, { role: e.target.value },
          `Change ${u.username}'s role to ${e.target.value}? Their sessions will be signed out.`) },
          ["admin", "analyst", "viewer"].map((r) => h("option", { value: r, selected: r === u.role }, r)));
        const locked = u.locked_until && new Date(u.locked_until) > new Date();
        return h("tr", {}, h("td", {}, u.username), h("td", {}, rs),
          h("td", {}, u.active ? (locked ? badge("s-medium", "locked") : badge("v-clean", "active")) : badge("s-info", "disabled")),
          h("td", {}, u.failed_attempts), h("td", { class: "small" }, fmtDate(u.created_at)),
          h("td", { class: "row" },
            u.active ? h("button", { class: "danger", onclick: () => update(u, { active: false }, `Disable ${u.username}?`) }, "Disable")
                     : h("button", { onclick: () => update(u, { active: true }, `Re-enable ${u.username}?`) }, "Enable"),
            locked ? h("button", { onclick: () => update(u, { unlock: true }, `Unlock ${u.username}?`) }, "Unlock") : null));
      })))));
}

/* ------------------------------------------------------------------ admin: audit */
async function viewAudit() {
  const f = { action: "", outcome: "", actor: "", target_id: "" };
  const tbody = h("tbody");
  const count = h("span", { class: "muted small" });
  const verifyOut = h("div");
  const inp = (k, ph) => h("input", { placeholder: ph, "aria-label": ph, maxlength: 64, oninput: debounce((e) => { f[k] = e.target.value.trim(); load(); }, 300) });
  async function load() {
    const qs = new URLSearchParams(Object.entries(f).filter(([, v]) => v)); qs.set("limit", 200);
    try {
      const r = await api("GET", "/api/admin/audit?" + qs);
      count.textContent = `${r.items.length} of ${r.total}`;
      tbody.replaceChildren(...r.items.map((e) => h("tr", {},
        h("td", {}, e.seq), h("td", { class: "small" }, fmtDate(e.ts)), h("td", {}, e.actor_name || "system"),
        h("td", { class: "mono" }, e.action),
        h("td", {}, badge(e.outcome === "success" ? "v-clean" : e.outcome === "warning" ? "s-medium" : "v-phishing", e.outcome)),
        h("td", { class: "mono small" }, e.target_id ? `${e.target_type}:${e.target_id.slice(0, 12)}` : "—"),
        h("td", { class: "mono small" }, JSON.stringify(e.details)), h("td", { class: "mono small", title: e.hash }, e.hash.slice(0, 12)))));
    } catch (ex) { toast(ex.message, true); }
  }
  app.append(
    h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Audit log"),
      h("div", { class: "muted" }, "Append-only and hash-chained. Rows cannot be edited or deleted.")),
      h("button", { class: "primary", onclick: async () => {
          try { const v = await api("GET", "/api/admin/audit/verify");
            verifyOut.replaceChildren(h("div", { class: v.valid ? "ok" : "error" }, v.valid
              ? `Chain intact: ${v.checked} events verified. Head hash ${v.head_hash.slice(0, 16)}…`
              : `Chain BROKEN at event ${v.broken_at}: ${v.reason}`)); load();
          } catch (ex) { toast(ex.message, true); }
        } }, "Verify chain")),
    verifyOut,
    h("div", { class: "panel" },
      h("div", { class: "row", style: "margin-bottom:10px" }, inp("action", "action prefix e.g. case."),
        h("select", { "aria-label": "outcome", onchange: (e) => { f.outcome = e.target.value; load(); } },
          ["", "success", "failure", "denied", "rejected", "warning"].map((o) => h("option", { value: o }, o || "All outcomes"))),
        inp("actor", "actor username"), inp("target_id", "target id"), h("span", { class: "spacer" }), count),
      h("div", { class: "table-wrap" }, h("table", {},
        h("thead", {}, h("tr", {}, ["#", "Time", "Actor", "Action", "Outcome", "Target", "Details (redacted)", "Hash"].map((x) => h("th", {}, x)))),
        tbody))));
  load();
}

/* ------------------------------------------------------------------ admin: integrity */
async function viewHealth() {
  let d;
  try { d = await api("GET", "/api/admin/health"); } catch (ex) { app.append(h("p", { class: "error" }, ex.message)); return; }
  const purgeId = h("input", { placeholder: "case ID whose raw evidence to purge", maxlength: 32, style: "width:320px", "aria-label": "case id" });
  const purgeReason = h("input", { placeholder: "reason", maxlength: 300, "aria-label": "reason" });
  app.append(
    h("div", { class: "page-head" }, h("h1", {}, "System integrity")),
    h("div", { class: "panel" }, h("div", { class: d.ok ? "ok" : "error" }, d.ok
        ? "All checks passed: audit chain intact and every retained evidence file matches its SHA-256."
        : "Integrity problems detected — see below."),
      h("p", {}, `Audit chain: ${d.audit_chain.valid ? "valid" : "BROKEN"} (${d.audit_chain.checked} events) · active ruleset v${d.ruleset_version} · ${d.stats.total} cases · mean decision latency ${d.stats.avg_latency_ms} ms`),
      d.evidence_problems.length ? h("ul", {}, d.evidence_problems.map((p) => h("li", { class: "mono" }, `${p.case_id}: ${p.problem}`))) : null),
    h("div", { class: "panel" }, h("h2", {}, "Purge raw evidence (retention)"),
      h("p", { class: "small muted" }, "Deletes the stored .eml bytes for one case. The analysis, hashes and audit trail are kept. This cannot be undone; type the full case ID to confirm."),
      h("div", { class: "row" }, purgeId, purgeReason, h("button", { class: "danger", onclick: async () => {
          const typed = window.prompt("Type the case ID again to confirm the purge:");
          if (typed === null) return;
          try { await api("POST", `/api/admin/cases/${encodeURIComponent(purgeId.value.trim())}/purge-evidence`,
              { confirm_case_id: typed.trim(), reason: purgeReason.value.trim() }); toast("Evidence purged."); route(); }
          catch (ex) { toast(ex.message, true); }
        } }, "Purge"))));
}

function debounce(fn, ms) { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; }

boot();
