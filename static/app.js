
/*
 * PhishTrace dashboard.
 *
 * Email content is attacker-controlled.
 * Evidence is inserted as text using h(), never innerHTML.
 * State-changing requests include the CSRF token.
 * All permissions are enforced by the server.
 */

"use strict";

const state = {
  user: null,
  csrf: null,
  limits: {}
};

const app = document.getElementById("app");


/* DOM utilities */

function h(tag, attrs, ...children) {

  const el = document.createElement(tag);

  for (const [k, v] of Object.entries(attrs || {})) {

    if (v === null || v === undefined || v === false) continue;

    if (k.startsWith("on")) {
      el.addEventListener(k.slice(2), v);
    } else if (k === "class") {
      el.className = v;
    } else if (k === "style") {
      el.style.cssText = v;
    } else {
      el.setAttribute(k, v === true ? "" : v);
    }
  }

  for (const c of children.flat()) {

    if (c === null || c === undefined || c === false) continue;

    el.append(
      c instanceof Node
        ? c
        : document.createTextNode(String(c))
    );
  }

  return el;
}

const fmtDate = s =>
  s ? new Date(s).toLocaleString() : "—";

const badge = (cls, text) =>
  h("span", { class: `badge ${cls}` }, text);

const verdictBadge = v =>
  badge(`v-${v}`, v);

const sevBadge = s =>
  badge(`s-${s}`, s);

const can = (...roles) =>
  state.user && roles.includes(state.user.role);

const riskPercent = value =>
  value == null
    ? "N/A"
    : (Number(value) * 100).toFixed(2) + "%";

function toast(msg, isErr) {

  const d = h(
    "div",
    { class: isErr ? "err" : "" },
    msg
  );

  document.getElementById("toast").append(d);

  setTimeout(() => d.remove(), 5000);
}


/* API client */

async function api(method, path, body, isForm) {

  const opts = {
    method,
    headers: {},
    credentials: "same-origin"
  };

  if (method !== "GET" && state.csrf) {
    opts.headers["X-CSRF-Token"] = state.csrf;
  }

  if (body !== undefined) {

    if (isForm) {

      opts.body = body;

    } else {

      opts.headers["Content-Type"] = "application/json";

      opts.body = JSON.stringify(body);
    }
  }

  const res = await fetch(path, opts);

  let data = null;

  try {
    data = await res.json();
  } catch {
    data = null;
  }

  if (!res.ok) {

    const err = (data && data.error) || {
      code: "E_NETWORK",
      message: "Request failed."
    };

    if (
      err.code === "E_AUTH_REQUIRED" &&
      location.hash !== "#/login"
    ) {

      state.user = null;

      go("#/login");
    }

    const e = new Error(err.message);

    e.code = err.code;
    e.status = res.status;
    e.fields = err.fields;

    throw e;
  }

  return data;
}


/* Router */

function go(hash) {

  if (location.hash === hash) {

    route();

  } else {

    location.hash = hash;
  }
}

window.addEventListener("hashchange", route);

async function boot() {

  try {

    const me = await api(
      "GET",
      "/api/auth/me"
    );

    state.user = me.user;

    state.csrf = me.csrf_token;

    state.limits = me.limits;

  } catch {

    state.user = null;
  }

  route();
}

function route() {

  const hash = location.hash || "#/cases";

  if (!state.user && hash !== "#/login") {

    return go("#/login");
  }

  if (
    state.user &&
    state.user.must_change_password &&
    hash !== "#/password"
  ) {

    return go("#/password");
  }

  renderChrome(hash);

  app.replaceChildren();

  const [, page, arg] = hash.split("/");

  const views = {

    login: viewLogin,

    password: viewPassword,

    cases: viewCases,

    case: () => viewCase(arg),

    rules: viewRules,

    users: viewUsers,

    audit: viewAudit,

    health: viewHealth,

    performance: viewPerformance
  };

  (views[page] || viewCases)();

  app.focus();
}

function renderChrome(hash) {

  const top = document.getElementById("topbar");

  top.hidden = !state.user;

  if (!state.user) return;

  const link = (href, text) =>
    h("a", {
      href,
      class: hash.startsWith(href) ? "active" : ""
    }, text);

  const nav = [
    link("#/cases", "Cases")
  ];
  if (can("admin", "analyst")) {

    nav.push(
      link("#/performance", "ML Performance")
    );
  }

  if (can("admin")) {

    nav.push(

      link("#/rules", "Rules"),

      link("#/users", "Users"),

      link("#/audit", "Audit log"),

      link("#/health", "Integrity")
    );
  }

  document.getElementById("nav")
    .replaceChildren(...nav);

  document.getElementById("who")
    .replaceChildren(

      h("span", {}, state.user.username),

      h("span", {
        class: "role"
      }, state.user.role),

      h("a", {
        href: "#/password",
        style: "color:#b9c1cd"
      }, "Password"),

      h("button", {
        onclick: logout
      }, "Sign out")
    );
}

async function logout() {

  try {

    await api(
      "POST",
      "/api/auth/logout"
    );

  } catch {
    // Session may already be invalid.
  }

  state.user = null;

  state.csrf = null;

  go("#/login");
}


/* Login */

function viewLogin() {

  const err = h("div", {
    class: "error",
    hidden: true
  });

  const user = h("input", {

    id: "u",
    autocomplete: "username",
    required: true,
    maxlength: 64
  });

  const pass = h("input", {

    id: "p",
    type: "password",
    autocomplete: "current-password",
    required: true,
    maxlength: 128
  });

  const form = h("form", {

    class: "panel login",

    onsubmit: async e => {

      e.preventDefault();

      err.hidden = true;

      try {

        const r = await api(
          "POST",
          "/api/auth/login",
          {
            username: user.value,
            password: pass.value
          }
        );

        state.user = r.user;

        state.csrf = r.csrf_token;

        const me = await api(
          "GET",
          "/api/auth/me"
        );

        state.limits = me.limits;

        go(
          r.user.must_change_password
            ? "#/password"
            : "#/cases"
        );

      } catch (ex) {

        err.textContent = ex.message;

        err.hidden = false;

        pass.value = "";
      }
    }

  },

    h("h1", {}, "PhishTrace"),

    h("p", { class: "muted" },
      "Email header and phishing investigator — authorised users only."
    ),

    err,

    h("div", { class: "field" },
      h("label", { for: "u" }, "Username"),
      user
    ),

    h("div", { class: "field" },
      h("label", { for: "p" }, "Password"),
      pass
    ),

    h("button", {
      class: "primary",
      type: "submit"
    }, "Sign in")
  );

  app.append(form);

  user.focus();
}


/* Password management */

function viewPassword() {

  const msg = h("div", {
    hidden: true
  });

  const oldp = h("input", {

    id: "op",
    type: "password",
    autocomplete: "current-password",
    required: true
  });

  const newp = h("input", {

    id: "np",
    type: "password",
    autocomplete: "new-password",
    required: true,
    minlength: 10
  });

  const form = h("form", {

    class: "panel login",

    onsubmit: async e => {

      e.preventDefault();

      try {

        await api(
          "POST",
          "/api/auth/change-password",
          {
            old_password: oldp.value,
            new_password: newp.value
          }
        );

        state.user.must_change_password = false;

        toast("Password changed.");

        go("#/cases");

      } catch (ex) {

        msg.className = "error";

        msg.textContent = ex.message;

        msg.hidden = false;
      }
    }

  },

    h("h1", {}, "Change password"),

    state.user.must_change_password

      ? h("p", { class: "muted" },
          "You must set a new password before continuing."
        )

      : null,

    msg,

    h("div", { class: "field" },

      h("label", {
        for: "op"
      }, "Current password"),

      oldp
    ),

    h("div", { class: "field" },

      h("label", {
        for: "np"
      }, "New password (10+ characters, letters and digits)"),

      newp
    ),

    h("button", {
      class: "primary",
      type: "submit"
    }, "Save")
  );

  app.append(form);
}


/* Case listing */

async function viewCases() {

  const head = h("div", { class: "page-head" },

    h("div", {},

      h("h1", {}, "Cases"),

      h("div", { class: "muted" },
        "Every analysed message, newest first. Case-list verdicts and scores are rule-based."
      )
    )
  );

  const stats = h("div", {
    class: "grid cols-4"
  });

  const filters = {
    verdict: "",
    severity: "",
    triage: "",
    q: ""
  };

  const tbody = h("tbody");

  const count = h("span", {
    class: "muted small"
  });

  const sel = (key, opts) =>
    h("select", {

      "aria-label": key,

      onchange: e => {

        filters[key] = e.target.value;

        load();
      }

    },

      h("option", {
        value: ""
      }, `All ${key}`),

      ...opts.map(o =>

        h("option", {
          value: o
        }, o.replaceAll("_", " "))
      )
    );

  const search = h("input", {

    type: "search",

    placeholder: "Search file name / hash / case ID",

    maxlength: 100,

    "aria-label": "Search",

    oninput: debounce(e => {

      filters.q = e.target.value.trim();

      load();

    }, 300)
  });

  app.append(head, stats);

  if (can("admin", "analyst")) {

    app.append(uploadPanel());
  }

  const isViewer = state.user.role === "viewer";

  app.append(

    h("div", { class: "panel" },

      h("div", {
        class: "row",
        style: "margin-bottom:10px"
      },

        sel("verdict", [
          "clean",
          "suspicious",
          "phishing"
        ]),

        sel("severity", [
          "info",
          "low",
          "medium",
          "high"
        ]),

        sel("triage", [
          "open",
          "confirmed_phishing",
          "false_positive",
          "closed"
        ]),

        isViewer ? null : search,

        h("span", { class: "spacer" }),

        count
      ),

      h("div", { class: "table-wrap" },

        h("table", {},

          h("thead", {},

            h("tr", {},

              h("th", {}, "Received"),

              h("th", {}, "Rule verdict"),

              h("th", {}, "Rule score"),

              h("th", {}, "Severity"),

              isViewer ? null : h("th", {}, "Subject"),

              isViewer ? null : h("th", {}, "File"),

              h("th", {}, "Triage")
            )
          ),

          tbody
        )
      )
    )
  );

  async function loadStats() {

    try {

      const s = await api(
        "GET",
        "/api/stats"
      );

      const card = (label, n, cls) =>
        h("div", {
          class: "panel stat"
        },

          h("div", {
            class: "muted small"
          }, label),

          h("div", {
            class: `n ${cls || ""}`
          }, n)
        );

      stats.replaceChildren(

        card("Total cases", s.total),

        card(
          "Rule-based phishing",
          s.by_verdict.phishing || 0
        ),

        card(
          "Rule-based suspicious",
          s.by_verdict.suspicious || 0
        ),

        card("Open for triage", s.open)
      );

    } catch (ex) {

      toast(ex.message, true);
    }
  }

  async function load() {

    const qs = new URLSearchParams(

      Object.entries(filters)
        .filter(([, v]) => v)
    );

    try {

      const r = await api(
        "GET",
        "/api/cases?" + qs
      );

      count.textContent =
        `${r.items.length} of ${r.total}`;

      const items = r.items.map(c =>

        h("tr", {

          class: "click",

          tabindex: 0,

          onclick: () => openCase(c.id),

          onkeydown: e => {

            if (e.key === "Enter") {
              openCase(c.id);
            }
          }

        },

          h("td", {
            class: "small"
          }, fmtDate(c.created_at)),

          h("td", {}, verdictBadge(c.verdict)),

          h("td", {}, c.score),

          h("td", {}, sevBadge(c.severity)),

          isViewer

            ? null

            : h("td", {},
                c.subject || "(no subject)"
              ),

          isViewer

            ? null

            : h("td", {
                class: "mono"
              }, c.original_filename),

          h("td", {
            class: "small"
          }, c.triage_status.replaceAll("_", " "))
        )
      );

      tbody.replaceChildren(

        ...(items.length

          ? items

          : [

              h("tr", {},

                h("td", {

                  colspan: isViewer ? 5 : 7,

                  class: "muted"

                }, "No cases match.")
              )
            ])
      );

    } catch (ex) {

      toast(ex.message, true);
    }
  }

  loadStats();

  load();
}

function openCase(id) {

  if (state.user.role === "viewer") {

    return viewerSummary(id);
  }

  go(`#/case/${id}`);
}

async function viewerSummary(id) {

  try {

    const s = await api(
      "GET",
      `/api/cases/${id}/summary`
    );

    app.replaceChildren(

      h("div", { class: "panel" },

        h("a", {
          href: "#/cases"
        }, "← Back to cases"),

        h("h1", {
          style: "margin-top:10px"
        }, "Case summary"),

        h("p", {
          class: "muted small"
        },

          "Restricted rule-based summary. Full forensic and ML evidence is available to authorised analysts."
        ),

        h("div", {
          class: "verdict"
        },

          verdictBadge(s.verdict),

          h("span", {
            class: "score"
          }, s.score),

          sevBadge(s.severity)
        ),

        h("p", {},

          h("b", {}, "Rule-based recommended action: "),

          s.recommended_action
        ),

        h("ul", {},

          s.indicators.map(i =>

            h("li", {},

              sevBadge(i.severity),

              " ",

              i.name
            )
          )
        )
      )
    );

  } catch (ex) {

    toast(ex.message, true);
  }
}


/* Evidence upload */

function uploadPanel() {

  const input = h("input", {

    type: "file",

    accept: ".eml,message/rfc822",

    id: "file",

    class: "sr-only",

    multiple: true
  });

  const status = h("div", {
    class: "small"
  });

  const maxKb = Math.round(
    (state.limits.max_upload_bytes || 2097152) / 1024
  );

  const drop = h("div", {
    class: "drop"
  },

    h("p", {},

      h("b", {}, "Drop .eml files here"),

      " or ",

      h("label", {

        for: "file",

        style:
          "display:inline;color:var(--accent);cursor:pointer;font-size:14px"

      }, "choose files")
    ),

    h("p", {

      class: "muted small"

    },

      `Saved emails only (.eml), up to ${maxKb} KiB each. Links are never opened and attachments are never executed.`
    ),

    input,

    status
  );

  const send = async files => {

    for (const f of files) {

      const fd = new FormData();

      fd.append("file", f, f.name);

      status.textContent = `Analysing ${f.name}…`;

      try {

        const r = await api(
          "POST",
          "/api/cases",
          fd,
          true
        );

        if (r.duplicate) {

          toast(
            `${f.name}: already analysed — opening existing case.`
          );

        } else {

          toast(
            `${f.name}: rule verdict ${r.verdict} (score ${r.score})`
          );
        }

        if (files.length === 1) {

          return go(`#/case/${r.case_id}`);
        }

      } catch (ex) {

        toast(
          `${f.name}: ${ex.message} [${ex.code}]`,
          true
        );
      }
    }

    status.textContent = "";

    route();
  };

  input.addEventListener(
    "change",
    () => send([...input.files])
  );

  drop.addEventListener("dragover", e => {

    e.preventDefault();

    drop.classList.add("over");
  });

  drop.addEventListener("dragleave", () => {

    drop.classList.remove("over");
  });

  drop.addEventListener("drop", e => {

    e.preventDefault();

    drop.classList.remove("over");

    send([...e.dataTransfer.files]);
  });

  return h("div", {
    class: "panel"
  },

    h("h2", {}, "Submit evidence"),

    drop
  );
}


/* Case investigation */

async function viewCase(id) {

  let data;

  try {

    data = await api(
      "GET",
      `/api/cases/${encodeURIComponent(id)}`
    );

  } catch (ex) {

    app.append(

      h("div", { class: "panel" },

        h("p", {
          class: "error"
        }, ex.message),

        h("a", {
          href: "#/cases"
        }, "← Back")
      )
    );

    return;
  }

  const {
    case: c,
    analysis: a,
    notes,
    history
  } = data;

  const r = a.result;

  const st = r.stages;

  const triage = h("select", {

    "aria-label": "Triage status",

    onchange: async e => {

      try {

        await api(

          "PATCH",

          `/api/cases/${c.id}/status`,

          {
            triage_status: e.target.value
          }
        );

        toast("Triage status saved.");

      } catch (ex) {

        toast(ex.message, true);
      }
    }

  },

    ...[
      "open",
      "confirmed_phishing",
      "false_positive",
      "closed"
    ].map(s =>

      h("option", {

        value: s,

        selected: s === c.triage_status

      }, s.replaceAll("_", " "))
    )
  );

  const reanalyze = h("button", {

    onclick: async () => {

      try {

        const x = await api(
          "POST",
          `/api/cases/${c.id}/reanalyze`
        );

        toast(
          `Re-analysed with ruleset v${x.ruleset_version}: ${x.previous.verdict} ${x.previous.score} → ${x.verdict} ${x.score}`
        );

        route();

      } catch (ex) {

        toast(ex.message, true);
      }
    }

  }, "Re-analyse with current engine");

  const pct = n =>
    `${Math.min(100, n)}%`;

  const meter = h("div", {

    class: "meter",

    title: "Rule score with thresholds"

  },

    h("span", {
      style: `width:${pct(r.score)}`
    }),

    h("i", {

      class: "th",

      style: `left:${pct(r.thresholds.suspicious)}`
    }),

    h("i", {

      class: "th",

      style: `left:${pct(r.thresholds.phishing)}`
    })
  );

  app.append(

    h("div", { class: "page-head" },

      h("div", {},

        h("a", {
          href: "#/cases"
        }, "← Cases"),

        h("h1", {
          style: "margin-top:6px"
        }, r.summary.subject || "(no subject)"),

        h("div", {
          class: "muted small"
        },

          "From ",

          h("span", {
            class: "mono"
          }, r.summary.from),

          " · ",

          r.summary.date || "no date"
        )
      ),

      h("div", { class: "row" },

        reanalyze,

        h("a", {

          class: "btn",

          href: `/api/cases/${c.id}/report?format=html`

        }, "Export HTML report"),

        h("a", {

          class: "btn",

          href: `/api/cases/${c.id}/report?format=json`

        }, "Export JSON")
      )
    ),

    h("div", { class: "panel" },

      h("div", { class: "verdict" },

        h("div", {},

          h("div", {
            class: "muted small"
          }, "Rule verdict"),

          verdictBadge(r.verdict)
        ),

        h("div", {},

          h("div", {
            class: "muted small"
          }, "Rule score"),

          h("div", {
            class: "score"
          }, r.score)
        ),

        h("div", {},

          h("div", {
            class: "muted small"
          },

            `Thresholds ${r.thresholds.suspicious} / ${r.thresholds.phishing}`
          ),

          meter
        ),

        h("div", {},

          h("div", {
            class: "muted small"
          }, "Rule severity"),

          sevBadge(r.severity)
        ),

        h("div", {},

          h("div", {
            class: "muted small"
          }, "Triage"),

          triage
        ),

        h("div", { class: "spacer" }),

        h("div", {
          class: "small muted"
        },

          `Ruleset v${r.ruleset_version} · engine ${r.engine_version} · ${r.latency_ms} ms`
        )
      ),

      h("p", {
        style: "margin:12px 0 0"
      },

        h("b", {}, "Rule-based recommended action: "),

        r.recommended_action
      ),

      h("p", {

        class: "small muted",

        style: "margin:6px 0 0"

      },

        "Evidence SHA-256 ",

        h("span", {
          class: "mono"
        }, r.evidence.sha256),

        ` · ${r.evidence.size_bytes} bytes · ${c.evidence_retained ? "raw evidence retained" : "raw evidence purged"}`
      )
    )
  );

  app.append(hybridPanel(r));

  const tabs = [

    ["Indicators", () => findingsTab(r)],

    ["Machine Learning", () => mlTab(r)],
    ["IOCs & Related Cases", () => iocTab(c.id)],

    ["Header timeline", () => timelineTab(st.timeline)],

    ["Authentication", () => authTab(st.authentication)],

    [`Links (${st.urls.total_links})`, () => linksTab(st.urls)],

    [`Attachments (${st.attachments.count})`, () => attachmentsTab(st.attachments)],

    [`Notes (${notes.length})`, () => notesTab(c.id, notes)],

    [`History (${history.length})`, () => historyTab(history)]
  ];

  const body = h("div");

  const bar = h("div", {

    class: "tabs",

    role: "tablist"
  });

  tabs.forEach(([label, fn], i) => {

    const b = h("button", {

      role: "tab",

      "aria-selected": i === 0 ? "true" : "false",

      onclick: () => {

        bar.querySelectorAll("button").forEach(x =>

          x.setAttribute(
            "aria-selected",
            "false"
          )
        );

        b.setAttribute(
          "aria-selected",
          "true"
        );

        body.replaceChildren(fn());
      }

    }, label);

    bar.append(b);
  });

  body.append(tabs[0][1]());

  app.append(

    h("div", { class: "panel" },

      bar,

      body
    )
  );
}


/* Hybrid security assessment */

function hybridPanel(r) {

  const hybrid = r.hybrid;

  if (!hybrid) {

    return h("div", { class: "panel" },

      h("h3", {}, "Hybrid assessment"),

      h("p", { class: "muted" },

        "This case predates ML analysis. Re-analyze it to generate a hybrid assessment."
      )
    );
  }

  const ml = r.ml || {};

  const oldPolicy = (
    hybrid.policy_version !== "3.0.0"
  );

  const label = (

    hybrid.review_required &&
    hybrid.verdict === "clean"

  ) ? "Manual review required" : hybrid.verdict;

  const reviewText =

    hybrid.review_required

      ? "Required"

      : "Not automatically required";

  const metric = (name, value) =>

    h("div", {},

      h("div", {
        class: "small muted"
      }, name),

      h("strong", {}, value)
    );

  return h("div", {
    class: "panel"
  },

    h("h3", {},
      "Hybrid security assessment"
    ),

    h("p", {
      class: "small muted"
    },

      "Policy version: " +

      (hybrid.policy_version || "Not recorded")
    ),

    oldPolicy

      ? h("p", { class: "error" },

          "This analysis uses an earlier hybrid policy. Re-analyze the case to obtain the current rule-led advisory assessment."
        )

      : null,

    h("div", {
      class: "row"
    },

      h("div", {},

        h("div", {
          class: "small muted"
        }, "Hybrid verdict"),

        verdictBadge(hybrid.verdict)
      ),

      metric(

        "Maximum raw ML score",

        riskPercent(ml.max_risk_score)
      ),

      metric(

        "Maximum escalation-eligible ML score",

        riskPercent(
          ml.max_eligible_risk_score
        )
      ),

      metric(

        "Analyst review",

        reviewText
      ),

      metric(

        oldPolicy

          ? "Rule/ML disagreement"

          : "Rule/ML signal difference",

        hybrid.disagreement

          ? "Detected"

          : "Not detected"
      )
    ),

    h("p", {},

      h("b", {}, label + ": "),

      hybrid.reason
    ),

    hybrid.raw_ml_warning === true &&
    hybrid.eligible_ml_warning === false

      ? h("p", { class: "small muted" },

          "Raw ML warning detected. Inspect the URL evidence. This warning does not automatically change the forensic verdict."
        )

      : null,

    hybrid.scope_note

      ? h("p", {
          class: "small muted"
        }, hybrid.scope_note)

      : null,

    h("p", {
      class: "small muted"
    },

      "The rule score and raw ML score measure different things. Unsupported ML predictions do not establish phishing or legitimacy."
    )
  );
}


/* Machine learning investigation tab */

function mlTab(r) {

  const ml = r.ml;

  if (!ml) {

    return h("p", {
      class: "muted"
    },

      "Machine learning was not performed for this analysis."
    );
  }

  const pct = riskPercent;

  const predictions = ml.predictions || [];

  const line = (label, value) =>

    h("p", {},

      label + ": ",

      value == null
        ? "N/A"
        : String(value)
    );

  const container = h("div", {},

    h("h3", {},
      "Offline URL classification"
    ),

    h("p", {
      class: "muted small"
    },

      "The classifier uses 32 lexical URL features. No URLs are visited."
    ),

    h("div", {
      class: "grid cols-2"
    },

      h("div", {},

        h("p", {},

          "Model: ",

          h("b", {},

            ml.model_name || "Unavailable"
          )
        ),

        line(
          "Model version",
          ml.model_version
        ),

        line(
          "Analysis status",
          ml.status
        ),

        line(
          "Feature version",
          ml.feature_version
        ),

        line(
          "Decision threshold",
          pct(ml.threshold)
        )
      ),

      h("div", {},

        line(
          "Analyzed URLs",
          ml.analyzed_urls
        ),

        line(
          "Raw high-risk URL predictions",
          ml.high_risk_urls
        ),

        line(
          "Skipped URLs",
          ml.skipped_urls
        ),

        line(
          "Duplicate URLs",
          ml.duplicate_urls
        ),

        line(
          "Non-web links",
          ml.non_web_links
        ),

        line(
          "ML analysis time",
          ml.latency_ms + " ms"
        ),

        line(
          "Explanations generated",
          ml.explanations_generated
        )
      )
    ),

    h("p", {
      class: "small muted"
    },

      "Model SHA-256: ",

      h("span", {
        class: "mono"
      }, ml.model_sha256 || "N/A")
    ),

    ml.limit_reached || ml.body_limit_possible

      ? h("p", { class: "error" },

          "Analysis limits were reached. Additional content may remain unexamined."
        )

      : null
  );

  container.append(

    h("div", {
      class: "panel"
    },

      h("h3", {},
        "Model applicability"
      ),

      line(

        "Scope version",

        ml.scope_version ?? "Not recorded"
      ),

      line(

        "URLs eligible for automatic escalation",

        ml.eligible_urls ?? "Not recorded"
      ),

      line(

        "URLs excluded from automatic escalation",

        ml.outside_scope_urls ?? "Not recorded"
      ),

      line(

        "Escalation-eligible high-risk URLs",

        ml.eligible_high_risk_urls ?? "Not recorded"
      ),

      line(

        "Maximum escalation-eligible ML score",

        pct(ml.max_eligible_risk_score)
      ),

      h("p", {
        class: "small muted"
      },

        "Under Hybrid V3, URL predictions are advisory evidence. The forensic rules determine the automatic email verdict."
      ),

      ml.eligible_urls === 0 &&
      ml.outside_scope_urls > 0

        ? h("p", {

            class: "small muted"

          },

            "The model produced raw predictions, but none was eligible to automatically change the email verdict."
          )

        : null
    )
  );

  if (!predictions.length) {

    container.append(

      h("p", {
        class: "muted"
      },

        "No URL predictions available."
      )
    );

    return container;
  }

  container.append(

    h("h3", {}, "Individual URL predictions")
  );

  for (const p of predictions) {

    const explanation = p.explanation;

    const scopeLabel =

      p.eligible_for_hybrid === true

        ? "Eligible for automatic escalation"

        : p.eligible_for_hybrid === false

          ? "Not eligible for automatic escalation"

          : "Scope not recorded";

    const details = h("details", {},

      h("summary", {},

        p.domain + " | " +

        pct(p.risk_score) + " | " +

        p.prediction.replaceAll("_", " ") + " | " +

        scopeLabel
      ),

      h("p", {
        class: "mono small"
      },

        "URL SHA-256: " + p.url_sha256
      ),

      h("p", {
        class: "small muted"
      },

        "Source: " + p.source
      ),

      h("p", {},

        h("strong", {},
          "Model applicability: "
        ),

        scopeLabel
      )
    );

    if (p.scope_reasons && p.scope_reasons.length) {

      details.append(

        h("p", {
          class: "small muted"
        },

          "Decision limitations: " +

          p.scope_reasons.map(reason =>

            reason.replaceAll("_", " ")

          ).join(", ")
        )
      );
    }

    if (p.eligible_for_hybrid === false) {

      details.append(

        h("p", {
          class: "small muted"
        },

          "This score is advisory evidence and does not automatically change the email verdict."
        )
      );
    }

    if (explanation) {

      details.append(

        h("p", {},

          "Baseline risk score: " +

          pct(explanation.baseline_score)
        ),

        h("h4", {},
          "Top local feature contributions"
        )
      );

      for (const f of explanation.top_features) {

        const delta = f.contribution * 100;

        const sign = delta > 0 ? "+" : "";

        const color =

          delta > 0

            ? "#c24141"

            : delta < 0

              ? "#25845d"

              : "#888";

        details.append(

          h("div", {

            style: "margin:10px 0"

          },

            h("div", { class: "row" },

              h("strong", {},

                f.feature.replaceAll("_", " ")
              ),

              h("span", {},

                sign +

                delta.toFixed(2) +

                " percentage points"
              )
            ),

            h("div", {

              style:
                "height:7px;" +
                "background:#ddd;" +
                "border-radius:4px;"

            },

              h("div", {

                style:

                  "height:7px;" +

                  "border-radius:4px;" +

                  "width:" +

                  Math.min(
                    100,
                    Math.abs(delta)
                  ) + "%;" +

                  "background:" + color
              })
            ),

            h("div", {
              class: "small muted"
            },

              "Feature value: " +

              Number(f.feature_value)
                .toFixed(4)
            )
          )
        );
      }

      details.append(

        h("p", {

          class: "small muted"

        },

          "Remaining contribution: " +

          (
            explanation.remaining_contribution * 100
          ).toFixed(2) +

          " percentage points. " +

          "Reconstructed model score: " +

          pct(explanation.reconstructed_score)
        ),

        h("p", {

          class: "small muted"

        },

          "Explanation consistency error: " +

          Number(
            explanation.consistency_error
          ).toExponential(3)
        )
      );

    } else {

      details.append(

        h("p", {
          class: "muted small"
        },

          "Detailed explanation was not generated for this URL."
        )
      );
    }

    container.append(

      h("div", {

        class: "panel",

        style: "margin:8px 0"

      }, details)
    );
  }

  container.append(

    h("p", {
      class: "small muted"
    },

      "Contributions describe changes along model decision paths. They do not establish causation or prove phishing. Model scores are not calibrated email-level phishing probabilities."
    )
  );

  return container;
}


/* Rule indicators */

function findingsTab(r) {

  if (!r.findings.length) {

    return h("p", {
      class: "muted"
    },

      "No rule indicators fired. This does not guarantee that the message is legitimate."
    );
  }

  return h("div", {},

    h("p", {
      class: "small muted"
    },

      "Score = sum of weights of the distinct rules below (capped at 100). Each rule lists the exact evidence it matched."
    ),

    ...r.findings.map(f =>

      h("div", {
        class: `finding ${f.severity}`
      },

        h("div", {
          class: "row"
        },

          sevBadge(f.severity),

          h("b", {}, f.name),

          h("span", {
            class: "tag"
          }, f.rule_id),

          h("span", {
            class: "spacer"
          }),

          h("span", {

            class: "small muted"

          }, `+${f.weight} · ${f.stage}`)
        ),

        h("div", {

          style: "margin-top:4px"

        }, f.explanation),

        f.evidence.length

          ? h("ul", {
              class: "mono"
            },

              f.evidence.map(e =>

                h("li", {}, e)
              )
            )

          : null
      )
    )
  );
}


/* Header timeline */

function timelineTab(t) {

  const description =

    `${t.hop_count} hop(s) · sent ${t.sent_date || "unknown"} · origin IP ${t.origin_ip || "unknown"} (${t.origin_ip_kind || "—"})` +

    (
      t.total_transit_seconds !== null

        ? ` · total transit ${t.total_transit_seconds}s`

        : ""
    );

  const rows = t.hops.map(p =>

    h("tr", {},

      h("td", {}, p.hop),

      h("td", {
        class: "mono"
      }, p.from_host || "—"),

      h("td", {
        class: "mono"
      }, p.by_host || "—"),

      h("td", {

        class: "mono"

      },

        p.ip
          ? `${p.ip} (${p.ip_kind})`
          : "—"
      ),

      h("td", {}, p.protocol || "—"),

      h("td", {
        class: "small"
      }, p.timestamp || p.note || "—"),

      h("td", {},

        p.delay_seconds === null

          ? "—"

          : `${p.delay_seconds}s`
      )
    )
  );

  return h("div", {},

    h("p", {
      class: "small muted"
    }, description),

    t.hops.length

      ? h("div", {
          class: "table-wrap"
        },

          h("table", {},

            h("thead", {},

              h("tr", {},

                [
                  "#",
                  "From",
                  "By",
                  "IP",
                  "Protocol",
                  "Timestamp (UTC)",
                  "Delay"
                ].map(x => h("th", {}, x))
              )
            ),

            h("tbody", {}, rows)
          )
        )

      : h("p", {
          class: "muted"
        },

          "No Received headers — the delivery path cannot be reconstructed."
        )
  );
}


/* Authentication */

function authTab(a) {

  const res = v =>

    badge(

      v === "pass"

        ? "v-clean"

        : ["fail", "permerror", "softfail"].includes(v)

          ? "v-phishing"

          : "s-info",

      v
    );

  const kv = (k, v) =>

    h("tr", {},

      h("th", {
        style: "width:180px"
      }, k),

      h("td", {
        class: "mono"
      },

        v === undefined ||
        v === null ||
        v === ""

          ? "—"

          : v
      )
    );

  return h("div", {

    class: "grid cols-2"

  },

    h("div", {},

      h("h3", {}, "SPF / DKIM / DMARC"),

      h("div", { class: "row" },

        h("span", {}, "SPF ", res(a.spf)),

        h("span", {}, "DKIM ", res(a.dkim)),

        h("span", {}, "DMARC ", res(a.dmarc))
      ),

      h("p", {
        class: "small muted"
      },

        `Source: ${a.source || "none"}${a.authserv_id ? " · recorded by " + a.authserv_id : ""}. ` +

        "The top-most Authentication-Results header is selected for analysis. These are unverified recorded claims; no independent SPF, DKIM or DMARC verification is performed."
      ),

      a.untrusted_authentication_results.length

        ? h("p", {
            class: "small"
          },

            `Ignored ${a.untrusted_authentication_results.length} lower (untrusted) Authentication-Results header(s).`
          )

        : null
    ),

    h("div", {},

      h("h3", {}, "Sender identity"),

      h("table", {},

        h("tbody", {},

          kv("Display name", a.from_display_name),

          kv("From address", a.from_address),

          kv("From domain", a.from_domain),

          kv("Reply-To", a.reply_to.join(", ")),

          kv("Return-Path", a.return_path)
        )
      )
    )
  );
}


/* Extracted links */

function linksTab(u) {

  if (!u.links.length) {

    return h("p", {
      class: "muted"
    }, "No links found.");
  }

  const rows = u.links.map(l =>

    h("tr", {},

      h("td", {}, l.text || "—"),

      h("td", {
        class: "mono"
      }, l.href),

      h("td", {
        class: "small"
      }, l.source),

      h("td", {},

        l.features.length

          ? l.features.map(f =>

              h("span", {
                class: "tag"
              }, f)
            )

          : h("span", {
              class: "muted small"
            }, "none")
      )
    )
  );

  return h("div", {},

    h("p", {
      class: "small muted"
    },

      `${u.total_links} link(s), ${u.flagged_links} flagged. Links are shown as text and are never fetched or made clickable.`
    ),

    h("div", {
      class: "table-wrap"
    },

      h("table", {},

        h("thead", {},

          h("tr", {},

            [
              "Visible text",
              "Actual destination",
              "Source",
              "Features"
            ].map(x => h("th", {}, x))
          )
        ),

        h("tbody", {}, rows)
      )
    )
  );
}


/* Attachments */

function attachmentsTab(a) {

  if (!a.items.length) {

    return h("p", {
      class: "muted"
    }, "No attachments.");
  }

  const rows = a.items.map(x =>

    h("tr", {},

      h("td", {
        class: "mono"
      }, x.filename),

      h("td", {
        class: "small"
      },

        `${x.declared_type} / ${x.detected_type || "unknown"}`
      ),

      h("td", {}, `${x.size_bytes} B`),

      h("td", {
        class: "mono"
      },

        x.sha256,

        h("br"),

        h("span", {
          class: "muted"
        }, x.md5)
      ),

      h("td", {},

        x.flags.length

          ? x.flags.map(f =>

              h("span", {
                class: "tag"
              }, f)
            )

          : h("span", {
              class: "muted small"
            }, "none")
      )
    )
  );

  return h("div", {},

    h("p", {
      class: "small muted"
    },

      "Attachments are hashed in memory. They are not extracted to separate files, opened or executed."
    ),

    h("div", {
      class: "table-wrap"
    },

      h("table", {},

        h("thead", {},

          h("tr", {},

            [
              "File name",
              "Declared / detected type",
              "Size",
              "SHA-256 / MD5",
              "Flags"
            ].map(x => h("th", {}, x))
          )
        ),

        h("tbody", {}, rows)
      )
    )
  );
}


/* Investigation notes */

function notesTab(caseId, notes) {

  const ta = h("textarea", {

    maxlength: 5000,

    placeholder: "Add an investigation note (append-only; passwords and card numbers are redacted automatically)",

    "aria-label": "New note"
  });

  const list = h("div", {},

    notes.length

      ? notes.map(noteEl)

      : h("p", {
          class: "muted"
        }, "No notes yet.")
  );

  return h("div", {},

    list,

    h("form", {

      onsubmit: async e => {

        e.preventDefault();

        try {

          const n = await api(

            "POST",

            `/api/cases/${caseId}/notes`,

            {
              body: ta.value
            }
          );

          if (n.redactions) {

            toast(
              `${n.redactions} sensitive value(s) were redacted from the note.`
            );
          }

          if (!notes.length) {

            list.replaceChildren();
          }

          notes.push(n);

          list.append(noteEl(n));

          ta.value = "";

        } catch (ex) {

          toast(ex.message, true);
        }
      }

    },

      ta,

      h("div", {

        class: "row",

        style: "margin-top:8px"

      },

        h("button", {

          class: "primary",

          type: "submit"

        }, "Add note")
      )
    )
  );
}

const noteEl = n =>

  h("div", {
    class: "finding info"
  },

    h("div", {
      class: "small muted"
    },

      `${n.author} · ${fmtDate(n.created_at)}`
    ),

    h("div", {

      style: "white-space:pre-wrap"

    }, n.body)
  );


/* Analysis history */

function historyTab(history) {

  const rows = history.map(x =>

    h("tr", {},

      h("td", {
        class: "small"
      }, fmtDate(x.created_at)),

      h("td", {}, x.created_by),

      h("td", {}, `v${x.ruleset_version}`),

      h("td", {},

        x.thresholds

          ? `${x.thresholds.suspicious}/${x.thresholds.phishing}`

          : "—"
      ),

      h("td", {}, x.score),

      h("td", {}, verdictBadge(x.verdict)),

      h("td", {},

        x.rules_fired.map(f =>

          h("span", {
            class: "tag"
          }, f)
        )
      )
    )
  );

  return h("div", {},

    h("p", {
      class: "small muted"
    },

      "Every analysis is kept. Re-analysis creates a new record. This table summarizes historical rule-based decisions."
    ),

    h("div", {
      class: "table-wrap"
    },

      h("table", {},

        h("thead", {},

          h("tr", {},

            [

              "When",
              "By",
              "Ruleset",
              "Thresholds",
              "Rule score",
              "Rule verdict",
              "Rules fired"

            ].map(x => h("th", {}, x))
          )
        ),

        h("tbody", {}, rows)
      )
    )
  );
}


/* Administrator: rule configuration */

async function viewRules() {

  let d;

  try {

    d = await api(
      "GET",
      "/api/admin/rules"
    );

  } catch (ex) {

    app.append(

      h("p", {
        class: "error"
      }, ex.message)
    );

    return;
  }

  const cfg = d.config;

  const sus = h("input", {

    type: "number",

    min: 1,

    max: 99,

    value: cfg.thresholds.suspicious,

    style: "width:90px",

    id: "ts"
  });

  const phi = h("input", {

    type: "number",

    min: 2,

    max: 100,

    value: cfg.thresholds.phishing,

    style: "width:90px",

    id: "tp"
  });

  const ruleInputs = {};

  const rows = Object.entries(d.catalogue).map(([rid, meta]) => {

    const rc = cfg.rules[rid] || {

      enabled: true,

      weight: meta.default_weight
    };

    const en = h("input", {

      type: "checkbox",

      checked: rc.enabled,

      "aria-label": `enable ${rid}`
    });

    const w = h("input", {

      type: "number",

      min: 0,

      max: 100,

      value: rc.weight,

      style: "width:70px",

      "aria-label": `weight ${rid}`
    });

    ruleInputs[rid] = {

      en,

      w,

      orig: rc
    };

    return h("tr", {},

      h("td", {}, en),

      h("td", {
        class: "mono"
      }, rid),

      h("td", {}, meta.name),

      h("td", {
        class: "small"
      }, meta.stage),

      h("td", {}, sevBadge(meta.severity)),

      h("td", {}, w),

      h("td", {
        class: "small muted"
      }, meta.default_weight)
    );
  });

  const listArea = key =>

    h("textarea", {

      "aria-label": key,

      rows: 3

    }, cfg[key].join("\n"));

  const lists = {

    protected_domains:
      listArea("protected_domains"),

    url_shorteners:
      listArea("url_shorteners"),

    suspicious_tlds:
      listArea("suspicious_tlds"),

    urgency_phrases:
      listArea("urgency_phrases")
  };

  const reason = h("input", {

    placeholder: "Reason for this change (required, recorded in audit log)",

    style: "width:100%",

    maxlength: 300
  });

  async function save() {

    const changes = {};

    const ts = +sus.value;

    const tp = +phi.value;

    if (

      ts !== cfg.thresholds.suspicious ||

      tp !== cfg.thresholds.phishing

    ) {

      changes.thresholds = {
        suspicious: ts,
        phishing: tp
      };
    }

    const rules = {};

    for (const [rid, x] of Object.entries(ruleInputs)) {

      if (

        x.en.checked !== x.orig.enabled ||

        +x.w.value !== x.orig.weight

      ) {

        rules[rid] = {

          enabled: x.en.checked,

          weight: +x.w.value
        };
      }
    }

    if (Object.keys(rules).length) {

      changes.rules = rules;
    }

    for (const [k, ta] of Object.entries(lists)) {

      const v = ta.value

        .split("\n")

        .map(s => s.trim())

        .filter(Boolean);

      if (
        JSON.stringify(v) !== JSON.stringify(cfg[k])
      ) {

        changes[k] = v;
      }
    }

    if (!Object.keys(changes).length) {

      return toast(
        "Nothing changed.",
        true
      );
    }

    if (reason.value.trim().length < 5) {

      return toast(
        "Please give a reason (5+ characters).",
        true
      );
    }

    const summary = JSON.stringify(
      changes,
      null,
      1
    ).slice(0, 600);

    if (!window.confirm(

      `Apply these rule changes as ruleset v${d.version + 1}?\n\n${summary}\n\nNew analyses will use the new rules. Existing results are kept.`

    )) {

      return;
    }

    try {

      const r = await api(

        "PUT",

        "/api/admin/rules",

        {

          changes,

          reason: reason.value.trim(),

          confirm: true
        }
      );

      toast(
        `Saved ruleset v${r.version} (${r.changes.length} change(s)).`
      );

      route();

    } catch (ex) {

      toast(ex.message, true);
    }
  }

  app.append(

    h("div", {
      class: "page-head"
    },

      h("div", {},

        h("h1", {},
          `Detection rules — v${d.version}`
        ),

        h("div", {
          class: "muted"
        },

          "Changes create a new, versioned ruleset. Every analysis records which version produced it."
        )
      ),

      h("button", {

        class: "primary",

        onclick: save

      }, "Save as new version")
    ),

    h("div", { class: "panel" },

      h("h2", {}, "Verdict thresholds"),

      h("div", { class: "row" },

        h("label", {

          for: "ts",

          style: "display:inline"

        }, "Suspicious at score ≥ "),

        sus,

        h("label", {

          for: "tp",

          style: "display:inline"

        }, "Phishing at score ≥ "),

        phi
      ),

      h("div", {

        class: "field",

        style: "margin-top:12px"

      }, reason)
    ),

    h("div", {

      class: "panel table-wrap"

    },

      h("h2", {}, "Rules"),

      h("table", {},

        h("thead", {},

          h("tr", {},

            [
              "On",
              "Rule ID",
              "Name",
              "Stage",
              "Severity",
              "Weight",
              "Default"
            ].map(x => h("th", {}, x))
          )
        ),

        h("tbody", {}, rows)
      )
    ),

    h("div", {

      class: "panel grid cols-2"

    },

      ...Object.entries(lists).map(([k, ta]) =>

        h("div", {},

          h("label", {},

            k.replaceAll("_", " ") +

            " (one per line)"
          ),

          ta
        )
      )
    ),

    h("div", { class: "panel" },

      h("h2", {}, "Change history"),

      h("table", {},

        h("thead", {},

          h("tr", {},

            [
              "Version",
              "Changed at",
              "By",
              "Reason"
            ].map(x => h("th", {}, x))
          )
        ),

        h("tbody", {},

          d.history.map(x =>

            h("tr", {},

              h("td", {}, `v${x.version}`),

              h("td", {
                class: "small"
              }, fmtDate(x.changed_at)),

              h("td", {}, x.changed_by),

              h("td", {}, x.reason)
            )
          )
        )
      )
    )
  );
}


/* Administrator: user management */

async function viewUsers() {

  let d;

  try {

    d = await api(
      "GET",
      "/api/admin/users"
    );

  } catch (ex) {

    app.append(
      h("p", {
        class: "error"
      }, ex.message)
    );

    return;
  }

  const un = h("input", {

    placeholder: "username",

    maxlength: 32,

    "aria-label": "username"
  });

  const pw = h("input", {

    type: "password",

    placeholder: "temporary password",

    "aria-label": "password",

    autocomplete: "new-password"
  });

  const role = h("select", {

    "aria-label": "role"

  },

    [
      "analyst",
      "viewer",
      "admin"
    ].map(r =>

      h("option", {
        value: r
      }, r)
    )
  );

  const update = async (u, body, question) => {

    if (!window.confirm(question)) {

      return;
    }

    try {

      await api(

        "PATCH",

        `/api/admin/users/${u.id}`,

        {
          ...body,
          confirm: true
        }
      );

      toast("User updated.");

      route();

    } catch (ex) {

      toast(ex.message, true);
    }
  };

  const rows = d.items.map(u => {

    const rs = h("select", {

      "aria-label": `role for ${u.username}`,

      onchange: e =>

        update(

          u,

          { role: e.target.value },

          `Change ${u.username}'s role to ${e.target.value}? Their sessions will be signed out.`
        )

    },

      [
        "admin",
        "analyst",
        "viewer"
      ].map(r =>

        h("option", {

          value: r,

          selected: r === u.role

        }, r)
      )
    );

    const locked =

      u.locked_until &&

      new Date(u.locked_until) > new Date();

    return h("tr", {},

      h("td", {}, u.username),

      h("td", {}, rs),

      h("td", {},

        u.active

          ? locked

            ? badge("s-medium", "locked")

            : badge("v-clean", "active")

          : badge("s-info", "disabled")
      ),

      h("td", {}, u.failed_attempts),

      h("td", {

        class: "small"

      }, fmtDate(u.created_at)),

      h("td", { class: "row" },

        u.active

          ? h("button", {

              class: "danger",

              onclick: () => update(

                u,

                { active: false },

                `Disable ${u.username}?`
              )

            }, "Disable")

          : h("button", {

              onclick: () => update(

                u,

                { active: true },

                `Re-enable ${u.username}?`
              )

            }, "Enable"),

        locked

          ? h("button", {

              onclick: () => update(

                u,

                { unlock: true },

                `Unlock ${u.username}?`
              )

            }, "Unlock")

          : null
      )
    );
  });

  app.append(

    h("div", {
      class: "page-head"
    },

      h("h1", {}, "Users")
    ),

    h("form", {

      class: "panel row",

      onsubmit: async e => {

        e.preventDefault();

        try {

          await api(

            "POST",

            "/api/admin/users",

            {
              username: un.value,
              password: pw.value,
              role: role.value
            }
          );

          toast(
            "User created (must change password at first login)."
          );

          route();

        } catch (ex) {

          toast(ex.message, true);
        }
      }

    },

      h("b", {}, "Add user"),

      un,

      pw,

      role,

      h("button", {

        class: "primary",

        type: "submit"

      }, "Create")
    ),

    h("div", {
      class: "panel table-wrap"
    },

      h("table", {},

        h("thead", {},

          h("tr", {},

            [
              "Username",
              "Role",
              "Status",
              "Failed logins",
              "Created",
              "Actions"
            ].map(x => h("th", {}, x))
          )
        ),

        h("tbody", {}, rows)
      )
    )
  );
}


/* Administrator: audit log */

async function viewAudit() {

  const f = {

    action: "",

    outcome: "",

    actor: "",

    target_id: ""
  };

  const tbody = h("tbody");

  const count = h("span", {
    class: "muted small"
  });

  const verifyOut = h("div");

  const inp = (k, ph) =>

    h("input", {

      placeholder: ph,

      "aria-label": ph,

      maxlength: 64,

      oninput: debounce(e => {

        f[k] = e.target.value.trim();

        load();

      }, 300)
    });

  async function load() {

    const qs = new URLSearchParams(

      Object.entries(f)
        .filter(([, v]) => v)
    );

    qs.set("limit", 200);

    try {

      const r = await api(
        "GET",
        "/api/admin/audit?" + qs
      );

      count.textContent =
        `${r.items.length} of ${r.total}`;

      const rows = r.items.map(e =>

        h("tr", {},

          h("td", {}, e.seq),

          h("td", {
            class: "small"
          }, fmtDate(e.ts)),

          h("td", {},
            e.actor_name || "system"
          ),

          h("td", {
            class: "mono"
          }, e.action),

          h("td", {},

            badge(

              e.outcome === "success"

                ? "v-clean"

                : e.outcome === "warning"

                  ? "s-medium"

                  : "v-phishing",

              e.outcome
            )
          ),

          h("td", {

            class: "mono small"

          },

            e.target_id

              ? `${e.target_type}:${e.target_id.slice(0, 12)}`

              : "—"
          ),

          h("td", {

            class: "mono small"

          }, JSON.stringify(e.details)),

          h("td", {

            class: "mono small",

            title: e.hash

          }, e.hash.slice(0, 12))
        )
      );

      tbody.replaceChildren(...rows);

    } catch (ex) {

      toast(ex.message, true);
    }
  }

  app.append(

    h("div", {
      class: "page-head"
    },

      h("div", {},

        h("h1", {}, "Audit log"),

        h("div", {
          class: "muted"
        },

          "Append-only and hash-chained. Rows cannot be edited or deleted through the application."
        )
      ),

      h("button", {

        class: "primary",

        onclick: async () => {

          try {

            const v = await api(
              "GET",
              "/api/admin/audit/verify"
            );

            verifyOut.replaceChildren(

              h("div", {

                class: v.valid ? "ok" : "error"

              },

                v.valid

                  ? `Chain intact: ${v.checked} events verified. Head hash ${v.head_hash.slice(0, 16)}…`

                  : `Chain BROKEN at event ${v.broken_at}: ${v.reason}`
              )
            );

            load();

          } catch (ex) {

            toast(ex.message, true);
          }
        }

      }, "Verify chain")
    ),

    verifyOut,

    h("div", {
      class: "panel"
    },

      h("div", {

        class: "row",

        style: "margin-bottom:10px"

      },

        inp("action", "action prefix e.g. case."),

        h("select", {

          "aria-label": "outcome",

          onchange: e => {

            f.outcome = e.target.value;

            load();
          }

        },

          [
            "",
            "success",
            "failure",
            "denied",
            "rejected",
            "warning"
          ].map(o =>

            h("option", {

              value: o

            }, o || "All outcomes")
          )
        ),

        inp("actor", "actor username"),

        inp("target_id", "target id"),

        h("span", {
          class: "spacer"
        }),

        count
      ),

      h("div", {
        class: "table-wrap"
      },

        h("table", {},

          h("thead", {},

            h("tr", {},

              [
                "#",
                "Time",
                "Actor",
                "Action",
                "Outcome",
                "Target",
                "Details (redacted)",
                "Hash"
              ].map(x => h("th", {}, x))
            )
          ),

          tbody
        )
      )
    )
  );

  load();
}


/* Administrator: system integrity */

async function viewHealth() {

  let d;

  try {

    d = await api(
      "GET",
      "/api/admin/health"
    );

  } catch (ex) {

    app.append(

      h("p", {
        class: "error"
      }, ex.message)
    );

    return;
  }

  const purgeId = h("input", {

    placeholder: "case ID whose raw evidence to purge",

    maxlength: 32,

    style: "width:320px",

    "aria-label": "case id"
  });

  const purgeReason = h("input", {

    placeholder: "reason",

    maxlength: 300,

    "aria-label": "reason"
  });

  app.append(

    h("div", {
      class: "page-head"
    },

      h("h1", {}, "System integrity")
    ),

    h("div", {
      class: "panel"
    },

      h("div", {

        class: d.ok ? "ok" : "error"

      },

        d.ok

          ? "All checks passed: audit chain intact and every retained evidence file matches its SHA-256."

          : "Integrity problems detected — see below."
      ),

      h("p", {},

        `Audit chain: ${d.audit_chain.valid ? "valid" : "BROKEN"} (${d.audit_chain.checked} events) · active ruleset v${d.ruleset_version} · ${d.stats.total} cases · mean decision latency ${d.stats.avg_latency_ms} ms`
      ),

      d.evidence_problems.length

        ? h("ul", {},

            d.evidence_problems.map(p =>

              h("li", {
                class: "mono"
              },

                `${p.case_id}: ${p.problem}`
              )
            )
          )

        : null
    ),

    h("div", {
      class: "panel"
    },

      h("h2", {},
        "Purge raw evidence (retention)"
      ),

      h("p", {
        class: "small muted"
      },

        "Deletes the stored .eml bytes for one case. The analysis, hashes and audit trail are kept. This cannot be undone; type the full case ID to confirm."
      ),

      h("div", {
        class: "row"
      },

        purgeId,

        purgeReason,

        h("button", {

          class: "danger",

          onclick: async () => {

            const typed = window.prompt(

              "Type the case ID again to confirm the purge:"
            );

            if (typed === null) {

              return;
            }

            try {

              await api(

                "POST",

                `/api/admin/cases/${encodeURIComponent(purgeId.value.trim())}/purge-evidence`,

                {

                  confirm_case_id: typed.trim(),

                  reason: purgeReason.value.trim()
                }
              );

              toast("Evidence purged.");

              route();

            } catch (ex) {

              toast(ex.message, true);
            }
          }

        }, "Purge")
      )
    )
  );
}


/* Debounce utility */

function debounce(fn, ms) {

  let t;

  return (...a) => {

    clearTimeout(t);

    t = setTimeout(
      () => fn(...a),
      ms
    );
  };
}


/* Aggregate ML performance dashboard */

async function viewPerformance() {

  let data;

  try {

    data = await api(
      "GET",
      "/api/ml/performance"
    );

  } catch (ex) {

    app.append(
      h("p", { class: "error" }, ex.message)
    );

    return;
  }

  const active = data.active_model;

  const benchmark = data.url_benchmark;

  const email = data.email_benchmark;

  const current = email.current || {};

  const pct = value =>
    value == null
      ? "N/A"
      : (Number(value) * 100).toFixed(2) + "%";

  const num = value =>
    value == null
      ? "N/A"
      : Number(value).toLocaleString();

  const ms = value =>
    value == null
      ? "N/A"
      : Number(value).toFixed(2) + " ms";

  const line = (label, value) =>
    h("p", {},
      h("b", {}, label + ": "),
      value ?? "N/A"
    );

  const stat = (label, value) =>
    h("div", { class: "panel stat" },

      h("div", {
        class: "muted small"
      }, label),

      h("div", {
        class: "n"
      }, value)
    );

  function makeTable(headers, rows) {

    return h("div", { class: "table-wrap" },

      h("table", {},

        h("thead", {},

          h("tr", {},
            headers.map(x => h("th", {}, x))
          )
        ),

        h("tbody", {},

          rows.length

            ? rows.map(row =>

                h("tr", {},
                  row.map(value =>

                    h("td", {}, value ?? "N/A")
                  )
                )
              )

            : h("tr", {},

                h("td", {

                  colspan: headers.length,

                  class: "muted"

                }, "No evaluation results available.")
              )
        )
      )
    );
  }

  const selected = benchmark.models.find(

    model => model.model_name ===
      benchmark.selected_candidate

  ) || {};

  app.append(

    h("div", { class: "page-head" },

      h("div", {},

        h("h1", {}, "ML Performance"),

        h("p", { class: "muted" },

          "Saved experimental results and current model deployment."
        )
      ),

      h("button", {
        onclick: () => route()
      }, "Refresh")
    )
  );

  for (const warning of data.warnings || []) {

    app.append(

      h("p", {
        class: "error"
      }, warning)
    );
  }

  app.append(

    h("div", { class: "panel" },

      h("h2", {}, "Active model"),

      line(
        "Status",
        active.status
      ),

      line(
        "Model",
        active.model_name
      ),

      line(
        "Model version",
        active.model_version
      ),

      line(
        "Policy version",
        active.policy_version
      ),

      line(
        "Training dataset",
        active.training_dataset
      ),

      line(
        "Input features",
        active.feature_count
      ),

      line(
        "Decision trees",
        active.tree_count
      ),

      line(
        "Decision threshold",
        pct(active.threshold)
      ),

      line(
        "Decision mode",
        "Rule-led, ML advisory only"
      ),

      h("p", { class: "mono small" },

        "Model SHA-256: " +

        (active.model_sha256 || "N/A")
      )
    )
  );

  app.append(

    h("div", { class: "panel" },

      h("h2", {}, "Held-out URL evaluation"),

      h("p", { class: "small muted" },

        "Common domain-disjoint Hannousse test partition. " +

        "The original Random Forest is an external-transfer baseline."
      ),

      h("div", { class: "grid cols-4" },

        stat(
          "Accuracy",
          pct(selected.accuracy)
        ),

        stat(
          "F1 score",
          pct(selected.f1)
        ),

        stat(
          "ROC-AUC",
          pct(selected.roc_auc)
        ),

        stat(
          "False-positive rate",
          pct(selected.false_positive_rate)
        )
      ),

      makeTable(

        [
          "Partition",
          "URLs",
          "Legitimate",
          "Phishing",
          "Unique domains"
        ],

        Object.entries(
          benchmark.splits || {}
        ).map(([name, values]) => [

          name,

          num(values.samples),

          num(values.legitimate),

          num(values.phishing),

          num(values.unique_domains)
        ])
      )
    )
  );

  app.append(

    h("div", { class: "panel" },

      h("h2", {}, "Model comparison"),

      makeTable(

        [
          "Model",
          "Accuracy",
          "Precision",
          "Recall",
          "F1",
          "ROC-AUC",
          "FPR",
          "FNR"
        ],

        benchmark.models.map(m => [

          m.label,

          pct(m.accuracy),

          pct(m.precision),

          pct(m.recall),

          pct(m.f1),

          pct(m.roc_auc),

          pct(m.false_positive_rate),

          pct(m.false_negative_rate)
        ])
      )
    )
  );

  const bars = h("div");

  for (const model of benchmark.models) {

    const percentage = Math.max(

      0,

      Math.min(
        100,
        Number(model.accuracy || 0) * 100
      )
    );

    bars.append(

      h("p", {},

        model.label +

        " — " +

        pct(model.accuracy)
      ),

      h("div", {

        style:
          "height:12px;" +
          "background:#ddd;" +
          "border-radius:4px;" +
          "margin-bottom:12px;"

      },

        h("div", {

          style:

            "height:12px;" +

            "border-radius:4px;" +

            "background:#527da5;" +

            "width:" + percentage + "%;"
        })
      )
    );
  }

  app.append(

    h("div", { class: "panel" },

      h("h2", {}, "Accuracy comparison"),

      bars
    )
  );

  app.append(

    h("div", { class: "panel" },

      h("h2", {},
        "Selected model confusion matrix"
      ),

      makeTable(

        [
          "Actual / Predicted",
          "Legitimate",
          "Phishing"
        ],

        [

          [
            "Legitimate",
            num(selected.tn),
            num(selected.fp)
          ],

          [
            "Phishing",
            num(selected.fn),
            num(selected.tp)
          ]
        ]
      )
    )
  );

  app.append(

    h("div", { class: "panel" },

      h("h2", {},
        "URL subgroup performance"
      ),

      makeTable(

        [
          "Subgroup",
          "Samples",
          "Legitimate",
          "Phishing",
          "Accuracy",
          "F1",
          "FPR",
          "FNR"
        ],

        benchmark.subgroups.map(s => [

          s.subgroup.replaceAll("_", " "),

          num(s.samples),

          num(s.legitimate),

          num(s.phishing),

          pct(s.accuracy),

          pct(s.f1),

          pct(s.false_positive_rate),

          pct(s.false_negative_rate)
        ])
      ),

      h("p", { class: "small muted" },

        "Subgroup analysis identifies structural weaknesses " +

        "that aggregate accuracy may conceal."
      )
    )
  );

  app.append(

    h("div", { class: "panel" },

      h("h2", {}, "Email policy experiments"),

      h("p", { class: "small muted" },

        "Synthetic email corpus. These results must not be " +

        "interpreted as production email detection accuracy."
      ),

      makeTable(

        [
          "Method",
          "Emails",
          "Accuracy",
          "Precision",
          "Recall",
          "F1",
          "FP",
          "FN"
        ],

        email.policies.map(p => [

          p.label,

          num(p.samples),

          pct(p.accuracy),

          pct(p.precision),

          pct(p.recall),

          pct(p.f1),

          num(p.fp),

          num(p.fn)
        ])
      )
    )
  );

  app.append(

    h("div", { class: "panel" },

      h("h2", {}, "Current email evaluation"),

      h("div", { class: "grid cols-2" },

        h("div", {},

          line(
            "Total emails",
            num(current.total_emails)
          ),

          line(
            "ML-scored emails",
            num(current.covered_emails)
          ),

          line(
            "ML abstentions",
            num(current.abstentions)
          ),

          line(
            "Analyzed URLs",
            num(current.analyzed_urls)
          ),

          line(
            "Raw ML warning emails",
            num(current.raw_warning_emails)
          ),

          line(
            "Rule/ML signal differences",
            num(current.signal_differences)
          ),

          line(
            "Escalation-eligible URLs",
            num(current.eligible_urls)
          ),

          line(
            "Analyst review rate",
            pct(current.review_rate)
          )
        ),

        h("div", {},

          line(
            "Raw ML email accuracy",
            pct(current.raw_ml_metrics?.accuracy)
          ),

          line(
            "Raw ML email F1",
            pct(current.raw_ml_metrics?.f1)
          ),

          line(
            "Raw ML email false-positive rate",
            pct(
              current.raw_ml_metrics?.false_positive_rate
            )
          ),

          line(
            "Mean pipeline latency",
            ms(current.pipeline_mean_ms)
          ),

          line(
            "P95 pipeline latency",
            ms(current.pipeline_p95_ms)
          ),

          line(
            "Mean ML latency",
            ms(current.ml_mean_ms)
          ),

          line(
            "P95 ML latency",
            ms(current.ml_p95_ms)
          )
        )
      )
    )
  );

  app.append(

    h("div", { class: "panel" },

      h("h2", {}, "Evaluation limitations"),

      h("ul", {},

        data.limitations.map(item =>

          h("li", {}, item)
        )
      )
    )
  );
}

/* Observed indicators and related-case investigation */

function iocTab(caseId) {

  const root = h("div", {},

    h("p", {
      class: "muted"
    }, "Loading observed indicators...")
  );

  const endpoint =

    `/api/cases/${encodeURIComponent(caseId)}/iocs`;

  const typeNames = {

    domain: "Domain / host",

    url_domain_group: "URL domain group",

    ip: "IP address",

    url_sha256: "Normalized URL SHA-256",

    attachment_sha256: "Attachment SHA-256",

    message_id_sha256: "Message-ID SHA-256",

    evidence_sha256: "Email evidence SHA-256"
  };

  const typeName = type =>

    typeNames[type] || type;

  const label = value =>

    String(value).replaceAll("_", " ");

  const line = (name, value) =>

    h("p", {},

      h("b", {}, name + ": "),

      String(value ?? "N/A")
    );

  const stat = (name, value) =>

    h("div", { class: "panel stat" },

      h("div", {
        class: "muted small"
      }, name),

      h("div", {
        class: "n"
      }, value)
    );

  async function load() {

    root.replaceChildren(

      h("p", {
        class: "muted"
      }, "Loading observed indicators...")
    );

    try {

      const data = await api(
        "GET",
        endpoint
      );

      const correlation = data.correlation;

      const indicators = data.indicators || [];

      const related = correlation.related_cases || [];

      root.replaceChildren(

        h("div", { class: "page-head" },

          h("div", {},

            h("h3", {},
              "Observed forensic indicators"
            ),

            h("p", {
              class: "small muted"
            },

              "Structured evidence extracted from the stored analysis. " +

              "An observed indicator is not necessarily malicious."
            )
          ),

          h("div", { class: "row" },

            h("button", {
              onclick: load
            }, "Refresh"),

            h("a", {

              class: "btn",

              href: endpoint + "?download=true"

            }, "Export IOC JSON")
          )
        ),

        h("div", { class: "grid cols-4" },

          stat(
            "Unique indicators",
            data.indicator_count
          ),

          stat(
            "Cases scanned",
            correlation.cases_scanned
          ),

          stat(
            "Related cases",
            correlation.matched_cases
          ),

          stat(
            "Matches displayed",
            correlation.returned_cases
          )
        )
      );

      const rows = indicators.map(item =>

        h("tr", {},

          h("td", {},

            typeName(item.type)
          ),

          h("td", {

            class: "mono",

            style: "word-break:break-all"

          }, item.value),

          h("td", {},

            item.sources.map(source =>

              h("span", {
                class: "tag"
              }, label(source))
            )
          )
        )
      );

      root.append(

        h("div", { class: "panel" },

          h("h3", {}, "Indicator inventory"),

          h("p", {
            class: "small muted"
          },

            "Domains and IP addresses are defanged. " +

            "URL paths, query parameters, email bodies " +

            "and mailbox addresses are not included."
          ),

          h("div", { class: "table-wrap" },

            h("table", {},

              h("thead", {},

                h("tr", {},

                  h("th", {}, "Indicator type"),

                  h("th", {}, "Observed value"),

                  h("th", {}, "Evidence sources")
                )
              ),

              h("tbody", {},

                rows.length

                  ? rows

                  : h("tr", {},

                      h("td", {

                        colspan: 3,

                        class: "muted"

                      }, "No supported indicators found.")
                    )
              )
            )
          )
        )
      );

      const matchesPanel = h("div", {

        class: "panel"

      },

        h("h3", {}, "Related cases"),

        h("p", {
          class: "small muted"
        },

          "Cases are matched using exact indicator values " +

          "of the same type. Match counts are not risk " +

          "scores or proof of a common attacker."
        ),

        correlation.scan_truncated

          ? h("p", { class: "error" },

              `The scan was limited to ${correlation.scan_limit} comparison cases. ` +

              "Additional cases may remain unexamined."
            )

          : null,

        correlation.matched_cases >
          correlation.returned_cases

          ? h("p", { class: "small muted" },

              `Showing ${correlation.returned_cases} of ` +

              `${correlation.matched_cases} matched cases.`
            )

          : null
      );

      if (!related.length) {

        matchesPanel.append(

          h("p", {
            class: "muted"
          },

            "No shared indicators were found among " +

            "the scanned cases."
          )
        );
      }

      for (const match of related) {

        const evidenceRows =

          match.shared_indicators.map(item =>

            h("tr", {},

              h("td", {},

                typeName(item.type)
              ),

              h("td", {

                class: "mono",

                style: "word-break:break-all"

              }, item.value)
            )
          );

        matchesPanel.append(

          h("div", {

            class: "finding info"

          },

            h("div", { class: "row" },

              h("b", {},

                `${match.shared_count} shared indicator(s)`
              ),

              verdictBadge(
                match.rule_verdict
              ),

              h("span", {
                class: "spacer"
              }),

              h("a", {

                class: "btn",

                href: `#/case/${encodeURIComponent(match.case_id)}`

              }, "Open case")
            ),

            h("p", {
              class: "mono small"
            },

              "Case ID: " + match.case_id
            ),

            line(

              "Created",

              fmtDate(match.created_at)
            ),

            h("details", {},

              h("summary", {},
                "View shared evidence"
              ),

              h("div", { class: "table-wrap" },

                h("table", {},

                  h("thead", {},

                    h("tr", {},

                      h("th", {}, "Indicator type"),

                      h("th", {}, "Shared value")
                    )
                  ),

                  h("tbody", {}, evidenceRows)
                )
              ),

              match.shared_count >
                match.shared_indicators.length

                ? h("p", {
                    class: "small muted"
                  },

                    "Additional shared indicators were " +

                    "omitted because of response limits."
                  )

                : null
            )
          )
        );
      }

      root.append(matchesPanel);

      root.append(

        h("div", { class: "panel" },

          h("h3", {},
            "Investigation limitations"
          ),

          line(
            "IOC module version",
            data.ioc_version
          ),

          line(
            "Generated",
            fmtDate(data.generated_at)
          ),

          h("p", {
            class: "mono small"
          },

            "Source analysis ID: " +

            data.analysis_id
          ),

          h("ul", {},

            (data.limitations || []).map(item =>

              h("li", {}, item)
            )
          )
        )
      );

    } catch (ex) {

      root.replaceChildren(

        h("p", {
          class: "error"
        }, ex.message),

        h("button", {
          onclick: load
        }, "Retry")
      );
    }
  }

  load();

  return root;
}

boot();
