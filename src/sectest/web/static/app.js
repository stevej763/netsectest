// sectest dashboard. No build step. Everything from a scan is untrusted (banners, hostnames),
// so the page is built from DOM nodes and text, never from HTML strings.

const $ = (sel) => document.querySelector(sel);
const main = $("#main");
const SEVERITIES = ["critical", "high", "medium", "low"];
const RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
const CHECKS = {
  lan: ["LAN sweep", "Hosts, open ports, service versions"],
  external: ["External exposure", "What the internet can reach on your WAN IP"],
  subdomains: ["Subdomains", "DNS + certificate logs, proxy routing"],
  traffic: ["Traffic capture", "Listens for plaintext logins, DNS bypass, rogue DHCP"],
};
const SOON = [["TLS & headers", "Certs, ciphers, HSTS, CSP"], ["Proxy bypass", "Direct-IP access, host-header tricks"],
  ["Default logins", "Tries vendor defaults; may lock accounts"]];
const DAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];

function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (["class", "for", "role", "scope", "colspan", "rows"].includes(k) || k.includes("-")) el.setAttribute(k, v);
    else el[k] = v;
  }
  el.append(...solid(kids));
  return el;
}
const solid = (kids) => kids.flat(Infinity).filter((k) => k != null && k !== false);
const put = (el, ...kids) => el.replaceChildren(...solid(kids));
const cap = (s) => s[0].toUpperCase() + s.slice(1);
const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;
const chip = (kind, text) => h("span", { class: `chip ${kind}` }, text ?? cap(kind));
const target = (t) => t.replace(/\/tcp$/, "");

async function api(path, body, method = body === undefined ? "GET" : "POST") {
  const res = await fetch("/api/" + path, {
    method, headers: { "X-Sectest": "1", ...(body === undefined ? {} : { "Content-Type": "application/json" }) },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const out = await res.json().catch(() => ({}));
  // the session ended (signed out elsewhere, expired, password changed): back to the sign-in page
  if (res.status === 401 && !path.startsWith("auth/")) { signedOut("Your session ended. Sign in again."); throw SIGNED_OUT; }
  if (!res.ok) throw new Error(out.error || `Request failed (${res.status})`);
  return out;
}

// Load data for a page. If the user has moved on by the time it arrives, the page must not draw.
let visit = 0;
const STALE = Symbol("stale");
const SIGNED_OUT = Symbol("signed out");
async function load(path) {
  const mine = visit;
  const out = await api(path);
  if (mine !== visit) throw STALE;
  return out;
}

let toastTimer;
function toast(text, bad = false) {
  const t = $("#toast");
  t.textContent = text;
  t.className = "on" + (bad ? " bad" : "");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (t.className = ""), 6000);
}
const attempt = (fn) => async (...args) => {
  try { await fn(...args); } catch (e) { if (e !== STALE && e !== SIGNED_OUT) toast(e.message, true); }
};

function when(iso) {
  const d = new Date(iso), today = new Date();
  const time = d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  const days = Math.round((new Date(today).setHours(0, 0, 0, 0) - new Date(d).setHours(0, 0, 0, 0)) / 864e5);
  if (days === 0) return `today at ${time}`;
  if (days === 1) return `yesterday at ${time}`;
  return `${d.toLocaleDateString([], { day: "numeric", month: "short", year: days > 300 ? "numeric" : undefined })} at ${time}`;
}
function age(iso) {
  const days = Math.floor((Date.now() - new Date(iso)) / 864e5);
  if (days < 1) return "Today";
  if (days < 7) return plural(days, "day") + " ago";
  if (days < 60) return plural(Math.floor(days / 7), "week") + " ago";
  return plural(Math.floor(days / 30), "month") + " ago";
}
function duration(run) {
  const min = Math.round((new Date(run.finished) - new Date(run.started)) / 6e4);
  return min < 1 ? "under a minute" : min < 90 ? `${min} min` : `${(min / 60).toFixed(1)} hours`;
}
const nextText = (iso) => {
  const d = new Date(iso);
  return `${d.toLocaleDateString([], { weekday: "long" })} ${d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}`;
};

function header(title, sub, ...actions) {
  return h("header", { class: "head" }, h("div", {}, h("h1", {}, title), h("p", {}, sub)), ...actions);
}
const table = (heads, rows) => h("div", { class: "scroll" }, h("table", {},
  h("thead", {}, h("tr", {}, heads.map((t) => h("th", { scope: "col" }, t)))), h("tbody", {}, rows)));

// ------------------------------------------------------------------ state
let status = { current: null, last_retest: null };
let config = null;
let view = {}; // hooks of the page on screen: { onStatus, onScanEnd }

async function refreshNav() {
  const [c, f] = await Promise.all([api("config"), api("findings")]);
  config = c;
  $("#nav-count").textContent = f.findings.filter((x) => x.state === "open" && x.severity !== "info").length;
  const s = c.scope;
  put($("#nav-scope"), h("b", {}, "Scope locked"),
    ...[...s.networks, ...s.public_ips, ...s.domains.map((d) => "*." + d)].map((x) => h("div", {}, x)));
}

let pollTimer, running = null; // the run we are waiting on: { id, kind }
async function launch(path, body, kind) {
  running = { id: (await api(path, body)).id, kind };
  await poll();
}
async function poll() {
  clearTimeout(pollTimer);
  if (!signedIn) return;
  try {
    status = await api("status");
    const cur = status.current;
    $("#nav-scan").textContent = cur ? (cur.kind === "retest" ? "re-testing" : `${cur.progress}%`) : "";
    const before = running;
    running = cur && { id: cur.id, kind: cur.kind };
    if (before && before.id !== cur?.id) {
      const r = status.last_retest;
      if (r?.run === before.id) toast(r.text, r.outcome === "unknown");
      else if (before.kind !== "retest") toast("Scan finished");
      await refreshNav();
      await view.onScanEnd?.(before);
    }
    view.onStatus?.();
  } catch (e) { /* server briefly away: keep polling */ }
  clearTimeout(pollTimer);
  if (signedIn) pollTimer = setTimeout(poll, status.current ? 1500 : 10000);
}

// --------------------------------------------------------------- overview
async function overview() {
  const o = await load("overview");
  const run = o.last_run;
  if (!run) {
    put(main, header("Overview", "Nothing scanned yet."),
      h("section", { class: "card empty" }, h("h2", {}, "Run your first scan"),
        h("p", {}, "It lists what is on your network and what the internet can reach, then grades it."),
        h("p", {}, h("br"), h("a", { class: "btn primary", href: "#/scan" }, "Run scan"))));
    return;
  }
  const g = o.grade, s = o.surface;
  const ended = { done: "finished", failed: "failed", stopped: "was stopped", interrupted: "was interrupted" }[run.status] || run.status;
  const problems = run.checks.filter((c) => c.error);
  const missing = Object.keys(CHECKS).filter((c) => c !== "traffic" && !o.coverage[c]).map((c) => CHECKS[c][0]);
  const ports = s.wan.flatMap((w) => w.ports), odd = ports.filter((p) => !p.expected);
  const trend = !g.previous ? "First graded scan" : g.previous === g.letter ? "Same as last scan"
    : `${g.previous > g.letter ? "Up" : "Down"} from ${g.previous} last scan`;

  put(main, 
    header("Overview", `Last scan ${ended} ${when(run.finished)}, took ${duration(run)}. ` +
      (o.next ? `Next scheduled run ${nextText(o.next)}.` : "No scheduled runs."),
      h("a", { class: "btn", href: "/api/report", download: "" }, "Export report"),
      h("a", { class: "btn primary", href: "#/scan" }, "Run scan")),
    problems.length > 0 && h("div", { class: "note bad" }, problems.map((c) => h("div", {}, `${CHECKS[c.name][0]}: ${c.error}`))),
    missing.length > 0 && h("div", { class: "note" }, `Not scanned yet: ${missing.join(", ")}. The grade only covers what has been scanned.`),
    h("section", { class: "tiles", "aria-label": "Summary" },
      h("div", { class: "card row" }, h("div", { class: `grade g-${g.letter}` }, g.letter || "–"),
        h("div", { style: "flex:1" }, h("div", { class: "mid muted" }, "Posture grade"), h("div", {}, g.letter ? trend : "No completed scan"),
          h("div", { class: "small muted" }, g.letter ? g.reason : ""))),
      h("div", { class: "card" }, h("div", { class: "mid muted" }, "Open findings"), h("div", { class: "big" }, o.open),
        h("div", { class: "bar", "aria-hidden": "true" }, SEVERITIES.filter((x) => o.counts[x]).map((x) => {
          const d = h("div", { class: x }); d.style.flex = o.counts[x]; return d; })),
        h("div", { class: "row small muted" }, SEVERITIES.map((x) => h("span", {}, `${o.counts[x]} ${x}`)))),
      h("div", { class: "card" }, h("div", { class: "mid muted" }, "Reachable from internet"),
        s.external_scanned ? [h("div", { class: "big" }, ports.length, h("span", { class: "muted mid" }, ports.length === 1 ? " port" : " ports")),
          h("div", { class: "mid" }, `${ports.length - odd.length} expected · `, odd.length
            ? h("span", { class: "warn" }, `${odd.length} unexpected (${odd.map((p) => p.port).join(", ")})`) : "0 unexpected"),
          h("div", { class: "small muted" }, "TCP only, as seen from this machine")]
          : [h("div", { class: "big" }, "–"), h("div", { class: "mid muted" }, "Run an external scan to find out")]),
      h("div", { class: "card" }, h("div", { class: "mid muted" }, "Since last scan"),
        o.first_run ? [h("div", { class: "big" }, "–"), h("div", { class: "mid muted" }, "Changes show up after your second scan")]
          : h("div", { class: "row", style: "gap:20px" }, [["+", run.new, "new"], ["−", run.fixed, "resolved"], ["", run.unchanged, "unchanged"]]
            .map(([sign, n, label]) => h("div", {}, h("div", { class: "big" + (n && label === "new" ? " warn" : "") }, n ? sign + n : "0"),
              h("div", { class: "small muted" }, label)))))),
    surface(s),
    dnsNames(o.dns),
    h("section", { class: "card" }, h("div", { class: "row" }, h("h2", {}, "Fix these first"),
      h("a", { class: "push mid", href: "#/findings" }, `All ${plural(o.open, "finding")}`)),
      o.top.length ? table(["Severity", "Finding", "Target", "First seen", "Status"], o.top.map((f) => findingRow(f, run)))
        : h("p", { class: "empty" }, "Nothing open.")));
  view = { onScanEnd: overview };
}

function findingRow(f, run) {
  const testing = status.current?.finding === f.id;
  return h("tr", {}, h("td", {}, chip(f.severity)), h("th", { scope: "row" }, h("a", { href: `#/findings/${f.id}`, style: "color:inherit" }, f.title)),
    h("td", { class: "mono mid" }, target(f.target)),
    h("td", { class: "muted" }, age(f.first_seen), " ", f.new_in_run === run.id && chip("", "new")), h("td", {}, testing ? "Re-testing…" : "Open"));
}

function surface(s) {
  const arrow = () => h("div", { class: "arrow", "aria-hidden": "true" }, "→");
  const badge = (x) => x.worst ? chip(x.worst, `${x.count} ${{ critical: "crit", medium: "med" }[x.worst] || x.worst}`) : chip("ok", "clean");
  const wan = s.wan.length ? s.wan.map((w) => h("div", { class: "node" }, h("b", {}, "Router / WAN"), h("div", { class: "mono small muted" }, w.address),
    h("div", { class: "row" }, w.ports.map((p) => p.expected ? chip("ok mono", `${p.port} ok`)
      : h("a", { href: `#/findings/${p.finding || ""}` }, chip("high mono", `${p.port} unexpected`))),
      w.unseen.map((p) => h("span", { title: "On your expected list, but this TCP scan did not see it open. UDP ports always show like this." },
        chip("info mono", `${p} not seen`))))))
    : h("div", { class: "node" }, h("b", {}, "Router / WAN"), h("div", { class: "small muted" }, "Not scanned yet"));
  const odd = s.wan.flatMap((w) => w.ports.filter((p) => !p.expected).map((p) => ({ ...p, address: w.address })));
  return h("section", { class: "card" },
    h("div", { class: "row", style: "margin-bottom:16px" }, h("h2", {}, "Attack surface"), h("span", { class: "mid muted" }, "What sits between the internet and your services")),
    h("div", { class: "map" },
      h("div", { class: "col" }, h("div", { class: "node" }, h("b", {}, "Internet"), h("div", { class: "mono small muted" }, "any source"))), arrow(),
      h("div", { class: "col" }, wan), arrow(),
      h("div", { class: "col" },
        s.proxy ? h("div", { class: "node proxy" }, h("div", { class: "top" }, h("b", {}, s.proxy.name), s.proxy.count != null && badge(s.proxy)),
          h("div", { class: "mono small muted" }, s.proxy.address))
          : h("div", { class: "node" }, h("b", {}, "Reverse proxy"), h("div", { class: "small muted" }, "Set network.reverse_proxy in config.yaml to show it")),
        s.vpn && h("div", { class: "node" }, h("b", {}, s.vpn === 51820 ? "WireGuard VPN" : "OpenVPN"), h("div", { class: "mono small muted" }, `port ${s.vpn}`))), arrow(),
      h("div", { class: "hosts" }, s.hosts.length ? s.hosts.map((x) => h("a", { class: "node" + (x.worst === "critical" ? " crit" : ""), href: `#/findings?q=${encodeURIComponent(x.address)}` },
        h("div", { class: "top" }, h("span", {}, x.name), badge(x)), x.name !== x.address && h("div", { class: "mono small muted" }, x.address)))
        : h("div", { class: "node muted" }, s.lan_scanned ? "No other hosts found" : "LAN not scanned yet"),
        s.more > 0 && h("a", { class: "node", href: "#/assets" }, `${s.more} more`))),
    odd.map((p) => h("div", { class: "note bad", style: "margin-top:14px" }, `Port ${p.port} on ${p.address} is open to the internet and isn't on your expected list. `,
      p.finding && h("a", { href: `#/findings/${p.finding}` }, "See finding"))));
}

// Public DNS names that lead to this network, from the latest subdomain scan of each domain.
function dnsNames(d) {
  if (!d.configured) return null;
  const head = h("div", { class: "row", style: "margin-bottom:12px" }, h("h2", {}, "Names pointing at your network"),
    d.checked && h("span", { class: "mid muted" }, `Public DNS, as of ${when(d.checked)}`));
  if (!d.scanned) {
    return h("section", { class: "card" }, head, h("p", { class: "muted" }, "Run a subdomain scan to see which of your hostnames lead here."));
  }
  const others = [d.elsewhere && `${plural(d.elsewhere, "other name")} point${d.elsewhere === 1 ? "s" : ""} elsewhere (hosted services)`,
    d.unresolved && `${plural(d.unresolved, "name")} in certificate logs no longer resolve${d.unresolved === 1 ? "s" : ""}`,
    d.missing.length && `Not scanned yet: ${d.missing.join(", ")}`].filter(Boolean);
  const rows = d.names.map((n) => h("tr", {},
    h("th", { scope: "row", class: "mono mid" }, h("a", { href: `#/findings?q=${encodeURIComponent(n.name)}`, style: "color:inherit" }, n.name),
      n.cname.length > 0 && h("div", { class: "small muted" }, `via ${n.cname.join(" → ")}`)),
    h("td", {}, h("div", { class: "lines" }, n.points.map((p) => h("div", {}, h("span", { class: "mono mid" }, p.address),
      p.mine ? h("span", { class: "small muted" }, p.label) : chip("info", "not yours"))))),
    h("td", { class: "small muted" }, { ct: "Certificate logs", bruteforce: "Guessed" }[n.source] || ""),
    h("td", {}, n.worst ? chip(n.worst, `${n.count} ${n.worst}`) : chip("ok", "clean"))));
  return h("section", { class: "card" }, head,
    rows.length ? table(["Name", "Points to", "Found in", "Findings"], rows)
      : h("p", { class: "muted" }, "No public names point at your WAN IP, proxy or LAN."),
    others.length > 0 && h("p", { class: "small muted", style: "margin-top:10px" }, others.join(" · ")));
}

// --------------------------------------------------------------- findings
const filters = { state: "open", min: "low", scanner: "", group: false, q: "" };
async function findings(selected, query) {
  if (query.has("q")) Object.assign(filters, { q: query.get("q"), state: "open", min: "low", scanner: "" });
  let rows = (await load("findings")).findings;
  const count = (st) => rows.filter((f) => f.state === st && f.severity !== "info").length;
  const list = h("section", { class: "card wide", style: "padding:4px 8px", "aria-label": "Findings list" });
  const detail = h("aside", { class: "card side stack", "aria-label": "Finding detail" });
  const pills = h("div", { class: "row", role: "group", "aria-label": "Filters" });
  const head = h("div", {});

  const visible = () => rows.filter((f) => f.state === filters.state && RANK[f.severity] >= RANK[filters.min]
    && (!filters.scanner || f.scanner === filters.scanner)
    && `${f.title} ${f.target} ${f.host_name} ${f.check}`.toLowerCase().includes(filters.q.toLowerCase()));

  function draw() {
    put(head, header("Findings", `${count("open")} open · ${count("expected")} marked expected · ${count("fixed")} fixed in the last 90 days`));
    put(pills, 
      ...["open", "expected", "snoozed", "fixed"].map((st) => h("button", { class: "pill", "aria-pressed": String(filters.state === st),
        onclick: () => { filters.state = st; draw(); } }, `${cap(st)} ${count(st)}`)),
      h("span", { class: "sep", "aria-hidden": "true" }),
      select("Severity", filters.min, [["low", "Severity: All"], ["medium", "Severity: Medium and up"], ["high", "Severity: High and up"], ["critical", "Severity: Critical"], ["info", "Include info"]], (v) => (filters.min = v)),
      select("Source", filters.scanner, [["", "Source: All checks"], ...Object.entries(CHECKS).map(([k, v]) => [k, `Source: ${v[0]}`])], (v) => (filters.scanner = v)),
      h("button", { class: "pill", "aria-pressed": String(filters.group), onclick: () => { filters.group = !filters.group; draw(); } }, "Group by host"));
    drawList();
  }
  function select(label, value, options, set) {
    return h("select", { class: "pill", "aria-label": label, onchange: (e) => { set(e.target.value); draw(); } },
      options.map(([v, t]) => h("option", { value: v, selected: v === value }, t)));
  }
  function drawList() {
    let shown = visible(), lastHost = null;
    if (filters.group) shown = [...shown].sort((a, b) => a.host.localeCompare(b.host, undefined, { numeric: true }) || RANK[b.severity] - RANK[a.severity]);
    const body = [];
    for (const f of shown) {
      if (filters.group && f.host !== lastHost) {
        lastHost = f.host;
        body.push(h("tr", { class: "group" }, h("th", { colspan: 3, scope: "colgroup" }, f.host_name ? `${f.host_name} · ${f.host}` : f.host)));
      }
      const go = () => { location.hash = `#/findings/${f.id}`; };
      body.push(h("tr", { class: "pick", "aria-selected": String(f.id === selected), onclick: go }, h("td", {}, chip(f.severity)),
        h("th", { scope: "row" }, h("button", { class: "rowbtn" }, f.title, h("div", { class: "small muted", style: "font-weight:400" }, `${CHECKS[f.scanner][0]} · ${age(f.first_seen).toLowerCase()}`))),
        h("td", { class: "mono mid" }, target(f.target))));
    }
    put(list, body.length ? table(["Severity", "Finding", "Target"], body) : h("div", { class: "empty" }, "Nothing matches these filters."));
  }
  async function drawDetail() {
    if (!selected) { put(detail, h("p", { class: "muted" }, "Pick a finding to see why it matters and how to fix it.")); return; }
    let f;
    try { f = await load(`findings/${selected}`); } catch (e) { if (e === STALE) throw e; put(detail, h("p", { class: "muted" }, "This finding no longer exists.")); return; }
    const busy = status.current, mine = busy?.finding === f.id;
    const act = (action, body = {}) => attempt(async () => { await api(`findings/${f.id}/${action}`, body); await reload(); });
    put(detail, 
      h("div", { class: "row" }, chip(f.severity), f.state !== "open" ? chip(f.state === "fixed" ? "ok" : "info", cap(f.state)) : age(f.last_new) === "Today" && chip("", "New today"),
        h("span", { class: "small muted mono push" }, f.check)),
      h("h2", { style: "font-size:20px;margin:0" }, f.title),
      h("div", { class: "mono mid" }, target(f.target), f.host_name && ` · ${f.host_name}`),
      (f.why || f.detail) && h("div", {}, h("h3", {}, "Why it matters"), h("p", {}, f.why || f.detail)),
      h("div", {}, h("h3", {}, "Evidence"), h("pre", { tabIndex: 0 }, evidence(f))),
      f.fix.length > 0 && h("div", {}, h("h3", {}, "How to fix"), h("ol", {}, f.fix.map((x) => h("li", {}, x)))),
      f.note && h("div", {}, h("h3", {}, "Your note"), h("p", {}, f.note)),
      h("div", { class: "row" },
        h("button", { class: "btn primary", disabled: !!busy, onclick: attempt(() => launch(`findings/${f.id}/retest`, {}, "retest")) },
          mine ? "Re-testing…" : busy ? "Scan running" : "Re-test this"),
        f.state === "open" && h("button", { class: "btn", onclick: () => askNote((note) => act("expected", { note })()) }, "Mark as expected…"),
        f.state === "open" && h("button", { class: "btn", onclick: act("snooze") }, "Snooze 30 days"),
        ["expected", "snoozed"].includes(f.state) && h("button", { class: "btn", onclick: act("reopen") }, "Reopen")),
      h("div", { style: "border-top:1px solid var(--line);padding-top:14px" }, h("h3", {}, "History"),
        h("div", { class: "lines" }, f.history.map((e) => h("div", {}, h("span", { class: "mono small muted" }, cap(when(e.at))), h("span", {}, e.text))))));
  }
  async function reload() {
    rows = (await load("findings")).findings;
    draw(); await drawDetail(); await refreshNav();
  }
  put(main, h("div", { class: "row", style: "gap:16px" }, h("div", { style: "flex:1 1 300px" }, head),
    h("label", { class: "search" }, h("span", { class: "sr" }, "Search findings"),
      h("input", { placeholder: "Search host, port, title", type: "search", value: filters.q, oninput: (e) => { filters.q = e.target.value; drawList(); } }))),
    pills, h("div", { class: "cols" }, list, detail));
  if (selected) {
    const f = rows.find((x) => x.id === selected);
    if (f) { filters.state = f.state; if (f.severity === "info") filters.min = "info"; }
  }
  draw();
  await drawDetail();
  let busyId = status.current?.id;
  view = { onScanEnd: reload, onStatus: () => { if (status.current?.id !== busyId) { busyId = status.current?.id; drawDetail(); } } };
}

function evidence(f) {
  const lines = Object.entries(f.evidence).filter(([, v]) => v != null && v !== "" && !(Array.isArray(v) && !v.length))
    .map(([k, v]) => `${k}: ${Array.isArray(v) ? v.join(", ") : typeof v === "object" ? JSON.stringify(v) : v}`);
  return [`${target(f.target)} ${f.present ? "seen" : "last seen"} ${when(f.last_seen)}`, ...lines].join("\n");
}
function askNote(done) {
  const note = h("input", { class: "field", style: "width:100%", maxLength: 500 });
  const d = h("dialog", { onclose: () => d.remove() }, h("form", { method: "dialog", class: "stack", onsubmit: () => done(note.value) },
    h("h2", {}, "Mark as expected"), h("p", { class: "muted" }, "It stops counting towards your grade. It reopens by itself if it gets more severe."),
    h("label", {}, "Why is this fine? (optional)", note),
    h("div", { class: "row" }, h("button", { class: "btn primary" }, "Mark as expected"), h("button", { type: "button", class: "btn", onclick: () => d.close() }, "Cancel"))));
  document.body.append(d);
  d.showModal();
}

// ------------------------------------------------------------------- scan
async function scan() {
  const runs = (await load("runs")).runs;
  const form = { checks: new Set(["lan", "external", "subdomains"]), intensity: "normal", scope: [] };  // a capture takes minutes: opt in
  const summary = h("ul", {}), start = h("button", { class: "btn primary block" }, "Start scan");
  const scopeList = h("div", { class: "lines", style: "margin-top:10px" });
  const area = h("textarea", { id: "tg", class: "mono mid", rows: 4, spellcheck: false, value: config.defaults.join("\n") });
  const live = h("section", { class: "card" }), history = h("section", { class: "card" });
  const sched = h("div", {});
  const lines = () => area.value.split("\n").map((x) => x.trim()).filter(Boolean);
  const portsLabel = config.ports.toString().replace(/^top:(\d+)$/, "top $1 ports");

  let timer, seq = 0;
  async function checkScope() {
    const mine = ++seq;
    try {
      const r = await api("scope/check", { targets: lines() });
      if (mine !== seq) return;
      form.scope = r.targets;
      put(scopeList, ...r.targets.map((t) => h("div", {}, t.ok ? chip("ok", "In scope") : chip("bad", "Refused"), h("span", { class: "mono" }, t.target),
        h("span", { class: "muted" }, t.note), !t.ok && h("a", { href: "#/settings" }, "Edit scope"))));
    } catch (e) { form.scope = []; put(scopeList, h("div", { class: "warn" }, e.message)); }
    summarise();
  }
  function summarise() {
    const has = (kind) => form.checks.has(kind) ? form.scope.filter((t) => t.ok && t.kind === kind).map((t) => t.target) : [];
    const lan = has("lan"), ext = has("external"), sub = has("subdomains"), refused = form.scope.filter((t) => !t.ok).length;
    const listen = form.checks.has("traffic");
    const used = Object.keys(CHECKS).filter((k) => k === "traffic" ? listen : has(k).length);
    const empty = [...form.checks].filter((k) => k !== "traffic" && !has(k).length);
    const past = runs.find((r) => r.status === "done" && r.intensity === form.intensity && r.checks.map((c) => c.name).join() === used.join());
    const items = [lan.length && `Port scan of ${lan.join(", ")}`, ext.length && `Port scan of your WAN IP, ${ext.join(", ")}`,
      sub.length && `DNS lookups for ${sub.join(", ")} and subdomains`,
      listen && `Listen to traffic on ${config.traffic.interface} for ${mmss(config.traffic.duration)}, sending nothing`,
      used.length && "No exploits, no password guessing",
      refused && `${plural(refused, "target")} refused (outside scope)`,
      empty.length && `Skipped, no matching target: ${empty.map((k) => CHECKS[k][0]).join(", ")}`,
      past && `Took ${duration(past)} last time`, !used.length && "Nothing to scan yet: pick a check and an in-scope target"].filter(Boolean);
    put(summary, ...items.map((t) => h("li", {}, t)));
    start.disabled = !used.length || !!status.current;
    start.textContent = status.current ? "Scan running" : "Start scan";
  }
  function drawLive() {
    const c = status.current;
    live.hidden = !c;
    if (c) {
      const box = live.querySelector("pre"), pinned = !box || box.scrollTop + box.clientHeight > box.scrollHeight - 8;
      const at = box?.scrollTop;
      const pre = h("pre", { tabIndex: 0, "aria-label": "Scan log" }, c.log.join("\n") || "Waiting for output…");
      put(live, h("div", { class: "row", style: "margin-bottom:10px" }, h("h2", {}, c.kind === "retest" ? "Re-testing" : "Running now"),
        h("span", { class: "push mid muted" }, `${Math.floor(c.elapsed / 60)}:${String(c.elapsed % 60).padStart(2, "0")} elapsed`)),
        h("progress", { max: 100, value: c.progress, "aria-label": "Scan progress" }),
        h("div", { class: "lines", style: "margin:12px 0" }, c.checks.map((k) => h("div", { class: "between" }, h("span", {}, CHECKS[k.name][0]),
          h("span", { class: k.status === "failed" ? "warn" : "muted" }, k.status === "running" ? `${k.label} · ${Math.round(k.fraction * 100)}%` : k.label)))),
        pre, h("button", { class: "btn", style: "margin-top:12px", disabled: c.stopping, onclick: attempt(async () => { await api("scan/stop", {}); await poll(); }) }, c.stopping ? "Stopping…" : "Stop scan"));
      pre.scrollTop = pinned ? pre.scrollHeight : at;
    }
    summarise();
  }
  const asForm = () => ({ checks: [...form.checks], targets: lines(), intensity: form.intensity });
  async function saveSchedule(change) {
    try { config.schedule = await api("schedule", change, "PUT"); toast(config.schedule.enabled ? `Saved. Next run ${nextText(config.schedule.next)}.` : "Weekly scan turned off"); }
    catch (e) { toast(e.message, true); }
    drawSchedule();
  }
  function drawSchedule() {
    const s = config.schedule;
    const on = h("input", { type: "checkbox", id: "rep", checked: s.enabled, onchange: () => saveSchedule(on.checked ? { enabled: true, weekday: +day.value, time: time.value || "03:00", ...asForm() } : { enabled: false }) });
    const day = h("select", { class: "field", "aria-label": "Day", onchange: () => s.enabled && saveSchedule({ weekday: +day.value }) },
      DAYS.map((d, i) => h("option", { value: i, selected: i === s.weekday }, d)));
    const time = h("input", { class: "field", type: "time", "aria-label": "Time", value: s.time, onchange: () => s.enabled && time.value && saveSchedule({ time: time.value }) });
    const toggle = h("div", { class: "row", style: "margin-top:14px" }, on, h("label", { for: "rep" }, "Repeat weekly on"), day, "at", time, h("span", { class: "muted small" }, config.timezone));
    put(sched, toggle, h("p", { class: "small muted", style: "margin-top:8px" },
      s.enabled ? `Repeats ${s.checks.map((c) => CHECKS[c][0]).join(", ")} at ${s.intensity} intensity. ` : "Uses the checks, targets and intensity above. ",
      config.alerts ? "New high or critical findings are sent to your alert webhook." : "To be alerted about new high or critical findings, set alerts.webhook_url in config.yaml."),
      s.enabled && h("button", { class: "pill", style: "margin-top:8px", onclick: () => saveSchedule(asForm()) }, "Use the settings above for the weekly scan"));
  }
  start.onclick = attempt(async () => {
    start.disabled = true;
    try { await launch("scan", { checks: [...form.checks], targets: lines(), intensity: form.intensity }, "manual"); } finally { summarise(); }
  });
  area.oninput = () => { clearTimeout(timer); timer = setTimeout(checkScope, 250); };

  const step = (n, title, ...kids) => h("section", { class: "card" }, h("h2", {}, h("span", { class: "muted" }, n), ` ${title}`), kids);
  put(main, header("Run a scan", "Pick what to test. Everything is checked against your scope before a single packet is sent."),
    h("div", { class: "cols" },
      h("div", { class: "wide stack" },
        step(1, "What to test", h("div", { class: "checks" },
          Object.entries(CHECKS).map(([k, [t, d]]) => h("label", { class: "check" }, h("input", { type: "checkbox", checked: form.checks.has(k),
            onchange: (e) => { form.checks[e.target.checked ? "add" : "delete"](k); summarise(); } }), h("span", {}, h("b", {}, t), h("span", { class: "small muted" }, d)))),
          SOON.map(([t, d]) => h("label", { class: "check off" }, h("input", { type: "checkbox", disabled: true }),
            h("span", {}, h("b", {}, t, " ", chip("", "Phase 2")), h("span", { class: "small" }, d)))))),
        step(2, "Targets", h("label", { for: "tg", class: "mid muted" }, "One per line. Defaults to the targets in config.yaml."), area, scopeList),
        step(3, "Intensity and timing", h("div", { class: "seg", role: "radiogroup", "aria-label": "Intensity" },
          [["gentle", "Gentle · top 100 ports"], ["normal", `Normal · ${portsLabel}`], ["thorough", "Thorough · all ports"]].map(([v, t]) =>
            h("label", {}, h("input", { type: "radio", name: "int", value: v, checked: v === form.intensity, onchange: () => { form.intensity = v; summarise(); } }), t))), sched)),
      h("div", { class: "side stack" }, h("section", { class: "card" }, h("h2", {}, "What will happen"), summary, start), live, history)));
  put(history, h("h2", {}, "Past scans"), runs.length ? h("div", { class: "lines" }, runs.slice(0, 8).map((r) => h("div", { class: "between" },
    h("span", {}, cap(when(r.started)), h("span", { class: "muted" }, ` · ${{ cli: "command line", schedule: "scheduled", manual: "dashboard" }[r.kind]}`)),
    h("span", { class: r.status === "done" ? "muted" : "warn" }, r.status === "done" ? `+${r.new} −${r.fixed} · grade ${r.grade}` : cap(r.status))))) : h("p", { class: "muted" }, "None yet."));
  drawSchedule();
  drawLive();
  await checkScope();
  view = { onStatus: drawLive, onScanEnd: (run) => { if (run.kind === "manual") location.hash = "#/overview"; } };
}

// ----------------------------------------------------------------- others
async function assets() {
  const { assets: list } = await load("assets");
  put(main, header("Assets", list.length ? `${plural(list.length, "host")} seen so far.` : "Nothing found yet."),
    list.length ? h("section", { class: "card" }, table(["Host", "Open ports", "Findings", "Last seen"], list.map((a) => h("tr", {},
      h("th", { scope: "row" }, a.name, a.zone === "external" && [" ", chip("", "WAN")], h("div", { class: "mono small muted" }, [a.name !== a.address && a.address, a.mac, a.vendor !== a.name && a.vendor].filter(Boolean).join(" · "))),
      h("td", { class: "small" }, a.ports.length ? a.ports.map((p) => h("div", {}, h("span", { class: "mono" }, p.port), ` ${[p.service, p.product, p.version].filter(Boolean).join(" ")}`)) : h("span", { class: "muted" }, "None found")),
      h("td", {}, a.open ? h("a", { href: `#/findings?q=${encodeURIComponent(a.address)}` }, a.open) : "0"), h("td", { class: "muted" }, cap(when(a.last_seen)))))))
      : h("section", { class: "card empty" }, "Hosts appear here after a LAN or external scan."));
  view = { onScanEnd: assets };
}

// ---------------------------------------------------------------- traffic
const bytes = (n) => n < 1e3 ? `${n} B` : n < 1e6 ? `${(n / 1e3).toFixed(1)} KB` : n < 1e9 ? `${(n / 1e6).toFixed(1)} MB` : `${(n / 1e9).toFixed(2)} GB`;
const mmss = (s) => `${Math.floor(s / 60)}:${String(Math.floor(s % 60)).padStart(2, "0")}`;
// a percentage that never rounds a little plaintext away: 0.3% shows as "<1%", 99.7% as ">99%"
const share = (part, whole) => {
  const p = whole ? 100 * part / whole : 0;
  return p > 0 && p < 1 ? "<1" : p > 99 && p < 100 ? ">99" : String(Math.round(p));
};
const MIRROR = "On a switched network one machine only sees its own traffic and broadcasts. To see every device, have a managed switch mirror the router's port to this machine.";

async function traffic() {
  const t = await load("traffic"), d = t.latest;
  const capture = h("button", { class: "btn primary", disabled: !!status.current,
    onclick: attempt(async () => { capture.disabled = true; await launch("scan", { checks: ["traffic"], targets: [] }, "manual"); }) },
    status.current ? "Scan running" : "Capture now");
  const lede = `Listens on ${t.interface} for ${mmss(t.duration)} and sends nothing. Packet contents are looked at in memory and thrown away.`;
  view = { onScanEnd: traffic, onStatus: () => { capture.disabled = !!status.current; capture.textContent = status.current ? "Scan running" : "Capture now"; } };
  if (!d) {
    put(main, header("Traffic", "Nothing captured yet.", capture),
      h("section", { class: "card stack" }, h("h2", { style: "margin:0" }, "What a capture shows"),
        h("ul", {}, ["Traffic volume over time, with spikes called out", "Plaintext logins, DNS that skips your resolver, rogue DHCP servers and ARP spoofing",
          "Which devices talk the most, where to, and how much of it is encrypted"].map((x) => h("li", {}, x))),
        h("p", { class: "muted" }, lede), h("div", { class: "note" }, MIRROR)));
    return;
  }
  const enc = d.encryption, total = enc.encrypted + enc.plaintext + enc.unknown;
  const findings = d.findings;
  put(main,
    header("Traffic", `Listened on ${d.interface} for ${mmss(d.seconds)}, ${when(d.finished)}.`, capture),
    !d.sees_others && h("div", { class: "note" }, `This capture only saw this machine's own traffic and broadcasts. ${MIRROR}`),
    d.errors.length > 0 && h("div", { class: "note bad" }, d.errors.map((e) => h("div", {}, e))),
    h("section", { class: "tiles", "aria-label": "Capture summary" },
      h("div", { class: "card" }, h("div", { class: "mid muted" }, "Volume"), h("div", { class: "big" }, bytes(d.bytes)),
        h("div", { class: "mid muted" }, `${d.packets.toLocaleString()} packets`)),
      h("div", { class: "card" }, h("div", { class: "mid muted" }, "Encrypted"), h("div", { class: "big" }, `${share(enc.encrypted, total)}%`),
        h("div", { class: "bar", "aria-hidden": "true" }, [["enc", enc.encrypted], ["plain", enc.plaintext], ["unk", enc.unknown]].filter(([, n]) => n)
          .map(([k, n]) => { const x = h("div", { class: k }); x.style.flex = n; return x; })),
        h("div", { class: "row small muted" }, h("span", {}, `${share(enc.plaintext, total)}% plaintext`), h("span", {}, `${share(enc.unknown, total)}% unknown`))),
      h("div", { class: "card" }, h("div", { class: "mid muted" }, "Devices seen"), h("div", { class: "big" }, d.devices.length),
        h("div", { class: "mid muted" }, d.networks.join(", "))),
      h("div", { class: "card" }, h("div", { class: "mid muted" }, "Traffic findings open"), h("div", { class: "big" + (findings.length ? " warn" : "") }, findings.length),
        findings.length ? h("a", { class: "mid", href: `#/findings/${findings[0].id}` }, findings[0].title) : h("div", { class: "mid muted" }, "Nothing open"))),
    volume(d),
    trafficDevices(d, t.dns_servers),
    destinations(d),
    h("section", { class: "card" }, h("h2", {}, "Past captures"), h("div", { class: "lines" }, t.history.map((c) => h("div", { class: "between" },
      h("span", {}, cap(when(c.finished)), h("span", { class: "muted" }, ` · ${c.interface}, ${mmss(c.seconds || 0)}`)),
      h("span", { class: "muted" }, `${bytes(c.bytes)} · ${plural(c.devices, "device")}`))))));
}

// Bytes per time slot as bars; slots that stand out are drawn and listed as spikes.
function volume(d) {
  const used = d.timeline.slice(0, Math.max(1, Math.ceil(d.seconds / d.bucket)));
  const top = Math.max(...used, 1);
  const hot = new Set(d.spikes.flatMap((s) => Array.from({ length: (s.end - s.start) / d.bucket }, (_, i) => s.start / d.bucket + i)));
  const bars = used.map((n, i) => {
    const bar = h("div", { class: hot.has(i) ? "spike" : "", title: `${mmss(i * d.bucket)}–${mmss((i + 1) * d.bucket)}: ${bytes(n)}${hot.has(i) ? " (spike)" : ""}` });
    bar.style.height = `${Math.max(n ? 2 : 0, 100 * n / top)}%`;
    return bar;
  });
  const who = (s) => s.device ? `, mostly ${s.device_name ? `${s.device_name} (${s.device})` : s.device}` : "";
  return h("section", { class: "card" },
    h("div", { class: "row", style: "margin-bottom:12px" }, h("h2", {}, "Volume over time"),
      h("span", { class: "mid muted" }, `${bytes(d.bytes)} in ${mmss(d.seconds)}, in ${d.bucket}-second steps`)),
    h("div", { class: "chart-y small muted" }, `${bytes(top)} per step`),
    h("div", { class: "chart", role: "img", "aria-label": `Traffic volume over ${mmss(d.seconds)}. Peak ${bytes(top)} per ${d.bucket} seconds. ${d.spikes.length ? plural(d.spikes.length, "spike") : "No spikes"}.` }, bars),
    h("div", { class: "between row small muted", style: "margin-top:6px" }, h("span", {}, "0:00"), h("span", {}, mmss(d.seconds))),
    d.spikes.length ? h("div", { class: "lines", style: "margin-top:12px" }, d.spikes.map((s) => h("div", {}, chip("high", "Spike"),
      h("span", {}, `${mmss(s.start)}–${mmss(s.end)}: ${bytes(s.bytes)}, ${s.baseline ? `${Math.round(s.bytes / s.baseline)}× the usual` : "from almost nothing"}${who(s)}`))))
      : h("p", { class: "small muted", style: "margin-top:12px" }, "No spikes: nothing stood out above the usual level."));
}

function trafficDevices(d, dnsServers) {
  // what the device connected to, or (when it is the server) who connected to it and on which port
  const label = (p) => p.served ? `${p.label || p.address} → :${p.port}` : `${p.label || p.address}:${p.port}`;
  const rows = d.devices.slice(0, 40).map((x) => {
    const sent = x.encrypted + x.plaintext + x.unknown;
    const resolvers = [...Object.keys(x.resolvers), ...Object.keys(x.encrypted_dns)];
    return h("tr", {},
      h("th", { scope: "row" }, x.name || x.address, h("div", { class: "mono small muted" }, [x.name && x.address, x.mac].filter(Boolean).join(" · "))),
      h("td", { class: "mono mid" }, bytes(x.sent)), h("td", { class: "mono mid" }, bytes(x.received)),
      h("td", { class: "mid" }, sent ? `${share(x.encrypted, sent)}%` : "–", x.plaintext > 0 && h("div", { class: "small muted" }, `${bytes(x.plaintext)} plaintext`)),
      h("td", { class: "small" }, h("div", { class: "lines" }, x.top.slice(0, 3).map((p) => h("div", {}, h("span", { class: "mono" }, label(p)),
        p.kind === "plaintext" && chip("medium", "plaintext"))))),
      h("td", { class: "small mono" }, resolvers.length ? resolvers.map((r) => h("div", { class: dnsServers.length && !dnsServers.includes(r) ? "warn" : "" }, r)) : h("span", { class: "muted" }, "–")),
      h("td", {}, x.findings ? h("a", { href: `#/findings?q=${encodeURIComponent(x.address)}` }, x.findings) : "0"));
  });
  return h("section", { class: "card" }, h("div", { class: "row", style: "margin-bottom:12px" }, h("h2", {}, "Devices"),
    h("span", { class: "mid muted" }, "Busiest first. Encrypted is the share of this device's traffic that was TLS, SSH, QUIC or a VPN.")),
    rows.length ? table(["Device", "Sent", "Received", "Encrypted", "Talks to most", "DNS sent to", "Findings"], rows)
      : h("p", { class: "muted" }, "No in-scope devices were seen."),
    !dnsServers.length && rows.length > 0 && h("p", { class: "small muted", style: "margin-top:10px" },
      "Set traffic.dns_servers in config.yaml to your Pi-hole or router, and DNS sent anywhere else is flagged."));
}

function destinations(d) {
  const list = d.destinations, shown = list.slice(0, 30), fresh = list.filter((x) => x.new).length;
  return h("section", { class: "card" }, h("div", { class: "row", style: "margin-bottom:12px" }, h("h2", {}, "Internet destinations"),
    h("span", { class: "mid muted" }, d.first ? "New destinations are marked from your second capture on." : `${fresh} not seen in earlier captures`)),
    shown.length ? table(["Destination", "Volume", "From", "Ports"], shown.map((x) => h("tr", {},
      h("th", { scope: "row" }, h("span", { class: "mono mid" }, x.name || x.address), " ", x.new && chip("", "new"),
        x.name && h("div", { class: "mono small muted" }, x.address)),
      h("td", { class: "mono mid" }, bytes(x.bytes)), h("td", { class: "small" }, x.device_names.join(", ")),
      h("td", { class: "mono small" }, x.ports.join(" ")))))
      : h("p", { class: "muted" }, "No traffic to the internet was seen."),
    list.length > shown.length && h("p", { class: "small muted", style: "margin-top:10px" }, `${list.length - shown.length} smaller destinations not shown.`));
}

function settings() {
  const s = config.scope;
  const list = (title, items, none) => h("div", {}, h("h3", {}, title), items.length ? h("div", { class: "mono mid" }, items.map((x) => h("div", {}, x))) : h("span", { class: "muted" }, none));
  put(main, header("Scope & settings", "The only addresses and domains this tool may touch."),
    h("section", { class: "card stack" }, h("h2", { style: "margin:0" }, "Scope"), list("Networks", s.networks, "None"), list("Public IPs", s.public_ips, "None"),
      list("Domains, including subdomains", s.domains, "None"), list("Ports you expect to be open to the internet", config.expected_open, "None"),
      h("div", { class: "note" }, "Scope can't be changed from the browser, so nobody who gets into this page can point the scanner at something else. Edit ",
        h("span", { class: "mono" }, config.config_path), " on the machine running sectest, then reload this page.")),
    h("section", { class: "card" }, h("h2", {}, "Weekly scan"), h("p", {}, config.schedule.enabled ? `On. Next run ${nextText(config.schedule.next)}. ` : "Off. ", h("a", { href: "#/scan" }, "Change"))),
    h("section", { class: "card" }, h("h2", {}, "Alerts"), h("p", {}, config.alerts ? "On, using alerts.webhook_url from config.yaml." : "Off. Set alerts.webhook_url in config.yaml, for example to an ntfy topic URL.")),
    account(),
    h("p", { class: "small muted" }, `sectest ${config.version}`));
  view = {};
}

// ----------------------------------------------------------------- router
async function route() {
  const [path, qs] = (location.hash.slice(2) || "overview").split("?");
  const [page, arg] = path.split("/");
  const pages = { overview, findings: () => findings(arg, new URLSearchParams(qs)), scan, assets, traffic, settings };
  document.querySelectorAll(".links a").forEach((a) => {
    if (a.hash === `#/${page}`) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
  });
  view = {};
  const mine = ++visit;
  try {
    await refreshNav();
    if (mine !== visit) return;
    await (pages[page] || overview)();
  } catch (e) {
    if (e === STALE || e === SIGNED_OUT || mine !== visit) return;
    put(main, header("Something went wrong", e.message));
  }
}
let shown = "";
addEventListener("hashchange", async () => {
  if (!signedIn) return;
  const page = location.hash.split(/[/?]/)[1];
  const moved = page !== shown;
  shown = page;
  await route();
  if (moved) { scrollTo(0, 0); main.focus({ preventScroll: true }); }
});

// ---------------------------------------------------------------- sign-in
// Without SECTEST_PASSWORD there is no sign-in (localhost only) and me.auth is false.
let me = null, signedIn = false;

async function whoami() {
  const res = await fetch("/api/auth/me", { headers: { Accept: "application/json" } });
  if (res.status === 401) return null;
  if (!res.ok) throw new Error(`Could not check sign-in (${res.status})`);
  return res.json();
}

// Ask the server who is signed in, then show the sign-in page, the choose-a-password page or the app.
async function enter() {
  try { me = await whoami(); } catch (e) {
    return authPage("Can't reach sectest", "Is the dashboard running? Check it, then try again.",
      h("button", { class: "btn primary block", onclick: enter }, "Try again"));
  }
  if (!me) return signedOut();
  if (me.password_change_required) {
    return authPage("Choose your password",
      "You signed in with SECTEST_PASSWORD. Choose your own password to continue; SECTEST_PASSWORD stops working once you do.",
      passwordForm("SECTEST_PASSWORD", enter));
  }
  signedIn = true;
  document.body.classList.remove("signed-out");
  put($("#nav-user"), me.auth && [h("span", {}, "Signed in as ", h("b", {}, me.username)),
    h("button", { class: "pill", onclick: attempt(signOut) }, "Sign out")]);
  shown = location.hash.split(/[/?]/)[1] || "overview";
  await poll();
  await route();
}

function signedOut(note) {
  signedIn = false;
  visit++; // pages still loading must not draw over the sign-in form
  clearTimeout(pollTimer);
  running = null;
  view = {};
  showLogin(note);
}

async function signOut() {
  await api("auth/logout", {});
  me = null;
  signedOut();
}

function authPage(title, lede, ...kids) {
  document.body.classList.add("signed-out");
  put(main, h("section", { class: "auth card stack" },
    h("div", { class: "brand" }, h("img", { src: "/static/icon.svg", width: 28, height: 28, alt: "" }), "sectest"),
    h("div", {}, h("h1", {}, title), h("p", { class: "muted", style: "margin-top:4px" }, lede)), ...kids));
  main.querySelector("input")?.focus();
}

const input = (props) => h("input", { class: "field", required: true, ...props });
const labelled = (text, el) => h("label", {}, text, el);

// A form that shows "Working…" on its button while fn runs, and fn's error under it.
function form(button, fn, ...fields) {
  const btn = h("button", { class: "btn primary block", type: "submit" }, button);
  const err = h("p", { class: "error", role: "alert" });
  return h("form", { class: "stack", onsubmit: async (e) => {
    e.preventDefault();
    btn.disabled = true; btn.textContent = "Working…"; err.textContent = "";
    try { await fn(); } catch (x) { if (x !== SIGNED_OUT) err.textContent = x.message; }
    btn.disabled = false; btn.textContent = button;
  } }, ...fields, btn, err);
}

function showLogin(note) {
  const user = input({ autocomplete: "username", name: "username" });
  const pass = input({ type: "password", autocomplete: "current-password", name: "password" });
  authPage("Sign in", note || "Sign in to see your findings and run scans.",
    form("Sign in", async () => {
      await api("auth/login", { username: user.value, password: pass.value });
      pass.value = "";
      await enter();
    }, labelled("Username", user), labelled("Password", pass)));
}

function passwordForm(currentLabel, done) {
  const cur = input({ type: "password", autocomplete: "current-password" });
  const next = input({ type: "password", autocomplete: "new-password", minLength: 10 });
  const again = input({ type: "password", autocomplete: "new-password" });
  const f = form("Save password", async () => {
    if (next.value !== again.value) throw new Error("The new passwords don't match.");
    await api("auth/password", { current_password: cur.value, new_password: next.value });
    f.reset();
    await done();
  }, labelled(currentLabel, cur), labelled("New password (at least 10 characters)", next), labelled("Repeat new password", again));
  return f;
}

function account() {
  if (!me?.auth) {
    return h("section", { class: "card" }, h("h2", {}, "Sign-in"),
      h("p", {}, "Off. With no SECTEST_PASSWORD set, this page has no sign-in and only answers on localhost. Set it to use the dashboard from other machines."));
  }
  return h("section", { class: "card stack account" }, h("h2", { style: "margin:0" }, "Account"),
    h("p", {}, "Signed in as ", h("b", {}, me.username), ". Changing the password signs out every other browser."),
    passwordForm("Current password", () => toast("Password changed. Other browsers were signed out.")),
    h("button", { class: "btn", style: "align-self:flex-start", onclick: attempt(signOut) }, "Sign out"));
}

await enter();
