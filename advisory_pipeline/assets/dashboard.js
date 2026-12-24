"use strict";
const data = JSON.parse(document.getElementById("data").textContent);
const STATUS = {
  affected: ["Affected", "!", "Fix these"],
  proposed_safe: ["Proposed safe", "?", "A person must confirm"],
  needs_review: ["Needs review", "?", "Not enough data to decide"],
  false_alarm: ["False alarm", "\u00d7", "Marked by a person"],
  not_affected: ["Ruled out", "\u2713", "By version check"],
};
const SEVERITY = ["CRITICAL", "HIGH", "MEDIUM", "LOW", ""];
const $ = id => document.getElementById(id);
const sevRank = s => { const i = SEVERITY.indexOf(s); return i < 0 ? SEVERITY.length : i; };
const words = s => s ? s[0] + s.slice(1).toLowerCase() : "Unknown";

function el(tag, props, ...kids) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) k in node ? node[k] = v : node.setAttribute(k, v);
  node.append(...kids);                    // strings become text, never HTML
  return node;
}
function link(text, url) {
  return /^https:\/\//.test(url || "") ? el("a", { href: url, target: "_blank", rel: "noopener noreferrer" }, text) : text;
}
const icon = s => el("span", { className: "icon " + s, "aria-hidden": "true" }, STATUS[s][1]);

const open = new Set(), DEFAULT = ["affected", "proposed_safe", "needs_review"];
let shown = new Set(DEFAULT);

function matches(f) {
  const q = $("search").value.trim().toLowerCase();
  return (!$("project").value || f.project === $("project").value)
    && ($("severity").value === "all" || f.severity === $("severity").value)
    && (!q || [f.advisory_id, f.title, f.package].some(t => t.toLowerCase().includes(q)));
}

function decideBox(f) {
  const undecided = f.status === "needs_review";
  if (!undecided && !f.decision) return "";
  const box = el("div", { className: "decide" });
  if (!data.token) {
    box.append(el("p", {}, `To ${undecided ? "mark this true or false" : "change this"}, run `, el("code", {}, "python3 -m advisory_pipeline serve"), " in the project folder."));
    return box;
  }
  const problem = el("p", { className: "problem", role: "alert" });
  const send = async (value, reason) => {
    for (const b of box.querySelectorAll("button")) b.disabled = true;
    try {
      const reply = await fetch("/decide", { method: "POST", headers: { "Content-Type": "application/json", "X-Token": data.token },
        body: JSON.stringify({ key: f.key, basis: f.basis, value, reason }) });
      const result = await reply.json();
      if (!reply.ok) throw new Error(result.error);
      data.findings[data.findings.findIndex(x => x.key === f.key)] = result;
      open.delete(f.key);
      draw();
      $("saved").textContent = value === "undo" ? `${f.advisory_id} is back in review.`
        : `${f.advisory_id} for ${f.package} saved as ${value === "true" ? "true. It is now under Affected." : "a false alarm."}`;
    } catch (e) {
      problem.textContent = "Not saved: " + (e instanceof TypeError ? "the serve command is not running." : e.message);
      for (const b of box.querySelectorAll("button")) b.disabled = false;
    }
  };
  if (undecided) {
    const reason = el("input", { type: "text", maxLength: 500, placeholder: "For example: this is about a different package" });
    const yes = el("button", { type: "button" }, "True, needs fixing"), no = el("button", { type: "button" }, "False alarm");
    yes.onclick = () => send("true", reason.value);
    no.onclick = () => {
      if (reason.value.trim().length < 5) { problem.textContent = "Write a short reason for a false alarm."; reason.focus(); } else send("false", reason.value);
    };
    box.append(el("strong", {}, "Is this a real problem for this project?"),
      el("label", {}, el("span", { className: "hidden" }, "Reason"), reason), yes, no, problem);
  } else {
    const back = el("button", { type: "button" }, "Undo, put it back in review");
    back.onclick = () => send("undo", "");
    box.append(back, problem);
  }
  return box;
}

function detail(f) {
  const cell = el("td", { colSpan: 7 }, el("p", {}, el("strong", {}, "Why: "), f.reason),
    el("p", {}, el("strong", {}, "Sources: "), f.source, ...(/^CVE-[\d-]+$/.test(f.advisory_id) ? [". ", link("Open the NVD page", "https://nvd.nist.gov/vuln/detail/" + f.advisory_id)] : [])));
  cell.append(decideBox(f));
  if (f.evidence.length) {
    cell.append(el("p", {}, el("strong", {}, "Quoted proof. Check that it really blocks the problem:")));
    for (const e of f.evidence)
      cell.append(el("div", { className: "proof" }, el("div", { className: "soft" }, `${e.path}, line ${e.line}`), el("code", {}, e.quote)));
  }
  if (f.summary) cell.append(el("p", {}, el("strong", {}, "Advisory: "), f.summary));
  return el("tr", { className: "detail" }, cell);
}

function draw() {
  const pool = data.findings.filter(matches);
  $("tiles").replaceChildren(...Object.entries(STATUS).map(([s, [name, , hint]]) => {
    const tile = el("button", { type: "button", className: "tile", "aria-pressed": String(shown.has(s)) },
      icon(s), name, el("strong", {}, String(pool.filter(f => f.status === s).length)), el("small", {}, hint));
    tile.onclick = () => { shown.has(s) ? shown.delete(s) : shown.add(s); draw(); $("tiles").children[Object.keys(STATUS).indexOf(s)].focus(); };
    return tile;
  }));
  const order = Object.keys(STATUS);
  const list = pool.filter(f => shown.has(f.status)).sort((a, b) =>
    order.indexOf(a.status) - order.indexOf(b.status) || sevRank(a.severity) - sevRank(b.severity) || a.advisory_id.localeCompare(b.advisory_id));
  $("count").textContent = `Showing ${list.length} of ${data.findings.length}`;
  const rows = [];
  for (const f of list) {
    const key = f.key, label = f.status === "needs_review" && data.token ? "Mark" : "Details";
    const button = el("button", { type: "button", "aria-expanded": String(open.has(key)), "aria-label": `${label} for ${f.advisory_id}, ${f.package} ${f.version} in ${f.project}` }, open.has(key) ? "Hide" : label);
    const row = el("tr", {},
      el("td", { className: "status" }, icon(f.status), STATUS[f.status][0], f.decision && f.status === "affected" ? el("div", { className: "soft" }, "Marked by a person") : ""), el("td", {}, words(f.severity)),
      el("td", { className: "advisory" }, link(f.title, f.url)), el("td", {}, `${f.package} ${f.version}`),
      el("td", {}, f.project), el("td", {}, String(f.tier)), el("td", {}, button));
    button.onclick = () => {
      const now = !open.has(key);
      now ? open.add(key) : open.delete(key);
      now ? row.after(detail(f)) : row.nextSibling.remove();
      button.textContent = now ? "Hide" : label;
      button.setAttribute("aria-expanded", String(now));
    };
    rows.push(row);
    if (open.has(key)) rows.push(detail(f));
  }
  if (!rows.length) rows.push(el("tr", {}, el("td", { colSpan: 7, className: "empty" },
    data.findings.length ? "No findings match these filters." : "No findings. Check the problems and blind spots before you trust this.")));
  $("rows").replaceChildren(...rows);
  $("report-scope").textContent = `A full vulnerability assessment report for ${$("project").value || "all projects"}. Use the Project filter above to change this. The other filters do not change the report.`;
}

async function download(kind) {
  const buttons = $("report-controls").querySelectorAll("button"), status = $("report-status");
  for (const b of buttons) b.disabled = true;
  status.textContent = kind === "pdf" ? "Making the PDF. This can take a minute..." : "Making the report...";
  try {
    const reply = await fetch("/report", { method: "POST", headers: { "Content-Type": "application/json", "X-Token": data.token },
      body: JSON.stringify({ project: $("project").value, format: kind, prepared_by: $("prepared").value }) });
    if (!reply.ok) throw new Error((await reply.json()).error);
    const name = /filename="([^"]+)"/.exec(reply.headers.get("Content-Disposition"))[1];
    const url = URL.createObjectURL(await reply.blob());
    el("a", { href: url, download: name }).click();
    setTimeout(() => URL.revokeObjectURL(url), 60000);
    status.textContent = `Downloaded ${name}. It lists weaknesses, so share it with care.`;
  } catch (e) {
    status.textContent = "No report was made: " + (e instanceof TypeError ? "the serve command is not running." : e.message);
  }
  for (const b of buttons) b.disabled = false;
}
if (data.token) {
  for (const b of $("report-controls").querySelectorAll("button")) b.onclick = () => download(b.dataset.format);
} else {
  $("report-controls").replaceChildren(el("p", {}, "To download it, run ", el("code", {}, "python3 -m advisory_pipeline serve"), " in the project folder."));
}

const names = [...new Set([...data.projects.map(p => p.name), ...data.findings.map(f => f.project)])].sort();
$("project").append(el("option", { value: "" }, "All"), ...names.map(n => el("option", { value: n }, n)));
$("severity").append(el("option", { value: "all" }, "All"),
  ...[...new Set(data.findings.map(f => f.severity))].sort((a, b) => sevRank(a) - sevRank(b)).map(s => el("option", { value: s }, words(s))));
for (const id of ["project", "severity", "search"]) $(id).oninput = draw;
$("reset").onclick = () => { $("project").value = ""; $("severity").value = "all"; $("search").value = ""; shown = new Set(DEFAULT); draw(); };

const plural = (n, one, many) => `${n} ${n === 1 ? one : many || one + "s"}`;
$("meta").textContent = `Run ${data.run_id}, ${new Date(data.created).toLocaleString()}. ${plural(data.advisories, "stored advisory", "stored advisories")} checked against ${plural(data.projects.length, "project")}.`;
if (data.errors.length) $("alerts").append(el("div", { className: "alert" }, el("h2", {}, "Feed errors: results may be missing"), el("ul", {}, ...data.errors.map(e => el("li", {}, e)))));
if (data.unread.length || data.waiting) {
  $("unread").append(el("h2", {}, "A person must read these"),
    ...(data.waiting ? [el("p", { className: "soft" }, `NVD has not analysed ${plural(data.waiting, "stored CVE")} yet. They are checked with the reporter's own version data where it exists. This list shows those that only seem to name an installed package.`)] : []),
    el("ul", {}, ...data.unread.map(u => el("li", {}, link(u.title, u.url), ` (${u.source}): ${u.why}`))));
}
$("projects").append(el("h2", {}, "Projects and blind spots"), el("ul", {}, ...data.projects.map(p =>
  el("li", {}, `${p.name}: ${plural(p.packages, "package")} read. `, p.warnings.length ? "Blind spots: " + p.warnings.join("; ") : "No known blind spots."))));
const on = Object.keys(data.flags).filter(k => data.flags[k]);
$("foot").textContent = `During this run: flags on: ${on.join(", ") || "none"}. GitLab writes: ${data.writes_open ? "allowed" : "blocked by the kill switch"}. ${data.token ? "Your true and false marks are saved on this computer." : "This page is read only."} New advisories appear after the next run.`;
draw();
