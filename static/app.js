// The page's code. Log text and AI text are always inserted with textContent,
// never innerHTML, so a log line containing <script> is shown, not run.
"use strict";

const $ = (id) => document.getElementById(id);

function el(tag, attrs, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === "class") node.className = v; else node.setAttribute(k, v);
  }
  for (const c of children) {
    if (c === null || c === undefined || c === false) continue;
    node.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return node;
}

const badge = (text, kind) => el("span", { class: "badge b-" + kind }, text);
const show = (id, visible) => $(id).classList.toggle("hidden", !visible);
const LEVEL_WORD = { CRITICAL: "Critical", ERROR: "Error", WARN: "Warning", INFO: "Info", DEBUG: "Debug" };
const levelKind = (level) => (level === "WARN" ? "warning" : level === "INFO" || level === "DEBUG" ? "info" : "critical");
const timesText = (n) => (n === 1 ? "once" : n.toLocaleString() + " times");

function message(text, isError) {
  $("message").replaceChildren(el("div", { class: "notice" + (isError ? " error" : "") }, text));
  show("message", true);
}

function renderStats(stats) {
  const small = stats.reduction_pct > 0;
  const items = [
    [stats.lines.toLocaleString(), "log lines read"],
    [stats.patterns_found + " → " + stats.patterns_kept, "problem types found → sent to AI"],
    ["~" + stats.raw_tokens_est.toLocaleString() + " → ~" + stats.summary_tokens_est.toLocaleString(), "AI tokens (estimate)"],
    [small ? stats.reduction_pct + "%" : "–", small ? "less text sent to the AI" : "log was already small"],
  ];
  $("stats").replaceChildren(...items.map(([v, label]) => el("div", { class: "stat" }, el("b", {}, v), el("span", {}, label))));
}

// One grouped log pattern, written so a person can read it.
function logRow(p) {
  const kind = p.level === "WARN" ? "warn" : p.level === "INFO" || p.level === "DEBUG" ? "info" : "error";
  const when = p.first_seen === p.last_seen ? "at " + p.first_seen : "from " + p.first_seen + " to " + p.last_seen;
  return el("div", { class: "log-row " + kind },
    el("div", {},
      el("div", { class: "count" }, "×" + p.count.toLocaleString()),
      el("div", { class: "k" }, p.id)),
    el("div", {},
      el("div", {}, badge(LEVEL_WORD[p.level] || p.level, levelKind(p.level)), " ",
        el("span", { class: "muted" }, (p.service ? p.service + " · " : "") + "seen " + timesText(p.count) + " " + when)),
      el("div", { class: "what" }, p.pattern),
      p.note ? el("div", { class: "k" }, "💡 " + p.note) : null,
      el("pre", {}, "Example: " + p.example + (p.latest ? "\nLatest:  " + p.latest : "") + (p.stack ? "\n" + p.stack : ""))));
}

function evidence(ids, byId) {
  return el("div", {}, ...ids.map((id) => byId[id]).filter(Boolean).map(logRow));
}

// The single most important error: the critical/error pattern the top cause
// cites most often, otherwise the most frequent error overall.
function keyError(patterns, topEvidence) {
  const bad = patterns.filter((p) => p.level === "ERROR" || p.level === "CRITICAL");
  const cited = bad.filter((p) => topEvidence.includes(p.id));
  const pool = cited.length ? cited : bad;
  return pool.sort((a, b) => b.count - a.count)[0];
}

const CONF = { high: [90, "#e98591"], medium: [60, "#f2b27c"], low: [30, "#b3a9d6"] };

function render(data) {
  const s = data.summary, ai = data.ai;
  show("message", false);
  if (s.status === "empty") { show("results", false); return message("The input had no log lines.", true); }

  renderStats(s.stats);
  $("patterns").replaceChildren(...(s.patterns || []).map(logRow));
  show("results", true);

  const aiParts = ["ai-card", "timeline-card", "causes-card", "steps-card"];
  if (!ai.ok) {
    aiParts.forEach((id) => show(id, false));
    $("patterns-box").open = true;
    if (s.status === "no_errors") return message("✅ No errors or warnings were found in these logs, so the AI was not asked.", false);
    return message("No AI diagnosis: " + ai.detail + " The grouped error log below is still available.", true);
  }
  aiParts.forEach((id) => show(id, true));
  $("patterns-box").open = false;

  const a = ai.analysis;
  const byId = Object.fromEntries(s.patterns.map((p) => [p.id, p]));

  // Red box: summary plus the key error.
  $("summary").textContent = a.summary;
  const k = keyError(s.patterns, a.hypotheses[0] ? a.hypotheses[0].evidence : []);
  $("key-error").replaceChildren(k ? el("div", { class: "key-error" },
    el("div", { class: "label" }, "Most important error"),
    el("div", { class: "what" }, k.pattern),
    el("div", { class: "muted" }, "Seen " + timesText(k.count) + (s.first_error_at ? " · first error at " + s.first_error_at : "") +
      (k.service ? " · " + k.service : ""))) : "");
  $("ai-meta").textContent = "Answered by " + ai.model + " · " + ai.usage.input_tokens.toLocaleString() + " tokens in, " +
    ai.usage.output_tokens.toLocaleString() + " out" + (ai.attempts > 1 ? " · needed a retry" : "");

  // Causes table.
  $("causes").replaceChildren(...a.hypotheses.map((h, i) => {
    const [pct, colour] = CONF[h.confidence] || CONF.low;
    return el("tr", { class: i === 0 ? "top" : "" },
      el("td", {}, el("div", { class: "rank" }, i + 1)),
      el("td", {}, el("div", { class: "cause-title" }, h.cause),
        el("details", { class: "evidence" }, el("summary", {}, "Evidence: ", ...h.evidence.map((id) => el("span", { class: "chip" }, id))),
          evidence(h.evidence, byId))),
      el("td", {}, badge(h.confidence, h.confidence),
        el("div", { class: "bar" }, el("i", { style: "width:" + pct + "%;background:" + colour }))),
      el("td", { class: "why" }, h.reasoning));
  }));

  // Next steps: blocks joined by arrows.
  const steps = [];
  a.next_steps.forEach((text, i) => {
    if (i) steps.push(el("div", { class: "arrow", "aria-hidden": "true" }, "➜"));
    steps.push(el("div", { class: "step c" + (i % 4) }, el("div", { class: "num" }, "Step " + (i + 1)), el("p", {}, text)));
  });
  $("steps").replaceChildren(...steps);

  // Timeline.
  $("timeline").replaceChildren(...a.timeline.map((t) => el("details", { class: "event " + t.severity },
    el("summary", {}, el("span", { class: "time" }, t.time), badge(t.severity, t.severity), el("span", {}, t.event)),
    evidence(t.evidence, byId))));
}

async function run() {
  const text = $("logs").value;
  const file = $("file").files[0];
  if (!text.trim() && !file) return message("Paste some logs or choose a file first.", true);
  if (file && file.size > 5 * 1024 * 1024) return message("That file is larger than 5 MB.", true);

  const form = new FormData();
  form.append("text", text);
  if (file) form.append("file", file);

  $("go").disabled = true;
  $("status").replaceChildren(el("span", { class: "spinner" }), "Cleaning the logs and asking the AI… this can take up to a minute.");
  try {
    const res = await fetch("/api/analyze", { method: "POST", body: form });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) return message(data.detail || ("The server returned an error (" + res.status + ")."), true);
    render(data);
  } catch (e) {
    message("Could not reach the server. Check your connection and try again.", true);
  } finally {
    $("go").disabled = false;
    $("status").textContent = "";
  }
}

$("go").addEventListener("click", run);
$("file").addEventListener("change", () => {
  const f = $("file").files[0];
  $("file-name").textContent = f ? f.name + " (" + Math.ceil(f.size / 1024) + " KB)" : "Max 5 MB";
});
