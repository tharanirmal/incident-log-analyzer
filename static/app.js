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
    if (c === null || c === undefined) continue;
    node.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return node;
}

const badge = (text, kind) => el("span", { class: "badge b-" + kind }, text);

function show(id, visible) { $(id).classList.toggle("hidden", !visible); }

function message(text, isError) {
  const box = $("message");
  box.replaceChildren(el("div", { class: "alert" + (isError ? " error" : "") }, text));
  show("message", true);
}

function renderStats(stats) {
  const items = [
    [stats.lines.toLocaleString(), "log lines"],
    [stats.patterns_found + " → " + stats.patterns_kept, "patterns found → sent"],
    ["~" + stats.raw_tokens_est.toLocaleString() + " → ~" + stats.summary_tokens_est.toLocaleString(), "tokens (estimate)"],
    [stats.reduction_pct > 0 ? stats.reduction_pct + "%" : "–", stats.reduction_pct > 0 ? "smaller" : "already small"],
    [Object.values(stats.secrets_hidden || {}).reduce((a, b) => a + b, 0), "secrets hidden"],
  ];
  $("stats").replaceChildren(...items.map(([v, label]) =>
    el("div", { class: "stat" }, el("b", {}, v), el("span", { class: "muted" }, label))));
}

function patternEvidence(ids, byId) {
  const box = el("div");
  for (const id of ids) {
    const p = byId[id];
    if (!p) continue;
    box.append(el("div", {},
      el("code", {}, id), " ", badge(p.level, p.level === "WARN" ? "warning" : p.level === "INFO" ? "info" : "critical"),
      " ×" + p.count + " ", el("span", { class: "muted" }, p.first_seen + " → " + p.last_seen)));
    box.append(el("pre", {}, p.example));
  }
  return box;
}

function renderPatterns(patterns) {
  $("patterns").replaceChildren(...patterns.map((p) => el("tr", {},
    el("td", {}, el("code", {}, p.id)),
    el("td", {}, p.level),
    el("td", {}, p.count),
    el("td", {}, p.first_seen + " / " + p.last_seen),
    el("td", {}, el("code", {}, p.pattern), p.note ? el("div", { class: "muted" }, p.note) : null))));
}

function render(data) {
  const s = data.summary, ai = data.ai;
  show("message", false);

  if (s.status === "empty") { show("results", false); return message("The input had no log lines.", true); }
  renderStats(s.stats);
  renderPatterns(s.patterns || []);
  show("results", true);

  const aiParts = ["ai-card", "timeline-card", "causes-card", "steps-card"];
  if (!ai.ok) {
    aiParts.forEach((id) => show(id, false));
    $("patterns-box").open = true;
    if (s.status === "no_errors") return message("No errors or warnings were found in these logs, so the AI was not asked.", false);
    return message("No AI diagnosis: " + ai.detail + " The error patterns below are still available.", true);
  }
  aiParts.forEach((id) => show(id, true));
  $("patterns-box").open = false;

  const a = ai.analysis;
  const byId = Object.fromEntries(s.patterns.map((p) => [p.id, p]));
  $("summary").replaceChildren(
    el("p", {}, a.summary),
    el("div", { class: "muted" }, "Answered by " + ai.model + " · " + ai.usage.input_tokens.toLocaleString() +
      " tokens in, " + ai.usage.output_tokens.toLocaleString() + " out" + (ai.attempts > 1 ? " · needed a retry" : "")));

  $("timeline").replaceChildren(...a.timeline.map((t) => el("details", { class: "event " + t.severity },
    el("summary", {}, el("span", { class: "time" }, t.time), badge(t.severity, t.severity), " ", t.event),
    patternEvidence(t.evidence, byId))));

  $("causes").replaceChildren(...a.hypotheses.map((h, i) => el("div", { class: "hyp" },
    el("div", {}, el("b", {}, "#" + (i + 1) + " "), badge(h.confidence + " confidence", h.confidence)),
    el("div", { class: "cause" }, h.cause),
    el("p", {}, h.reasoning),
    el("details", {}, el("summary", {}, "Evidence: " + h.evidence.join(", ")), patternEvidence(h.evidence, byId)))));

  $("steps").replaceChildren(...a.next_steps.map((step) => el("li", {}, step)));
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
  $("status").textContent = "Cleaning the logs and asking the AI… this can take up to a minute.";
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
