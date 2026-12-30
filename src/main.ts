import "@fontsource-variable/schibsted-grotesk";
import "./style.css";
import sshSample from "../samples/ssh-auth.log?raw";
import webSample from "../samples/web-access.log?raw";
import { findingsToCsv } from "./csv";
import { $, fmtRange, h } from "./dom";
import { parseLog, type ParsedLog } from "./parse";
import { SEVERITIES, detect } from "./rules";
import { drawTimeline, timelineTable } from "./timeline";
import { DEFAULT_SETTINGS, type Finding, type LogEvent, type Settings } from "./types";
import { groupBy } from "./window";

const MAX_BYTES = 100 * 1024 * 1024;
const MAX_EVIDENCE = 40;
const MAX_IPS = 12;

let log: ParsedLog = { events: [], lines: 0, skipped: 0 };
let findings: Finding[] = [];
let flagged = new Set<LogEvent>();
let selected: Finding | undefined;
let settings: Settings = { ...DEFAULT_SETTINGS };

const n = (value: number) => value.toLocaleString("en-GB");
const badge = (severity: string) => h("span", { class: `badge ${severity}` }, severity[0].toUpperCase() + severity.slice(1));

function showError(message = "") {
  $("error").textContent = message;
  $("error").hidden = !message;
}

function load(name: string, text: string) {
  const parsed = parseLog(text);
  if (!parsed.events.length) {
    showError(`No SSH logins or web requests found in ${name}. Tripline reads sshd lines from auth.log or secure, and Apache or Nginx access logs.`);
    return;
  }
  showError();
  log = parsed;
  $("source").textContent =
    `${name}: ${n(log.lines)} lines, ${n(log.events.length)} read` + (log.skipped ? `, ${n(log.skipped)} not relevant` : "");
  analyse();
}

function analyse() {
  findings = detect(log.events, settings);
  flagged = new Set(findings.flatMap((f) => f.events));
  selected = undefined;
  renderVerdict();
  renderTimeline();
  renderFindings();
  renderIps();
}

function renderVerdict() {
  const span = fmtRange(log.events[0].time, log.events[log.events.length - 1].time);
  $("headline").textContent = findings.length ? findings[0].title : "Nothing suspicious in this log";
  const others = findings.length - 1;
  $("summary").textContent = !findings.length
    ? `Covers ${span}. No rule was triggered, which isn't proof that nothing happened.`
    : `${others ? `The worst of ${findings.length} findings` : "The only finding"} from ${span}.`;
}

function renderTimeline() {
  const buckets = drawTimeline($("chart"), log.events, flagged, selected);
  $("chart-table").replaceChildren(timelineTable(buckets));
}

function renderFinding(f: Finding): HTMLElement {
  const lines = f.events.length > MAX_EVIDENCE
    ? [...f.events.slice(0, MAX_EVIDENCE / 2), null, ...f.events.slice(-MAX_EVIDENCE / 2)]
    : f.events;

  const el = h("details", { class: "finding", name: "finding" },
    h("summary", {}, badge(f.severity), h("span", { class: "title" }, f.title), h("span", { class: "when" }, fmtRange(f.start, f.end))),
    h("div", { class: "body" },
      h("p", {}, f.detail),
      h("p", {}, h("strong", {}, "What to do: "), f.advice),
      h("p", {}, "MITRE ATT&CK: ",
        h("a", { href: `https://attack.mitre.org/techniques/${f.technique.id.replace(".", "/")}/`, target: "_blank", rel: "noreferrer" },
          `${f.technique.name} (${f.technique.id})`)),
      h("div", { class: "evidence", tabindex: 0, role: "region", "aria-label": "Matching log lines" },
        ...lines.map((e) => e
          ? h("div", {}, h("span", { class: "line" }, String(e.line)), h("code", {}, e.raw))
          : h("div", { class: "cut" }, `${n(f.events.length - MAX_EVIDENCE)} more lines not shown`))),
    ),
  );
  el.addEventListener("toggle", () => {
    if (el.open) selected = f;
    else if (selected === f) selected = undefined;
    else return;
    renderTimeline();
  });
  return el;
}

function renderFindings() {
  $("findings").replaceChildren(...(findings.length
    ? findings.map(renderFinding)
    : [h("p", {}, "No findings. Lower the limits in Detection settings to look for quieter activity.")]));
  $("export").hidden = !findings.length;
}

function renderIps() {
  const suspects = new Set(findings.flatMap((f) => f.ips));
  const rows = [...groupBy(log.events, (e) => e.ip)]
    .filter(([ip]) => suspects.has(ip))
    .map(([ip, events]) => {
      const mine = findings.filter((f) => f.ips.includes(ip)); // already worst first
      const total = events.reduce((sum, e) => sum + e.count, 0);
      return { ip, events, total, worst: mine[0].severity, count: mine.length };
    })
    .sort((a, b) => SEVERITIES.indexOf(a.worst) - SEVERITIES.indexOf(b.worst) || b.total - a.total);

  $("ips").replaceChildren(rows.length
    ? h("table", {},
        h("thead", {}, h("tr", {}, h("th", {}, "Address"), h("th", {}, "Worst finding"), h("th", { class: "num" }, "Findings"),
          h("th", { class: "num" }, "Events"), h("th", {}, "Active"))),
        h("tbody", {}, ...rows.slice(0, MAX_IPS).map((r) =>
          h("tr", {}, h("td", {}, r.ip), h("td", {}, badge(r.worst)), h("td", { class: "num" }, n(r.count)), h("td", { class: "num" }, n(r.total)),
            h("td", {}, fmtRange(r.events[0].time, r.events[r.events.length - 1].time))))))
    : h("p", {}, "No addresses stand out."));
  if (rows.length > MAX_IPS) $("ips").append(h("p", {}, `${n(rows.length - MAX_IPS)} more are in the CSV download.`));
}

/* ---------- Controls ---------- */

async function openFile(file: File | undefined) {
  if (!file) return;
  if (file.size > MAX_BYTES) return showError(`${file.name} is over 100 MB. Split it into smaller files first.`);
  try {
    load(file.name, await file.text());
  } catch {
    showError(`${file.name} couldn't be read. Check it still exists, then open it again.`);
  }
}

const fileInput = $<HTMLInputElement>("file");
fileInput.addEventListener("change", () => {
  void openFile(fileInput.files?.[0]);
  fileInput.value = ""; // so the same file can be opened twice
});
document.addEventListener("dragover", (e) => e.preventDefault());
document.addEventListener("drop", (e) => {
  e.preventDefault();
  void openFile(e.dataTransfer?.files[0]);
});
$("sample-ssh").addEventListener("click", () => load("SSH example", sshSample));
$("sample-web").addEventListener("click", () => load("Web example", webSample));

$("export").addEventListener("click", () => {
  const url = URL.createObjectURL(new Blob([findingsToCsv(findings)], { type: "text/csv" }));
  h("a", { href: url, download: "tripline-findings.csv" }).click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});

const form = $<HTMLFormElement>("settings");
const keys = Object.keys(DEFAULT_SETTINGS) as (keyof Settings)[];
const field = (key: keyof Settings) => form.elements.namedItem(key) as HTMLInputElement;
for (const key of keys) field(key).value = String(settings[key]);
form.addEventListener("submit", (e) => e.preventDefault());
form.addEventListener("change", () => {
  if (!form.reportValidity()) return;
  settings = Object.fromEntries(keys.map((key) => [key, field(key).valueAsNumber])) as unknown as Settings;
  analyse();
});

let width = 0;
new ResizeObserver(([entry]) => {
  if (Math.abs(entry.contentRect.width - width) < 1) return;
  width = entry.contentRect.width;
  if (log.events.length) renderTimeline();
}).observe($("chart"));

load("SSH example", sshSample);
