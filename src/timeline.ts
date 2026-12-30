import { fmtDate, fmtTime, h, svg } from "./dom";
import type { Finding, LogEvent } from "./types";

const MINUTE = 60_000;
const STEPS = [1, 5, 10, 15, 30, 60, 120, 180, 360, 720, 1440, 2880, 10080, 43200].map((m) => m * MINUTE);

export interface Bucket { start: number; end: number; flagged: number; other: number }

/** Groups events into at most `max` equal time slots. */
export function bucketise(events: LogEvent[], flagged: Set<LogEvent>, max: number): Bucket[] {
  if (!events.length) return [];
  const first = events[0].time;
  const last = events[events.length - 1].time;
  const fits = (s: number) => Math.floor(last / s) - Math.floor(first / s) + 1 <= max;
  const step = STEPS.find(fits) ?? Math.ceil((last - first) / (max - 1) / STEPS[STEPS.length - 1]) * STEPS[STEPS.length - 1];
  const from = Math.floor(first / step) * step;
  const buckets = Array.from({ length: Math.floor((last - from) / step) + 1 }, (_, i) => ({
    start: from + i * step, end: from + (i + 1) * step, flagged: 0, other: 0,
  }));
  for (const e of events) buckets[Math.floor((e.time - from) / step)][flagged.has(e) ? "flagged" : "other"] += e.count;
  return buckets;
}

function niceMax(n: number): number {
  const p = 10 ** Math.floor(Math.log10(Math.max(n, 1)));
  return Math.max(4, [1, 2, 4, 5, 10].map((m) => m * p).find((m) => m >= n)!);
}

const label = (b: Bucket) =>
  b.end - b.start >= 1440 * MINUTE ? fmtDate(b.start) : `${fmtDate(b.start)}, ${fmtTime(b.start)} to ${fmtTime(b.end)}`;

/** Bar whose top corners are rounded and whose foot is square. */
function bar(x: number, y: number, w: number, height: number, round: boolean): string {
  const r = round ? Math.min(3, w / 2, height) : 0;
  return `M${x},${y + height}v${-(height - r)}q0,${-r} ${r},${-r}h${w - 2 * r}q${r},0 ${r},${r}v${height - r}z`;
}

export function drawTimeline(root: HTMLElement, events: LogEvent[], flagged: Set<LogEvent>, selected?: Finding): Bucket[] {
  const width = Math.max(280, root.clientWidth);
  const height = 230;
  const m = { top: 22, right: 4, bottom: 26, left: 38 };
  const plotW = width - m.left - m.right;
  const plotH = height - m.top - m.bottom;
  const buckets = bucketise(events, flagged, Math.min(96, Math.floor(plotW / 8)));
  if (!buckets.length) { root.replaceChildren(); return buckets; }

  const max = niceMax(buckets.reduce((n, b) => Math.max(n, b.flagged + b.other), 0));
  const slot = plotW / buckets.length;
  const y = (v: number) => m.top + plotH - (v / max) * plotH;
  const barW = Math.min(24, Math.max(2, slot - 2));

  const chart = svg("svg", { width, height, viewBox: `0 0 ${width} ${height}`, role: "img",
    "aria-label": "Bar chart of log events over time, split into events that are part of a finding and everything else" });

  if (selected) {
    const from = buckets[0].start;
    const step = buckets[0].end - from;
    const i0 = Math.floor((selected.start - from) / step);
    const i1 = Math.floor((selected.end - from) / step);
    chart.append(svg("rect", { x: m.left + i0 * slot, y: m.top, width: (i1 - i0 + 1) * slot, height: plotH, class: "band" }));
  }
  for (const v of [0, max / 2, max]) {
    chart.append(
      svg("line", { x1: m.left, x2: width - m.right, y1: y(v), y2: y(v), class: v ? "grid" : "axis" }),
      svg("text", { x: m.left - 8, y: y(v) + 4, "text-anchor": "end" }, v.toLocaleString("en-GB")),
    );
  }

  const tip = h("div", { class: "tip", hidden: true });
  const daily = buckets[buckets.length - 1].end - buckets[0].start > 2 * 1440 * MINUTE;
  const every = Math.max(1, Math.ceil(buckets.length / Math.floor(plotW / 78)));
  const hits: SVGElement[] = [];

  buckets.forEach((b, i) => {
    const x = m.left + i * slot + (slot - barW) / 2;
    const low = (b.flagged / max) * plotH;
    const top = (b.other / max) * plotH;
    if (b.flagged) chart.append(svg("path", { d: bar(x, y(b.flagged), barW, low, !b.other), class: "flagged" }));
    if (b.other) {
      const gap = b.flagged && top > 3 ? 2 : 0;
      chart.append(svg("path", { d: bar(x, y(b.flagged + b.other), barW, top - gap, true), class: "other" }));
    }
    if (i % every === 0 && m.left + i * slot < width - 34) {
      chart.append(svg("text", { x: m.left + i * slot, y: height - 6 }, daily ? fmtDate(b.start) : fmtTime(b.start)));
    }
    const hit = svg("rect", { x: m.left + i * slot, y: m.top, width: slot, height: plotH, class: "hit" });
    hit.addEventListener("pointerenter", () => {
      tip.replaceChildren(
        h("strong", {}, label(b)),
        h("span", {}, `${b.flagged.toLocaleString("en-GB")} part of a finding`),
        h("span", {}, `${b.other.toLocaleString("en-GB")} everything else`),
      );
      tip.hidden = false;
      const centre = m.left + (i + 0.5) * slot;
      tip.style.left = `${Math.max(0, Math.min(width - tip.offsetWidth, centre - tip.offsetWidth / 2))}px`;
    });
    hits.push(hit);
  });

  chart.append(...hits);
  chart.addEventListener("pointerleave", () => (tip.hidden = true));
  root.replaceChildren(chart, tip);
  return buckets;
}

export function timelineTable(buckets: Bucket[]): HTMLElement {
  return h("table", {},
    h("thead", {}, h("tr", {}, h("th", {}, "Time"), h("th", { class: "num" }, "Part of a finding"), h("th", { class: "num" }, "Everything else"))),
    h("tbody", {}, ...buckets.filter((b) => b.flagged + b.other).map((b) =>
      h("tr", {}, h("td", {}, label(b)), h("td", { class: "num" }, String(b.flagged)), h("td", { class: "num" }, String(b.other))))),
  );
}
