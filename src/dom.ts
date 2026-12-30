type Attrs = Record<string, string | number | boolean | undefined>;
type Child = Node | string;

function build<T extends Element>(el: T, attrs: Attrs, children: Child[]): T {
  for (const [k, v] of Object.entries(attrs)) {
    if (v !== undefined && v !== false) el.setAttribute(k, v === true ? "" : String(v));
  }
  el.append(...children); // strings become text nodes, so log content can never run as HTML
  return el;
}

export const h = <K extends keyof HTMLElementTagNameMap>(tag: K, attrs: Attrs = {}, ...children: Child[]) =>
  build(document.createElement(tag), attrs, children);

export const svg = <K extends keyof SVGElementTagNameMap>(tag: K, attrs: Attrs = {}, ...children: Child[]) =>
  build(document.createElementNS("http://www.w3.org/2000/svg", tag), attrs, children);

export const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;

const part = (options: Intl.DateTimeFormatOptions) => new Intl.DateTimeFormat("en-GB", { timeZone: "UTC", ...options });
const TIME = part({ hour: "2-digit", minute: "2-digit" });
const DATE = part({ day: "numeric", month: "short" });

export const fmtTime = (t: number) => TIME.format(t);
export const fmtDate = (t: number) => DATE.format(t);

export function fmtRange(start: number, end: number): string {
  const a = `${fmtDate(start)}, ${fmtTime(start)}`;
  if (fmtDate(start) !== fmtDate(end)) return `${a} to ${fmtDate(end)}, ${fmtTime(end)}`;
  return fmtTime(start) === fmtTime(end) ? a : `${a} to ${fmtTime(end)}`;
}
