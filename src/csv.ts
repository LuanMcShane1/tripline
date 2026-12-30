import type { Finding } from "./types";

/**
 * Log text comes from attackers, and spreadsheets run cells that start with
 * = + - or @ as formulas. A leading apostrophe makes them plain text.
 */
export function csvCell(value: string): string {
  const safe = /^[=+\-@\t\r]/.test(value) ? `'${value}` : value;
  return `"${safe.replace(/"/g, '""')}"`;
}

export function findingsToCsv(findings: Finding[]): string {
  const header = ["Severity", "Finding", "Detail", "Addresses", "First seen", "Last seen", "Log lines", "ATT&CK", "Advice"];
  const rows = findings.map((f) => [
    f.severity,
    f.title,
    f.detail,
    f.ips.join(" "),
    new Date(f.start).toISOString(),
    new Date(f.end).toISOString(),
    String(f.events.length),
    `${f.technique.id} ${f.technique.name}`,
    f.advice,
  ]);
  return [header, ...rows].map((row) => row.map(csvCell).join(",")).join("\r\n");
}
