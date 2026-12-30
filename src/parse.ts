import type { LogEvent } from "./types";

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const DAY = 86_400_000;

// "Dec 28 03:12:09 web01 sshd[812]: ..." or "2026-12-28T03:12:09.123+00:00 web01 sshd[812]: ..."
// OpenSSH 9.8+ logs as "sshd-session".
const SSH_LINE =
  /^(?:([A-Z][a-z]{2}) +(\d{1,2}) (\d{2}):(\d{2}):(\d{2})|(\d{4}-\d{2}-\d{2}T\S+)) \S+ sshd(?:-session)?\[\d+\]: (.*)$/;
const REPEATED = /^message repeated (\d+) times: \[ (.*)\]$/;

// Usernames are chosen by the attacker, who can send something like
// "x from 10.0.0.1 port 22" to frame another address. The greedy (.*) and the
// anchor at the end mean we always read the LAST "from", which sshd wrote.
const FAILED = /^Failed (\S+) for (?:invalid user )?(.*) from (\S+) port \d+(?: ssh2)?$/;
const UNKNOWN_USER = /^Invalid user (.*) from (\S+)(?: port \d+)?$/;
const ACCEPTED = /^Accepted (\S+) for (\S+) from (\S+) port \d+(?: ssh2)?(?:: .*)?$/;

// Apache / Nginx "common" and "combined" formats.
const WEB_LINE =
  /^(\S+) \S+ \S+ \[(\d{2})\/([A-Z][a-z]{2})\/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-])(\d{2})(\d{2})\] "((?:[^"\\]|\\.)*)" (\d{3}) \S+(?: "(?:[^"\\]|\\.)*" "((?:[^"\\]|\\.)*)")?/;

/** Classic syslog leaves out the year, so choose the latest one that isn't in the future. */
function syslogTime(month: number, day: number, h: number, m: number, s: number, now: number): number {
  const year = new Date(now).getUTCFullYear();
  const time = Date.UTC(year, month, day, h, m, s);
  return time > now + DAY ? Date.UTC(year - 1, month, day, h, m, s) : time;
}

export function parseSshLine(raw: string, line: number, now: number): LogEvent | null {
  const m = SSH_LINE.exec(raw);
  if (!m) return null;

  const time = m[6]
    ? Date.parse(m[6])
    : syslogTime(MONTHS.indexOf(m[1]), +m[2], +m[3], +m[4], +m[5], now);
  if (Number.isNaN(time)) return null;

  let message = m[7];
  let count = 1;
  const repeated = REPEATED.exec(message);
  if (repeated) {
    count = +repeated[1];
    message = repeated[2];
  }

  const base = { line, raw, time, count };
  let hit = FAILED.exec(message);
  if (hit) return { ...base, kind: "login-failed", auth: hit[1], user: hit[2], ip: hit[3] };
  hit = ACCEPTED.exec(message);
  if (hit) return { ...base, kind: "login-ok", auth: hit[1], user: hit[2], ip: hit[3] };
  hit = UNKNOWN_USER.exec(message);
  if (hit) return { ...base, kind: "unknown-user", user: hit[1], ip: hit[2] };
  return null;
}

export function parseWebLine(raw: string, line: number): LogEvent | null {
  const m = WEB_LINE.exec(raw);
  if (!m) return null;
  const month = MONTHS.indexOf(m[3]);
  if (month < 0) return null;

  const offset = (m[8] === "-" ? -1 : 1) * (+m[9] * 60 + +m[10]) * 60_000;
  const time = Date.UTC(+m[4], month, +m[2], +m[5], +m[6], +m[7]) - offset;
  const request = /^([A-Z]+) (.*?)(?: HTTP\/[\d.]+)?$/.exec(m[11]);

  return {
    line,
    raw,
    time,
    count: 1,
    kind: "request",
    ip: m[1],
    method: request?.[1],
    // Bots send junk that isn't valid HTTP. Keep it: the rules may still want it.
    path: request ? request[2] : m[11],
    status: +m[12],
    agent: m[13],
  };
}

export interface ParsedLog {
  events: LogEvent[];
  lines: number;
  /** Lines that weren't an SSH login or a web request. */
  skipped: number;
}

export function parseLog(text: string, now = Date.now()): ParsedLog {
  const events: LogEvent[] = [];
  let lines = 0;

  text.split(/\r?\n/).forEach((raw, i) => {
    if (!raw.trim()) return;
    lines++;
    const event = parseSshLine(raw, i + 1, now) ?? parseWebLine(raw, i + 1);
    if (event) events.push(event);
  });

  const skipped = lines - events.length;
  events.sort((a, b) => a.time - b.time || a.line - b.line);
  return { events, lines, skipped };
}
