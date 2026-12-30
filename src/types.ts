export type EventKind = "login-failed" | "login-ok" | "unknown-user" | "request";

/** One log line, turned into something the rules can work with. */
export interface LogEvent {
  line: number;
  raw: string;
  /** Milliseconds since the epoch. */
  time: number;
  ip: string;
  kind: EventKind;
  /** Usually 1. Higher when syslog collapses repeats into a single line. */
  count: number;
  user?: string;
  /** SSH auth method: password, publickey, ... */
  auth?: string;
  method?: string;
  path?: string;
  status?: number;
  agent?: string;
}

export type Severity = "critical" | "high" | "medium" | "low";

export interface Finding {
  id: string;
  severity: Severity;
  title: string;
  /** What happened, in plain English. */
  detail: string;
  /** What to do next. */
  advice: string;
  /** MITRE ATT&CK technique. */
  technique: { id: string; name: string };
  ips: string[];
  events: LogEvent[];
  start: number;
  end: number;
}

export interface Settings {
  /** Failed logins from one IP before it counts as brute force. */
  failedLogins: number;
  /** Sliding window for burst rules, in minutes. */
  windowMinutes: number;
  /** "Not found" responses to one IP before it counts as scanning. */
  notFound: number;
  /** Logins from this hour... */
  quietStart: number;
  /** ...up to (not including) this hour are unusual. */
  quietEnd: number;
}

export const DEFAULT_SETTINGS: Settings = {
  failedLogins: 5,
  windowMinutes: 10,
  notFound: 15,
  quietStart: 0,
  quietEnd: 5,
};
