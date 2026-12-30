import type { Finding, LogEvent, Settings, Severity } from "./types";
import { countOf, eventsInBursts, groupBy } from "./window";

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;

type Rule = (events: LogEvent[], settings: Settings) => Finding[];

function finding(f: Omit<Finding, "start" | "end">): Finding {
  return { ...f, start: f.events[0].time, end: f.events[f.events.length - 1].time };
}

const plural = (n: number, one: string, many = `${one}s`) =>
  `${n.toLocaleString("en-GB")} ${n === 1 ? one : many}`;

const listSome = (items: string[], max = 4) =>
  items.length <= max ? items.join(", ") : `${items.slice(0, max).join(", ")} and ${items.length - max} more`;

const unique = (items: (string | undefined)[]) => [...new Set(items.filter((x): x is string => !!x))];

/* ---------- SSH ---------- */

/** Lots of failed logins from one address in a short time. */
export const bruteForce: Rule = (events, s) => {
  const failed = events.filter((e) => e.kind === "login-failed");
  return [...groupBy(failed, (e) => e.ip)].flatMap(([ip, group]) => {
    const burst = eventsInBursts(group, s.windowMinutes * MINUTE, s.failedLogins);
    if (!burst.length) return [];
    const users = unique(burst.map((e) => e.user));
    return finding({
      id: `brute-force:${ip}`,
      severity: "high",
      title: `${ip} is guessing SSH passwords`,
      detail: `${plural(countOf(burst), "failed login")} against ${plural(users.length, "account")}: ${listSome(users)}.`,
      advice: "Block the address, turn off password logins in favour of SSH keys, and run fail2ban to block repeat offenders.",
      technique: { id: "T1110.001", name: "Password Guessing" },
      ips: [ip],
      events: burst,
    });
  });
};

/** A password login that worked, right after a run of failures from the same address. */
export const breakIn: Rule = (events, s) =>
  [...groupBy(events, (e) => e.ip)].flatMap(([ip, group]) => {
    const failed = group.filter((e) => e.kind === "login-failed");
    // Key logins are left out: guessing passwords can't produce one.
    const logins = group.filter((e) => e.kind === "login-ok" && e.auth !== "publickey");

    const suspicious = logins.flatMap((login) => {
      const before = failed.filter((e) => e.time <= login.time && login.time - e.time <= HOUR);
      return countOf(before) >= s.failedLogins ? [{ login, before }] : [];
    });
    if (!suspicious.length) return [];

    const users = unique(suspicious.map((x) => x.login.user));
    const evidence = [...new Set(suspicious.flatMap((x) => [...x.before, x.login]))].sort((a, b) => a.time - b.time);
    return finding({
      id: `break-in:${ip}`,
      severity: "critical",
      title: `${ip} got into the ${listSome(users)} ${users.length === 1 ? "account" : "accounts"} after repeated failures`,
      detail: `${plural(countOf(suspicious[0].before), "failed login")} in the hour before a password login that worked.`,
      advice: "Ask the account owner if this was them. If not, treat the server as compromised: isolate it, reset the password and check what the session did.",
      technique: { id: "T1078", name: "Valid Accounts" },
      ips: [ip],
      events: evidence,
    });
  });

/** One address trying lots of different usernames. */
export const usernameGuessing: Rule = (events, s) => {
  const attempts = events.filter((e) => e.kind === "login-failed" || e.kind === "unknown-user");
  return [...groupBy(attempts, (e) => e.ip)].flatMap(([ip, group]) => {
    const burst = eventsInBursts(group, s.windowMinutes * MINUTE, 5, (e) => e.user ?? "");
    if (!burst.length) return [];
    const users = unique(burst.map((e) => e.user));
    return finding({
      id: `usernames:${ip}`,
      severity: "medium",
      title: `${ip} is trying different usernames`,
      detail: `${plural(users.length, "username")} tried: ${listSome(users)}.`,
      advice: "Check none of these accounts exist with a weak or default password, and limit who can log in with AllowUsers.",
      technique: { id: "T1110.003", name: "Password Spraying" },
      ips: [ip],
      events: burst,
    });
  });
};

/** One account attacked from many addresses, which per-IP limits miss. */
export const distributedAttack: Rule = (events) => {
  const failed = events.filter((e) => e.kind === "login-failed");
  return [...groupBy(failed, (e) => e.user ?? "")].flatMap(([user, group]) => {
    const burst = eventsInBursts(group, HOUR, 5, (e) => e.ip);
    if (!burst.length) return [];
    const ips = unique(burst.map((e) => e.ip));
    return finding({
      id: `distributed:${user}`,
      severity: "high",
      title: `${plural(ips.length, "address", "addresses")} are attacking the ${user} account`,
      detail: `${plural(countOf(burst), "failed login")} spread across ${listSome(ips)}. Each stays quiet enough to dodge per-address limits.`,
      advice: `Blocking addresses one by one won't keep up. Turn off password logins for ${user} and restrict SSH to a VPN or known addresses.`,
      technique: { id: "T1110", name: "Brute Force" },
      ips,
      events: burst,
    });
  });
};

export function isQuietHour(hour: number, start: number, end: number): boolean {
  // 22 to 5 wraps past midnight; 0 to 5 doesn't.
  return start <= end ? hour >= start && hour < end : hour >= start || hour < end;
}

/** Logins that worked, at a time nobody should be working. */
export const quietHours: Rule = (events, s) => {
  const logins = events.filter(
    (e) => e.kind === "login-ok" && isQuietHour(new Date(e.time).getUTCHours(), s.quietStart, s.quietEnd),
  );
  return [...groupBy(logins, (e) => `${e.user}@${e.ip}`)].map(([key, group]) =>
    finding({
      id: `quiet-hours:${key}`,
      severity: "low",
      title: `${group[0].user} logged in during quiet hours`,
      detail: `${plural(group.length, "login")} from ${group[0].ip}. This could be normal: backups and on-call staff do it too.`,
      advice: "Check with the account owner. If it's a scheduled job, note it down so it can be ruled out next time.",
      technique: { id: "T1078", name: "Valid Accounts" },
      ips: [group[0].ip],
      events: group,
    }),
  );
};

/* ---------- Web ---------- */

/** Undo URL encoding, twice, because attackers double-encode to slip past filters. */
export function decodePath(path: string): string {
  let out = path.replace(/\+/g, " ");
  for (let i = 0; i < 2; i++) {
    try {
      out = decodeURIComponent(out);
    } catch {
      break; // not valid encoding, so use what we have
    }
  }
  return out.toLowerCase();
}

const ATTACKS: { name: string; pattern: RegExp }[] = [
  { name: "SQL injection", pattern: /\bunion\b.{0,20}\bselect\b|'\s*(?:or|and)\s+['\d]|\bsleep\(\d|information_schema|;\s*drop\s+table/ },
  { name: "path traversal", pattern: /\.\.[/\\]|\/etc\/passwd/ },
  { name: "cross-site scripting", pattern: /<script|javascript:|\bonerror\s*=/ },
  { name: "command injection", pattern: /[;|`]\s*(?:cat|wget|curl|id|whoami|bash|sh)\b|\$\{jndi:/ },
];

export function attackType(e: LogEvent): string | null {
  const text = decodePath(e.path ?? "");
  const found = ATTACKS.find((a) => a.pattern.test(text));
  if (found) return found.name;
  return /\$\{jndi:/i.test(e.agent ?? "") ? "command injection" : null; // Log4Shell hides in headers
}

const succeeded = (e: LogEvent) => e.status !== undefined && e.status >= 200 && e.status < 300;

/** Attack code inside the URL. */
export const webAttack: Rule = (events) => {
  const attacks = events.filter((e) => e.kind === "request" && attackType(e));
  return [...groupBy(attacks, (e) => e.ip)].map(([ip, group]) => {
    const types = unique(group.map((e) => attackType(e) ?? undefined));
    const worked = group.filter(succeeded).length;
    return finding({
      id: `web-attack:${ip}`,
      severity: worked ? "high" : "medium",
      title: `${ip} tried ${listSome(types)}`,
      detail: worked
        ? `${plural(group.length, "request")} with attack code in the URL. ${worked} got a success response, so check whether the attack worked.`
        : `${plural(group.length, "request")} with attack code in the URL. None got a success response.`,
      advice: "Look at the code behind these URLs. Use parameterised queries, validate file paths and escape output.",
      technique: { id: "T1190", name: "Exploit Public-Facing Application" },
      ips: [ip],
      events: group,
    });
  });
};

const SECRET_FILE = /\/\.env(?:\.\w+)?(?:$|\?)|\/\.git\/|\/\.aws\/|\/\.ssh\/|\/id_rsa|\.sql(?:\.gz)?(?:$|\?)|\/wp-config\.php\./;

/** A file that should never be public was handed over. */
export const exposedFile: Rule = (events) => {
  const hits = events.filter((e) => e.kind === "request" && succeeded(e) && SECRET_FILE.test(decodePath(e.path ?? "")));
  return [...groupBy(hits, (e) => e.ip)].map(([ip, group]) =>
    finding({
      id: `exposed-file:${ip}`,
      severity: "critical",
      title: `Your server gave ${ip} a private file`,
      detail: `Served with a success response: ${listSome(unique(group.map((e) => e.path)))}.`,
      advice: "Open the URL yourself to confirm. If it's real, remove it from the web root and change every password and key it contained.",
      technique: { id: "T1552.001", name: "Credentials In Files" },
      ips: [ip],
      events: group,
    }),
  );
};

/** Lots of "not found" responses: someone is guessing URLs. */
export const urlScanning: Rule = (events, s) => {
  const missing = events.filter((e) => e.status === 404);
  return [...groupBy(missing, (e) => e.ip)].flatMap(([ip, group]) => {
    const burst = eventsInBursts(group, s.windowMinutes * MINUTE, s.notFound);
    if (!burst.length) return [];
    const paths = unique(burst.map((e) => e.path));
    return finding({
      id: `scan:${ip}`,
      severity: "medium",
      title: `${ip} is scanning for hidden pages`,
      detail: `${plural(burst.length, "request")} for pages that don't exist, such as ${listSome(paths, 3)}.`,
      advice: "Rate-limit the address, then check what it did find by looking at its successful requests.",
      technique: { id: "T1595.003", name: "Wordlist Scanning" },
      ips: [ip],
      events: burst,
    });
  });
};

/** Repeated 401 or 403 responses to one address. */
export const webLogin: Rule = (events, s) => {
  const denied = events.filter((e) => e.status === 401 || e.status === 403);
  return [...groupBy(denied, (e) => e.ip)].flatMap(([ip, group]) => {
    const burst = eventsInBursts(group, s.windowMinutes * MINUTE, s.failedLogins * 2);
    if (!burst.length) return [];
    return finding({
      id: `web-login:${ip}`,
      severity: "high",
      title: `${ip} keeps being refused access`,
      detail: `${plural(burst.length, "request")} refused at ${listSome(unique(burst.map((e) => e.path?.split("?")[0])), 3)}.`,
      advice: "If this is a login page, add rate limiting, account lockouts and multi-factor authentication.",
      technique: { id: "T1110.001", name: "Password Guessing" },
      ips: [ip],
      events: burst,
    });
  });
};

const TOOLS = /sqlmap|nikto|nmap|gobuster|dirbuster|feroxbuster|wpscan|nuclei|masscan|zgrab|hydra/i;

/** Attack tools that announce themselves. */
export const attackTool: Rule = (events) => {
  const hits = events.filter((e) => e.agent && TOOLS.test(e.agent));
  return [...groupBy(hits, (e) => e.ip)].map(([ip, group]) => {
    const tools = unique(group.map((e) => TOOLS.exec(e.agent!)?.[0].toLowerCase()));
    return finding({
      id: `tool:${ip}`,
      severity: "medium",
      title: `${ip} is using ${listSome(tools)}`,
      detail: `${plural(group.length, "request")} named the tool in the user agent. Careful attackers change this, so its absence proves nothing.`,
      advice: "Check whether you or your team ran a security test. If not, block the address.",
      technique: { id: "T1595.002", name: "Vulnerability Scanning" },
      ips: [ip],
      events: group,
    });
  });
};

const RULES: Rule[] = [
  breakIn, exposedFile, bruteForce, distributedAttack, webAttack,
  webLogin, usernameGuessing, urlScanning, attackTool, quietHours,
];

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];

/** Runs every rule and returns the findings, worst first. `events` must be sorted by time. */
export function detect(events: LogEvent[], settings: Settings): Finding[] {
  return RULES.flatMap((rule) => rule(events, settings)).sort(
    (a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) || a.start - b.start,
  );
}
