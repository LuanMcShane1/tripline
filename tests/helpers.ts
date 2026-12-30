import { parseLog } from "../src/parse";
import { detect } from "../src/rules";
import { DEFAULT_SETTINGS, type Settings } from "../src/types";

export const NOW = Date.UTC(2026, 11, 30);

const clock = (seconds: number) => new Date(seconds * 1000).toISOString().slice(11, 19);

/** An sshd line, `seconds` after midnight on 28 December. */
export const ssh = (seconds: number, message: string) => `Dec 28 ${clock(seconds)} web01 sshd[100]: ${message}`;
export const failed = (seconds: number, ip: string, user = "root") =>
  ssh(seconds, `Failed password for ${user} from ${ip} port 4000 ssh2`);
export const accepted = (seconds: number, ip: string, user = "root", auth = "password") =>
  ssh(seconds, `Accepted ${auth} for ${user} from ${ip} port 4000 ssh2`);
export const web = (seconds: number, ip: string, path: string, status = 200, agent = "Mozilla/5.0") =>
  `${ip} - - [28/Dec/2026:${clock(seconds)} +0000] "GET ${path} HTTP/1.1" ${status} 512 "-" "${agent}"`;

export const NOON = 12 * 3600;
export const times = <T>(n: number, make: (i: number) => T) => Array.from({ length: n }, (_, i) => make(i));

export function run(lines: string[], settings: Partial<Settings> = {}) {
  return detect(parseLog(lines.join("\n"), NOW).events, { ...DEFAULT_SETTINGS, ...settings });
}
/** Rule names only, e.g. ["brute-force"]. */
export const rulesHit = (lines: string[], settings?: Partial<Settings>) =>
  run(lines, settings).map((f) => f.id.split(":")[0]);
