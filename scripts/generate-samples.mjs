// Writes the two demo logs. Everything is invented: attacker addresses come from
// the ranges reserved for documentation (RFC 5737), and staff use private ones.
import { writeFileSync } from "node:fs";

let seed = 20261228;
const rand = () => ((seed = (seed * 48271) % 2147483647) / 2147483647);
const int = (min, max) => min + Math.floor(rand() * (max - min + 1));
const pick = (list) => list[int(0, list.length - 1)];
const at = (h, m = 0, s = 0) => Date.UTC(2026, 11, 28, h, m, s);
const MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(" ");
const two = (n) => String(n).padStart(2, "0");

const write = (file, rows) =>
  writeFileSync(new URL(`../samples/${file}`, import.meta.url), rows.sort((a, b) => a[0] - b[0]).map((r) => r[1]).join("\n") + "\n");

/* ---------- SSH ---------- */
const ssh = [];
const sshLine = (t, msg) => {
  const d = new Date(t);
  const stamp = `${MONTHS[d.getUTCMonth()]} ${String(d.getUTCDate()).padStart(2)} ${two(d.getUTCHours())}:${two(d.getUTCMinutes())}:${two(d.getUTCSeconds())}`;
  ssh.push([t, `${stamp} web01 sshd[${int(900, 32000)}]: ${msg}`]);
};
const fail = (t, user, ip, unknown = false) => {
  if (unknown) sshLine(t - 1000, `Invalid user ${user} from ${ip} port ${int(30000, 60000)}`);
  sshLine(t, `Failed password for ${unknown ? "invalid user " : ""}${user} from ${ip} port ${int(30000, 60000)} ssh2`);
};
const ok = (t, user, ip, auth = "publickey") => {
  sshLine(t, `Accepted ${auth} for ${user} from ${ip} port ${int(30000, 60000)} ssh2`);
  sshLine(t + 1000, `pam_unix(sshd:session): session opened for user ${user} by (uid=0)`);
};

// A normal working day, with the odd typo.
for (let i = 0; i < 46; i++) ok(at(int(8, 17), int(0, 59), int(0, 59)), pick(["aoife", "conor", "deploy"]), `10.0.0.${int(11, 16)}`);
for (let i = 0; i < 7; i++) fail(at(int(8, 17), int(0, 59), int(0, 59)), pick(["aoife", "conor"]), `10.0.0.${int(11, 16)}`);
// Nightly backup.
ok(at(2, 0, 4), "backup", "10.0.0.40");
// Password guessing that eventually works.
for (let i = 0; i < 64; i++) fail(at(3, 11) + i * 11_000, i % 4 ? "deploy" : "root", "198.51.100.23");
ok(at(3, 23, 2), "deploy", "198.51.100.23", "password");
// Username guessing.
"admin test oracle postgres ubuntu git jenkins ftpuser pi minecraft guest user".split(" ")
  .forEach((u, i) => { fail(at(9, 40) + i * 19_000, u, "203.0.113.77", true); });
// A slow attack from many addresses.
for (let i = 0; i < 27; i++) fail(at(19, 5) + i * 118_000, "root", `192.0.2.${10 + (i % 9) * 7}`);
// Background noise.
for (let i = 0; i < 22; i++) fail(at(int(0, 23), int(0, 59), int(0, 59)), "root", `203.0.113.${int(100, 250)}`);
write("ssh-auth.log", ssh);

/* ---------- Web ---------- */
const web = [];
const BROWSER = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36";
const hit = (t, ip, method, path, status, agent = BROWSER) => {
  const d = new Date(t);
  const stamp = `${two(d.getUTCDate())}/${MONTHS[d.getUTCMonth()]}/${d.getUTCFullYear()}:${two(d.getUTCHours())}:${two(d.getUTCMinutes())}:${two(d.getUTCSeconds())} +0000`;
  web.push([t, `${ip} - - [${stamp}] "${method} ${path} HTTP/1.1" ${status} ${int(180, 24000)} "-" "${agent}"`]);
};
// Shoppers, busier in the daytime.
for (let i = 0; i < 640; i++) {
  const hour = Math.min(23, Math.max(0, Math.round(14 + (rand() + rand() + rand() - 1.5) * 9)));
  hit(at(hour, int(0, 59), int(0, 59)), `10.20.${int(0, 5)}.${int(2, 250)}`, "GET",
    pick(["/", "/products", "/products/12", "/products/31", "/basket", "/about", "/style.css", "/search?q=boots", "/search?q=select+a+size"]), rand() < 0.02 ? 404 : 200);
}
// Scanning for hidden pages, and finding one that matters.
"admin backup old test dev phpmyadmin wp-admin wp-login.php config.php .git/config server-status api/v1/users console shell.php db.sql uploads private staging setup.php install.php xmlrpc.php actuator/env .aws/credentials vendor/phpunit cgi-bin/luci"
  .split(" ").forEach((p, i) => hit(at(4, 17) + i * 3000, "203.0.113.9", "GET", `/${p}`, 404, "gobuster/3.6"));
hit(at(4, 18, 20), "203.0.113.9", "GET", "/.env", 200, "gobuster/3.6");
// Attack code in URLs.
["/products?id=1%27%20OR%20%271%27=%271", "/products?id=1+UNION+SELECT+username,password+FROM+users", "/products?id=1;DROP+TABLE+users",
  "/products?id=1+AND+SLEEP(5)", "/download?file=..%252f..%252f..%252fetc%252fpasswd", "/search?q=%3Cscript%3Ealert(1)%3C/script%3E"]
  .forEach((p, i) => hit(at(13, 2) + i * 21_000, "198.51.100.140", "GET", p, i === 1 ? 200 : pick([400, 500]), "sqlmap/1.8"));
// Login guessing.
for (let i = 0; i < 38; i++) hit(at(21, 30) + i * 7000, "192.0.2.61", "POST", "/account/login", 401);
write("web-access.log", web);
