import { describe, expect, it } from "vitest";
import sshSample from "../samples/ssh-auth.log?raw";
import webSample from "../samples/web-access.log?raw";
import { csvCell } from "../src/csv";
import { decodePath, isQuietHour } from "../src/rules";
import { NOON, accepted, failed, rulesHit, run, ssh, times, web } from "./helpers";

const IP = "203.0.113.5";

describe("brute force", () => {
  it("fires at the threshold, not below it", () => {
    expect(rulesHit(times(4, (i) => failed(NOON + i, IP)))).toEqual([]);
    expect(rulesHit(times(5, (i) => failed(NOON + i, IP)))).toEqual(["brute-force"]);
  });

  it("ignores the same number of failures spread over a day", () => {
    expect(rulesHit(times(12, (i) => failed(i * 7000, IP)))).toEqual([]);
  });

  it("only includes events from the burst", () => {
    const lines = [failed(0, IP), ...times(5, (i) => failed(NOON + i, IP))];
    expect(run(lines)[0].events).toHaveLength(5);
  });

  it("counts collapsed syslog lines", () => {
    expect(rulesHit([ssh(NOON, `message repeated 5 times: [ Failed password for root from ${IP} port 5 ssh2]`)])).toEqual(["brute-force"]);
  });

  it("respects the settings", () => {
    expect(rulesHit(times(5, (i) => failed(NOON + i, IP)), { failedLogins: 6 })).toEqual([]);
  });
});

describe("break-in", () => {
  const guesses = times(6, (i) => failed(NOON + i, IP));

  it("is the top finding when a password login follows failures", () => {
    expect(run([...guesses, accepted(NOON + 60, IP)])[0]).toMatchObject({ severity: "critical", id: `break-in:${IP}` });
  });
  it("ignores key logins, other addresses and logins much later", () => {
    expect(rulesHit([...guesses, accepted(NOON + 60, IP, "root", "publickey")])).toEqual(["brute-force"]);
    expect(rulesHit([...guesses, accepted(NOON + 60, "10.0.0.1")])).toEqual(["brute-force"]);
    expect(rulesHit([...guesses, accepted(NOON + 7200, IP)])).toEqual(["brute-force"]);
  });
  it("ignores a login that came before the failures", () => {
    expect(rulesHit([accepted(NOON - 60, IP), ...guesses])).toEqual(["brute-force"]);
  });
});

describe("other SSH rules", () => {
  it("spots username guessing", () => {
    expect(rulesHit(times(5, (i) => ssh(NOON + i, `Invalid user u${i} from ${IP} port 1`)))).toEqual(["usernames"]);
  });
  it("spots one account attacked from many addresses", () => {
    expect(rulesHit(times(5, (i) => failed(NOON + i * 300, `192.0.2.${i}`)))).toEqual(["distributed"]);
  });
  it("spots quiet-hours logins", () => {
    expect(rulesHit([accepted(3 * 3600, "10.0.0.1", "aoife", "publickey")])).toEqual(["quiet-hours"]);
    expect(rulesHit([accepted(5 * 3600, "10.0.0.1", "aoife", "publickey")])).toEqual([]);
  });
  it("handles quiet hours that cross midnight", () => {
    expect([21, 22, 23, 0, 5, 6].map((h) => isQuietHour(h, 22, 6))).toEqual([false, true, true, true, true, false]);
  });
});

describe("web rules", () => {
  it.each([
    ["/p?id=1%27%20OR%20%271%27=%271", "SQL injection"],
    ["/p?id=1+UNION+ALL+SELECT+1", "SQL injection"],
    ["/f?x=..%252f..%252fetc%252fpasswd", "path traversal"],
    ["/s?q=%3Cscript%3E", "cross-site scripting"],
    ["/c?h=a;cat+/x", "command injection"],
  ])("recognises %s", (path, type) => {
    expect(run([web(NOON, IP, path, 400)])[0].title).toContain(type);
  });

  it.each(["/search?q=select+a+size", "/search?q=credit+union", "/blog/what's-or-isn't", "/a%zz", "/p?a=1;b=2"])(
    "leaves %s alone", (path) => expect(rulesHit([web(NOON, IP, path)])).toEqual([]),
  );

  it("raises severity when the server answered with success", () => {
    expect(run([web(NOON, IP, "/p?id=../x", 400)])[0].severity).toBe("medium");
    expect(run([web(NOON, IP, "/p?id=../x", 200)])[0].severity).toBe("high");
  });
  it("only reports a private file if it was served", () => {
    expect(rulesHit([web(NOON, IP, "/.env", 404)])).toEqual([]);
    expect(rulesHit([web(NOON, IP, "/.env", 200)])).toEqual(["exposed-file"]);
  });
  it("spots scanning, refused logins and attack tools", () => {
    expect(rulesHit(times(15, (i) => web(NOON + i, IP, `/${i}`, 404)))).toEqual(["scan"]);
    expect(rulesHit(times(10, (i) => web(NOON + i, IP, "/login", 401)))).toEqual(["web-login"]);
    expect(rulesHit([web(NOON, IP, "/", 200, "sqlmap/1.8")])).toEqual(["tool"]);
  });
  it("survives broken URL encoding", () => {
    expect(decodePath("/%E0%A4%A")).toBe("/%e0%a4%a");
  });
});

it("stops spreadsheet formulas in exported cells", () => {
  expect(csvCell('=HYPERLINK("x")')).toBe(`"'=HYPERLINK(""x"")"`);
});

describe("sample logs", () => {
  const sample = (text: string) => rulesHit(text.trim().split("\n"));

  it("finds every planted SSH attack and nothing else", () => {
    expect(sample(sshSample).sort()).toEqual(["break-in", "brute-force", "brute-force", "distributed", "quiet-hours", "quiet-hours", "usernames"]);
  });
  it("finds every planted web attack and nothing else", () => {
    expect(sample(webSample).sort()).toEqual(["exposed-file", "scan", "tool", "tool", "web-attack", "web-login"]);
  });
});
