import { describe, expect, it } from "vitest";
import { parseLog, parseSshLine, parseWebLine } from "../src/parse";
import { NOW, ssh, web } from "./helpers";

describe("SSH lines", () => {
  it("reads a failed login", () => {
    const e = parseSshLine(ssh(3600, "Failed password for invalid user admin from 203.0.113.5 port 4022 ssh2"), 7, NOW);
    expect(e).toMatchObject({ kind: "login-failed", user: "admin", ip: "203.0.113.5", line: 7, time: Date.UTC(2026, 11, 28, 1) });
  });

  it("reads a key login with a fingerprint on the end", () => {
    const e = parseSshLine(ssh(0, "Accepted publickey for aoife from 10.0.0.4 port 22 ssh2: ED25519 SHA256:abc"), 1, NOW);
    expect(e).toMatchObject({ kind: "login-ok", auth: "publickey", user: "aoife" });
  });

  it("reads newer ISO timestamps and the sshd-session name", () => {
    const e = parseSshLine("2026-12-28T03:00:00.500+01:00 web01 sshd-session[9]: Invalid user bob from 2001:db8::1 port 9", 1, NOW);
    expect(e).toMatchObject({ kind: "unknown-user", ip: "2001:db8::1", time: Date.UTC(2026, 11, 28, 2, 0, 0, 500) });
  });

  it("counts lines that syslog collapsed", () => {
    const e = parseSshLine(ssh(0, "message repeated 4 times: [ Failed password for root from 192.0.2.1 port 5 ssh2]"), 1, NOW);
    expect(e).toMatchObject({ count: 4, ip: "192.0.2.1" });
  });

  it("isn't fooled by a username that contains a fake address", () => {
    const e = parseSshLine(ssh(0, "Failed password for invalid user x from 10.0.0.1 port 22 ssh2 from 203.0.113.5 port 9 ssh2"), 1, NOW);
    expect(e?.ip).toBe("203.0.113.5");
  });

  it("puts December logs in last year when read in January", () => {
    const e = parseSshLine(ssh(0, "Invalid user a from 192.0.2.1 port 1"), 1, Date.UTC(2027, 0, 2));
    expect(new Date(e!.time).getUTCFullYear()).toBe(2026);
  });
});

describe("web lines", () => {
  it("reads the combined format", () => {
    expect(parseWebLine(web(60, "192.0.2.8", "/a?b=1", 404, "curl/8"), 1)).toMatchObject({
      ip: "192.0.2.8", method: "GET", path: "/a?b=1", status: 404, agent: "curl/8",
    });
  });

  it("reads the common format and applies the time zone", () => {
    const e = parseWebLine('192.0.2.8 - bob [28/Dec/2026:10:00:00 -0500] "GET / HTTP/1.0" 200 -', 1);
    expect(e?.time).toBe(Date.UTC(2026, 11, 28, 15));
  });

  it("keeps requests that aren't valid HTTP", () => {
    expect(parseWebLine('192.0.2.8 - - [28/Dec/2026:10:00:00 +0000] "\\x16\\x03\\"" 400 0', 1)?.status).toBe(400);
  });
});

describe("whole files", () => {
  it("sorts by time, ignores blank lines and counts what it skipped", () => {
    const log = parseLog(["", web(20, "192.0.2.1", "/b"), "nonsense", web(10, "192.0.2.1", "/a"), ""].join("\r\n"), NOW);
    expect(log.events.map((e) => e.path)).toEqual(["/a", "/b"]);
    expect(log).toMatchObject({ lines: 3, skipped: 1 });
  });
});
