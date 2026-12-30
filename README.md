# Tripline

Open an SSH or web server log and see who attacked it, how, and what to do next. It runs entirely in your browser, so the log never leaves your computer.

**[Try the live demo](https://luanmcshane1.github.io/tripline/)**

![Tripline showing a break-in found in an SSH log](docs/screenshot.png)

## What it finds

| Finding | Triggered by | Severity | MITRE ATT&CK |
| --- | --- | --- | --- |
| Break-in | A password login that works within an hour of 5 failures from the same address | Critical | T1078 |
| Private file exposed | `.env`, `.git`, keys or database dumps served successfully | Critical | T1552.001 |
| SSH brute force | 5 failed logins from one address in 10 minutes | High | T1110.001 |
| Distributed attack | 5 addresses failing on one account within an hour | High | T1110 |
| Web attack | SQL injection, path traversal, XSS or command injection in a URL | High if the server returned success, otherwise medium | T1190 |
| Refused access | 10 responses of 401 or 403 to one address in 10 minutes | High | T1110.001 |
| Username guessing | 5 different usernames from one address in 10 minutes | Medium | T1110.003 |
| URL scanning | 15 missing pages requested by one address in 10 minutes | Medium | T1595.003 |
| Attack tools | sqlmap, nikto, gobuster and others in the user agent | Medium | T1595.002 |
| Quiet-hours login | Any login between 00:00 and 05:00 | Low | T1078 |

You can change the main limits under **Detection settings**.

## Supported logs

- OpenSSH: `/var/log/auth.log` (Debian, Ubuntu) or `/var/log/secure` (Red Hat, Fedora)
- Apache and Nginx access logs in the common or combined format

## Run it yourself

You need [Node.js](https://nodejs.org) 22 or newer.

```
npm install
npm run dev
```

`npm test` runs the tests and `npm run build` makes the production version.

## How it works

1. **Parse** (`src/parse.ts`): each line becomes an event with a time, address and type.
2. **Detect** (`src/rules.ts`): each rule is a function that takes the events and returns findings. To add a rule, write one and put it in the `RULES` list.
3. **Show** (`src/main.ts`, `src/timeline.ts`): findings, the lines behind them, and a timeline.

Some details worth a look:

- **Burst detection uses a sliding window** (`src/window.ts`). Two pointers move through the sorted events, so it takes linear time.
- **Log content is treated as hostile.** An attacker can put HTML or a fake IP address in a username. The parser reads the address that sshd wrote, the page never renders log text as HTML, and the CSV export neutralises spreadsheet formulas.
- **URLs are decoded twice**, which catches double-encoded attacks such as `..%252f`.

## Limitations

- Rules only find patterns they know. A clean result doesn't prove a server is safe.
- Someone who mistypes their password five times and then gets in looks the same as a break-in.
- Web logs don't include request bodies, so attacks sent by POST are invisible. Sites that return 200 for a failed login, as WordPress does, won't trigger the refused access rule.
- Classic SSH logs don't record a year or time zone. Tripline picks the most recent possible year and shows the server's own clock. Web log times are shown in UTC.

The example logs are invented, using addresses reserved for documentation. `npm run samples` regenerates them.

## Credits

Built with help from Claude, Anthropic's AI assistant. [MIT licence](LICENSE).
