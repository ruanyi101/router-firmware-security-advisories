# [CVE-TBD] Hidden `twmode` WebShell in D-Link DAP-1360 webupg CGI (OS Command Execution)

## VulDB Submission Fields

- Vendor: D-Link
- Product: DAP-1360
- Version or Commit: 6.15E.UB01 (latest firmware, EOL; also verified on 6.08b01)
- Vulnerability: OS Command Injection via Hidden WebShell Interface (CWE-78)
- Advisory / Exploit URL: replace this with the URL of this directory after copying it to your public repository
- Description:

```
A hidden OS command execution (WebShell) vulnerability was discovered in D-Link DAP-1360 firmware v6.15E.UB01 (the latest and final release) and v6.08b01. The CGI binary /cgi-bin/webupg implements an undisclosed operator backdoor in function UPGCGI_WebShell: when a POST request carries name=shell together with key=twmode (a hard-coded magic value) and an arbitrary cmd parameter, the binary formats the command with sprintf/popen("%s 2>&1","r") and returns the command output in the HTTP response body, running as root. A stock front-end page /factory_mode.html, readable without authentication (HTTP 200), ships the matching hidden UI: pressing Ctrl+X in its MAC field reveals an interactive shell panel that submits the same request. Reproduction: after a normal login, curl -X POST http://TARGET/cgi-bin/webupg -H "Cookie: sessionid=<authenticated>" --data "name=shell&key=twmode&cmd=id" returns the output of id in the response body; verified in an emulated environment against the stock firmware binaries of both versions, where the handler log records "UPGCGI_WebShell: Command: echo ... 2>&1" followed by the echoed marker in the response. On firmware 6.08 the session ID is additionally predictable (time-seeded PRNG), which turns this into an unauthenticated remote code execution chain. The vendor fix v6.15E.UB01 only replaced sprintf with snprintf inside the same function while keeping the popen execution and the hard-coded key intact. Proposed CVSS:3.1/AV:A/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H (6.8).
```

---

## Technical Disclosure

# CVE-TBD: Hidden `twmode` WebShell in D-Link DAP-1360 webupg CGI (OS Command Execution)

## Summary
A hidden web shell ("WebShell") was discovered in the `/cgi-bin/webupg` CGI binary of the D-Link DAP-1360 (Rev F1) access point. After authentication, a POST request with the hard-coded magic key `twmode` and an arbitrary `cmd` parameter causes the CGI to execute the command as root via `popen()` and return its output in the HTTP response body. A stock engineering page (`/factory_mode.html`), readable without authentication, ships the matching hidden UI (Ctrl+X reveals an interactive shell panel). The backdoor is present and functional in the **final firmware release v6.15E.UB01**.

## Affected Product
- Vendor: D-Link
- Product: DAP-1360, hardware revision F1
- Firmware: **v6.15E.UB01 hotfix (latest/final release, EOL)** — verified; also present and verified in v6.08b01. The official 6.15 "fix" release only replaced the internal `sprintf` with `snprintf` (bounds-fixing the local 256-byte buffer) while keeping the `popen` execution and the hard-coded `twmode` key fully intact.

## Vulnerability Details
- Type: OS Command Injection / leftover privileged debug interface (CWE-78, related CWE-489)
- Root cause: `UPGCGI_WebShell` (at `0x004055c8` in v6.15, `0x00405660` in v6.08) parses two POST variables `key` and `cmd`:
 ```c
 if (strcmp(key, "twmode") == 0) { // hard-coded magic key
 snprintf(buf, 0x100, "%s 2>&1", cmd);
 stream = popen(buf, "r"); // executed as root (CGI runs as root)
 while (fgets(...)) fputs(..., stdout); // output echoed to HTTP response
 }
 ```
 The dispatcher reaches this handler when the first POST variable is `name=shell`, after the standard session check (`UPGCGI_CheckAuth`) passes.
- The front-end `/usr/www/factory_mode.html` is a stock page titled "Modify MAC" that is served to unauthenticated clients (HTTP 200). Its JavaScript contains a `doMacKey` handler: pressing **Ctrl+X** in the MAC input field toggles a hidden `#shellDiv` panel with a command input (`userbox`) and history (`cmdList`) that submits exactly this request. The same page also drives the `name=mac&newmac=` MAC-write handler, which is a separate command-injection sink (`echo %s>/proc/llconfig/macaddr` via `tbsSystem`, no server-side validation).

## Proof of Concept (non-destructive)
Verified in an isolated qemu-user emulation lab against the untouched firmware binaries of both versions (the emulated auth backend answers the stock session-check protocol; on a real device the cookie comes from a normal login):

```bash
# 1. (on a real device) log in and keep the session cookie
# 2. execute a marker command through the hidden shell:
curl -i -X POST "http://TARGET/cgi-bin/webupg" \
 -H "Cookie: sessionid=<authenticated-session>" \
 -H "Content-Type: application/x-www-form-urlencoded" \
 --data "name=shell&key=twmode&cmd=id"
# → HTTP response body contains the output of `id` (uid=0(root) ...)
```

Observed in the lab (handler debug log `/var/upgcgi.txt`, stock binary logging):
```
UPGCGI_WebShell: Post Variable after: key=twmode
UPGCGI_WebShell: Command: echo ... 2>&1
```
followed by the echoed marker (`TW-RCE-CO`) in the HTTP response body — runtime proof of command execution and output reflection. (Note for emulated reproduction: the tokenizer chain swallows the last character of `cmd`; append one filler character.)

Control: the same request with a wrong key (e.g. `key=twmodeX`) executes nothing and returns the ordinary handler response.

## Impact
- Any party with a valid management session obtains **interactive root command execution with output reflection** — full device compromise, configuration/persistence changes, and a pivot into the attached networks.
- Unauthenticated information disclosure: `GET /factory_mode.html` (HTTP 200, no login) publicly documents the existence of the backdoor UI (Ctrl+X hint, shell panel).
- Chain on v6.08: the session ID on 6.08 is generated from `srand(time(NULL))` (predictable — two CGI processes in the same second produce identical session IDs), so an attacker who can guess the login second can forge/hijack a session without credentials, converting this issue into an **unauthenticated** root RCE chain on 6.08. (D-Link fixed the session seeding in 6.15 by reading `/dev/urandom`, but left the WebShell itself in place.)
- The product is EOL; the final firmware remains affected with no patch path.

## CVSS 3.1
`CVSS:3.1/AV:A/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` = **6.8** (adjacent-network, low complexity, requires an authenticated session on the final firmware; scored on the confirmed impact — the unauthenticated 6.08 chain is described above but the score follows the standalone worst-case-supported configuration).

## Discovery

Vendor notified: pending (email to `security@dlink.com` prepared; will be sent before public submission of this advisory).
