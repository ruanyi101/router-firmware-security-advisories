# [CVE-TBD] D-Link DCS-1100 1.08.8707 Stack-Based Buffer Overflow

## VulDB Submission Fields

- Vendor: D-Link
- Product: DCS-1100
- Version or Commit: 1.08.8707 (Rev.A, image `DCS-1100L_DCS-1130L_1.08_8707.bin`, SHA-256 `b472a423b7aa20855fa0b5ebd2508e337fb933c67e43630f3aba196bf5fe1c57`)
- Vulnerability: Stack-Based Buffer Overflow (CWE-121)
- Advisory / Exploit URL: replace this with the URL of this directory after copying it to your public repository
- Description:

```
A stack-based buffer overflow vulnerability was discovered in D-Link DCS-1100 firmware v1.08.8707. The helper binary /bin/urlDecode, which the shell CGI framework (/var/www/infMain.sh and /var/www/cgiMain.sh) executes as `eval $(urlDecode "$QUERY_STRING")`, copies every `&`-separated query field into a 1024-byte stack buffer without any length check (loop at 0x000085c4, called from main at 0x00008b04); a second unbounded expansion (0x00008924) escapes `"` and `\` characters into another 1024-byte stack buffer. A query string longer than 1048 bytes therefore overwrites the saved return address of main, and a sufficiently long field gives the attacker full control of the program counter (verified: PC = 0x42424242). The vulnerable helper is invoked by all detection CGI scripts under /config/ (admin realm) and by /cgi/logout.cgi and /users/verify.cgi (any authenticated user). The device ships with the administrator account "admin" and an empty password, so the CGI endpoints are reachable without any prior knowledge on a factory-default camera. Because the CGI is executed by the root-owned lighttpd process, successful exploitation yields arbitrary code execution with root privileges. Reproduction: a GET request for /cgi/logout.cgi with a query string of 1064 'A' characters terminates urlDecode with SIGSEGV (lighttpd logs "Segmentation fault (core dumped)"), while a request with the crafted 1076-byte pattern 'AAAAAAAA...' + '%54%0d%01%00' + 16*'A' + 'BBBB' + '%10%fc%7f%40' + 8*'A' sets the saved return address to 0x42424242. Proposed CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H (8.8).
```

---

## Technical Disclosure

### Summary

D-Link DCS-1100 Rev.A firmware 1.08.8707 implements its web management interface as a thin
lighttpd front end (`sbin/lighttpd`, 1.4.26-devel) plus CGI binaries and shell CGI wrappers in
`/var/www`. All shell wrappers share `infMain.sh`/`cgiMain.sh`, which decode the query string
with the set-uid-free helper `/bin/urlDecode` and feed the result to `eval`.

`urlDecode` parses `name=value&name2=value2` into `name="value"` lines. Its parser has no
bounds checking at all: an oversized query string overwrites the caller's stack frame.

### Affected Product and Firmware

- Vendor: D-Link
- Product: DCS-1100 (Rev.A hardware), sold as DCS-1100L; the same image also targets DCS-1130L
- Firmware: **1.08.8707** (release package `DCS-1100_REVA_FIRMWARE_1.08.8707.ZIP`,
  SHA-256 `cacbd78ffdbd2d8cd87f1b9e25cd9fd5716800d5ee45d3e3a9a048ad839230e7`)
- Root filesystem: CramFS at 0x105260 of the ddPack payload, ARMv5 little-endian, uClibc 0.9.28
- Affected file: `/bin/urlDecode`, 4696 bytes, ARM ELF, stripped
- Status: latest published firmware for the DCS-1100 Rev.A (product is end-of-life)

### Vulnerability Details and Root Cause

`urlDecode` (`main` at 0x00008a88) allocates three 1024-byte stack buffers:

```
v6 = fp - 0x418   /* one "name=value" field, raw                          */
v5 = fp - 0x818   /* field name                                            */
v4 = fp - 0xC18   /* escaped value                                          */
```

For every iteration of `while (*argv[1])` it calls `sub_85C4(v6, argv[1], '&')`, which copies
bytes from the query string into `v6` until `&` or NUL **without any upper bound**
(0x000085c4-0x00008640). The remaining query string is shifted to the front of `argv[1]` and
the loop repeats.

The saved return address is stored at `[fp]`, i.e. 0x418 = 1048 bytes after the start of `v6`:

```
0x8bbc:  ldmdb  fp, {fp, sp, pc}
```

so a 1048-byte field overwrites it. The only side condition is that the loop reads `v7`
(the `argv[1]` pointer, stored at `fp-0x18` = `v6+1024`) before returning; a payload that
overwrites `fp-0x18` with a readable address containing a NUL byte (the test uses the binary's
zero-initialised `.bss` byte at 0x00010d54, encoded as `%54%0d%01%00`) makes the loop exit
normally and returns into the attacker-controlled address.

A second, independent overflow exists in `sub_8924` (0x00008924): it copies the decoded field
into `v4` (1024 bytes) while escaping `"` and `\` as two bytes each, so 1024 input bytes can
produce up to 2048 output bytes. This path is not needed to reach the return address but
corrupts `v5`/`v6`.

### Vulnerable Component / Function / Call Chain

```
HTTP request  ->  lighttpd (sbin/lighttpd)
              ->  /var/www/cgi/logout.cgi            (shell, root)
                    \-> . ../xmlFunctions.sh
                    \-> . ../cgiMain.sh
                          doIt()
                            -> eval $(urlDecode "$QUERY_STRING")
                                  -> /bin/urlDecode <query>
                                        main      0x00008a88
                                        sub_85C4  0x000085c4   unbounded copy  -> saved PC
                                        sub_8924  0x00008924   unbounded escape expansion
```

The same call chain exists in `/var/www/infMain.sh`, which is sourced by every `/config/*.cgi`
wrapper (`httpport.cgi`, `firmwareupgrade.cgi`, `ddnsproviders.cgi`, `led.cgi`, `upnp.cgi`,
`system_reboot.cgi`, `system_reset.cgi`, `notify_stream.cgi`, ...) and by `/users/verify.cgi`.

### Authentication Requirements and Attack Conditions

- `/config/*` is protected by HTTP Basic authentication with `require => user=admin`
  (`/etc/rc.d/init.d/lighttpd.sh`, `setupAuth`).
- `/cgi/logout.cgi` and `/users/verify.cgi` are protected with `require => valid-user` whenever
  `LiveAuth_byte == 1`, which is the factory default (the default TinyDB image contains
  `LiveAuth = 1`, `SnapAuth = 1`).
- The factory configuration creates the account `admin` with an **empty password**
  (`_AdminUser = "admin"`, `AdminPasswd = ""` in `/etc/db/dbinput.db`), and the htdigest file
  generated at boot therefore accepts `admin:` with no password.
- The CGI processes run as root (lighttpd is started as root and does not drop privileges).

Therefore an attacker on the network can trigger the overflow after a single HTTP request
carrying `Authorization: Basic YWRtaW46` (base64 of `admin:`), i.e. without any prior
knowledge on a factory-default device.

### Proof of Concept and Reproduction

Minimal crash (any authenticated CGI):

```
GET /cgi/logout.cgi?AAAAAAAAAAAAAAAA...A HTTP/1.1        (query string: 1064 'A')
Host: <camera>
Authorization: Basic YWRtaW46
```

Controlled program counter (same endpoint):

```
GET /cgi/logout.cgi?AAAA...(1024)%54%0d%01%00(16)AAAA...(16)BBBB%10%fc%7f%40(8)AAAA HTTP/1.1
```

The exact 1076-byte query string is stored in `poc-request.txt`. It places:
- `0x00010d54` (a zero byte in `.bss`) into the loop pointer `argv[1]` (`fp-0x18`),
- `0x407ffc10` into the stack-pointer slot,
- `0x42424242` into the saved return-address slot.

### Observed Results and Evidence

Reproduced on an isolated QEMU ARM chroot of the extracted root filesystem on an authorized
lab server:

1. `urlDecode` executed with a 1064-byte argument terminates with SIGSEGV; a 1024-byte
   argument does not.
2. `qemu-arm-static -g` + `gdb-multiarch`: after the crafted 1076-byte payload the process
   stops with `Program received signal SIGSEGV`, `pc 0x42424242`, `lr 0x8bac` — the saved
   return address was replaced by the attacker pattern.
3. End-to-end through the firmware's own lighttpd: `GET /cgi/logout.cgi?<payload>` with
   `admin:` credentials returns HTTP 200/500 and the lighttpd error log records
   `Segmentation fault (core dumped)` for the CGI child, while a normal request returns the
   logout XML page.

### Security Impact

An attacker who can reach the web interface (LAN, or WAN if remote management/port forwarding
is enabled) and who authenticates with the factory-default empty administrator password, or
with any low-privileged account for `/cgi/`, can corrupt the stack of a root-owned CGI and
redirect execution to arbitrary code. The ARMv5 platform has no execute-never support and the
binary is built without stack canaries, so a classic stack-shellcode exploit is feasible;
in any case the overflow is a reliable denial of service (the CGI dies on every request).

### CWE and CVSS Vector

- CWE-121: Stack-based Buffer Overflow
- CWE-20: Improper Input Validation (root cause)
- CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H (8.8)
  (PR:L because an account is required; on factory-default devices the password is empty)

### Related CVEs / Novelty Analysis

The publicly known vulnerabilities for DCS-1100/DCS-1130 are CVE-2013-1599 (command injection
in `rtpd.cgi`), CVE-2013-1601/1602/1603 (lums.cgi, RTSP cookie, hard-coded credentials),
CVE-2017-8405 (RTSP authentication disabled), CVE-2017-8410 (rtspd Authorization memcpy),
CVE-2017-8412 (mp4ts HTTP verb sprintf), CVE-2017-8413/8416 (dldps2121 UDP command execution and
strcpy), CVE-2017-8414 (orthrus `-f` sprintf) and CVE-2017-8415 (telnet hash). None of them
concerns `/bin/urlDecode`, the shell CGI framework, or the query-string parser. Searches for
`urlDecode`, `infMain.sh`, `cgiMain.sh`, the firmware version and the affected strings returned
no matching advisory, exploit or commit. This is assessed as a new, independent vulnerability.

### Suggested Remediation

- Replace the unbounded copies in `urlDecode` with length-checked equivalents (reject query
  strings longer than the destination buffer, and bound the escape expansion).
- Do not `eval` decoded user input; assign values through a non-evaluating mechanism.
- Require a non-empty administrator password at first boot and never ship a default credential.

### Disclosure Status

Privately disclosed to the vendor through the team's coordinated process; no public advisory
exists yet. CVE identifier pending (CVE-TBD).
