# [CVE-TBD] D-Link DIR-600L REVB 2.17b02 Stack-based Buffer Overflow (CWE-121), Missing Authentication (CWE-306)

## VulDB Submission Fields

- Vendor: D-Link
- Product: DIR-600L REVB
- Version or Commit: 2.17b02
- Vulnerability: Stack-based Buffer Overflow (CWE-121), Missing Authentication (CWE-306)
- Advisory / Exploit URL: replace this with the URL of this directory after copying it to your public repository
- Description:

```
A stack-based buffer overflow vulnerability was discovered in D-Link DIR-600L firmware v2.17b02 (hardware revision B, the latest and final firmware for this revision; the product is End-of-Life). The login handler authenticationcgi_main in htdocs/cgibin copies the id and password parameters with unbounded strcpy into stack buffers (1024 bytes, and 128 bytes on the GET branch) before any authentication logic runs. Reproduction: an unauthenticated request GET /authentication.cgi?id=<3000 x 'G'>&password=x crashes the CGI child with SIGSEGV at si_addr=0x47474747 (SEGV_ACCERR), proving the saved return address is overwritten and the program counter is attacker-controlled. The target is a MIPS32 uClibc userspace on Linux 2.6.33 with no NX, ASLR, stack canaries or PIE. Demonstrated impact is denial of service with program-counter control; no full RCE chain is claimed. Related family disclosed on DIR-815 in 2015 (SAP10060, no CVE); no public record exists for DIR-600L rev B. Proposed CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H (6.5).
```

---

## Technical Disclosure

# CVE-TBD: Pre-authentication stack-based buffer overflow in D-Link DIR-600L authentication.cgi (id/password parameters)

## Summary

D-Link DIR-600L (rev B) firmware 2.17b02 — the latest and final firmware for
this hardware revision — contains a stack-based buffer overflow in the login
handler `authentication.cgi`. The `id` and `password` parameters are copied
with `strcpy` into stack buffers **before any authentication logic runs**. An
unauthenticated remote attacker can crash the login service and — as
demonstrated below — control the program counter (`si_addr=0x47474747` at the
fault), i.e. hijack the execution flow.

## Affected Product

- Vendor: D-Link
- Product: DIR-600L, hardware revision B (firmware image shared with DIR-600 rev Bx)
- Firmware: 2.17b02 (`DIR-600Bx_FW217b02.bin`, build 2014-03-13), the **latest**
 REVB release on D-Link's official legacy support site. The product is
 End-of-Life; no fix is available or expected.
- Firmware MD5: `2f953ec274caeab6bc643045da56ab29`

## Vulnerability Details

- Type: Stack-based Buffer Overflow (CWE-121); Missing Authentication for Critical Function (CWE-306)
- Root cause:

`authenticationcgi_main` (offset 0x0040c230 in `htdocs/cgibin`) copies
externally supplied input with unbounded `strcpy` calls **before performing
any authentication** — the copies execute on every code path:

```c
// authenticationcgi_main, htdocs/cgibin @ 0x0040c230
// entry path, always executed:
strcpy(local_820, parse_uri("id")); // 1024-byte stack buffer
strcpy(local_420, parse_uri("password")); // 1024-byte stack buffer
...
// GET branch (when both id and password are non-empty):
strcpy(local_d28, id); // 128-byte stack buffer
strcpy(local_ca8, password); // 128-byte stack buffer
```

A long `id` parameter sequentially overwrites `local_820`, the neighboring
locals, the saved registers and finally the saved return address.

## Proof of Concept (non-destructive)

A single HTTP request; no cookie, no session, no credentials. It only crashes
the forked CGI child process — the httpd parent keeps serving.

```
GET /authentication.cgi?id=<3000 x 'G'>&password=x HTTP/1.1
Host: <target>
```

Observed result: HTTP 500, and the host-side strace of the httpd worker shows
the CGI child dying with:

```
--- SIGSEGV {si_signo=SIGSEGV, si_code=SEGV_ACCERR, si_addr=0x47474747} ---
```

`si_addr=0x47474747` ("GGGG") with `SEGV_ACCERR` means the CPU attempted to
jump to an address supplied by attacker-controlled input: the saved return
address was overwritten and **program-counter control is proven**
(evidence: `evidence/strace_authentication_cgi.log`).

Control case: a short, well-formed `id`/`password` pair takes the normal login
code path (credential check, session handling) with no crash.

## Impact

A pre-authentication remote attacker on the LAN side can at minimum deny
service against the device's login service (observed, scored below).
Program-counter control is already demonstrated; the target is a MIPS32
uClibc userspace on Linux 2.6.33 with **no NX, no ASLR, no stack canaries and
no PIE**, and public ROP exploitation of sibling devices in this family has
been documented, so reliable remote code execution is an engineering
exercise. Per conservative scoring practice the CVSS below reflects only the
demonstrated impact (DoS).

Related work: an overflow in the same-family login handler of DIR-815 was
disclosed in 2015 (D-Link SAP10060, no CVE assigned). No public record exists
for DIR-600L rev B.

## CVSS 3.1

`CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` — **6.5 (Medium)**

Scored on the demonstrated impact (pre-auth crash / DoS). PC control is
proven; the lack of any binary hardening on the target makes RCE development
straightforward, but no full RCE chain is claimed here.

## Discovery

Vendor notified: <date-of-email> (product is EOL; no response expected).

## Proof of Concept

See the poc file(s) in this directory.
