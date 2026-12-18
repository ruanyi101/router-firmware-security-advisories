# [CVE-TBD] D-Link DIR-600L REVB 2.17b02 Stack-based Buffer Overflow (CWE-121), Missing Authentication (CWE-306)

## VulDB Submission Fields

- Vendor: D-Link
- Product: DIR-600L REVB
- Version or Commit: 2.17b02
- Vulnerability: Stack-based Buffer Overflow (CWE-121), Missing Authentication (CWE-306)
- Advisory / Exploit URL: replace this with the URL of this directory after copying it to your public repository
- Description:

```
A stack-based buffer overflow vulnerability was discovered in D-Link DIR-600L firmware v2.17b02 (hardware revision B, the latest and final firmware for this revision; the product is End-of-Life). The HNAP handler hnap_main in htdocs/cgibin copies the action name taken from the SOAPAction HTTP header without length checks into a 256-byte stack buffer via sprintf and strcpy. The login check in the same function is a strstr whitelist over the SOAPAction string and can be satisfied independently of the action content, so the overflow is reachable pre-authentication. Reproduction: an unauthenticated request GET /HNAP1/ with SOAPAction containing 600 x 'E' after the last slash crashes the CGI child with SIGSEGV at si_addr=0x45454545 (SEGV_ACCERR), proving the saved return address is overwritten and the program counter is attacker-controlled. The target is a MIPS32 uClibc userspace on Linux 2.6.33 with no NX, ASLR, stack canaries or PIE. Demonstrated impact is denial of service with program-counter control; no full RCE chain is claimed. Related family disclosed on DIR-815 in 2015 (SAP10060/61, no CVE); no public record exists for DIR-600L rev B. Proposed CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H (6.5).
```

---

## Technical Disclosure

# CVE-TBD: Pre-authentication stack-based buffer overflow in D-Link DIR-600L hnap_main (SOAPAction header)

## Summary

D-Link DIR-600L (rev B) firmware 2.17b02 — the latest and final firmware for
this hardware revision — contains a stack-based buffer overflow in the HNAP
(Home Network Administration Protocol) handler `hnap_main` of the embedded
web server binary `htdocs/cgibin`. The action name taken from the
`SOAPAction` HTTP header is copied without length checks into a 256-byte stack
buffer. An unauthenticated remote attacker can crash the service and — as
demonstrated below — control the program counter (`si_addr=0x45454545` at the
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

`hnap_main` (offset 0x00412a48 in `htdocs/cgibin`) derives the HNAP action
name from everything after the last `/` in the `SOAPAction` header, with no
length limit, and performs multiple unbounded copies into the 256-byte stack
buffer `auStack_228` (the frame also holds a 260-byte `auStack_128`, directly
followed by the saved s0–s7 registers and the saved return address).
Decompiled sinks:

```c
// hnap_main, htdocs/cgibin @ 0x00412a48
sprintf(auStack_228, "%s%s.php\nShellPath=%s%s.sh\n",
 "/etc/templates/hnap/", action, "/var/run/", action); // 48 + 2*len(action)
...
strcpy(auStack_228, action); // len(action)+1
...
sprintf(auStack_228, "sh %s%s.sh > /dev/console [&]",
 "/var/run/", action); // 28 + len(action)
```

Authentication in the same function can be bypassed independently of the
action content (the login check is a `strstr` whitelist over the SOAPAction
string — the publicly known SAP10051 pattern), so the overflow is reachable
**pre-authentication**.

## Proof of Concept (non-destructive)

A single HTTP request; it only crashes the forked CGI child process — the
httpd parent keeps serving, so the device is not persistently affected.

```
GET /HNAP1/ HTTP/1.1
Host: <target>
SOAPAction: "http://purenetworks.com/HNAP1/GetDeviceSettings/<600 x 'E'>"
```

Observed result (host-side strace of the httpd worker):

```
--- SIGSEGV {si_signo=SIGSEGV, si_code=SEGV_ACCERR, si_addr=0x45454545} ---
```

`si_addr=0x45454545` ("EEEE") with `SEGV_ACCERR` means the CPU attempted to
jump to an address supplied by attacker-controlled input: the saved return
address was overwritten and **program-counter control is proven**
(evidence: `evidence/strace_hnap_overflow.log`).

Corroborating dynamic facts:

- 600 x "A" as action: the forked CGI receives SIGSEGV; the QEMU CPU dump at
 the fault (inside libc) shows `a0=a1=s2=0x41414141` — corrupted pointers
 derived from attacker input.
- A 700-byte cyclic (ragg2) pattern yields `a0=a1=s2=0x414b4141`, confirming
 byte-for-byte attacker control of the corrupted data.
- Length sweep: with L=260/300 the function epilogue
 (`lw ra, 0x...(sp)` at 0x413038) is reached before the crash; with L>=400
 the crash occurs inside a libc call near the sink — consistent with
 progressive stack-frame overwrite.

Control case: a short, well-formed action name (e.g. `GetDeviceSettings`)
takes the normal HNAP code path and returns a regular SOAP response with no
crash.

## Impact

A pre-authentication remote attacker on the LAN side can at minimum deny
service by repeatedly crashing the management service (observed, scored
below). Program-counter control is already demonstrated; the target is a
MIPS32 uClibc userspace on Linux 2.6.33 with **no NX, no ASLR, no stack
canaries and no PIE**, and public ROP techniques for this exact device family
are well documented, so development of a reliable remote code execution
exploit is an engineering exercise, not a research question. Per conservative
scoring practice the CVSS below reflects only the demonstrated impact (DoS).

Related work: a similar HNAP overflow family on DIR-815 was disclosed in 2015
(D-Link SAP10060/61, no CVE assigned). No public record exists for
DIR-600L rev B.

## CVSS 3.1

`CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` — **6.5 (Medium)**

Scored on the demonstrated impact (pre-auth crash / DoS). PC control is
proven; the lack of any binary hardening on the target makes RCE development
straightforward, but no full RCE chain is claimed here.

## Discovery

Vendor notified: <date-of-email> (product is EOL; no response expected).

## Proof of Concept

See the poc file(s) in this directory.
