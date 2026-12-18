# [CVE-TBD] Unauthenticated Stack Overflow in D-Link DAP-1360 webproc Variable Serialization

## VulDB Submission Fields

- Vendor: D-Link
- Product: DAP-1360
- Version or Commit: 6.15E.UB01 (latest firmware, EOL; also verified on 6.08b01)
- Vulnerability: Unauthenticated Stack-based Buffer Overflow in Variable Serialization (CWE-121)
- Advisory / Exploit URL: replace this with the URL of this directory after copying it to your public repository
- Description:

```
An unauthenticated stack-based buffer overflow vulnerability was discovered in D-Link DAP-1360 firmware v6.15E.UB01 (the latest and final release) and v6.08b01. In the main request handler of the CGI binary /cgi-bin/webproc, all session variables are serialized into a fixed 1024-byte stack buffer using unbounded sprintf calls: one loop appends every var: query parameter in the form name=value, and a second unbounded sprintf then appends a large hard-coded HTTP cookie header. Any request whose var: parameters exceed the buffer corrupts the stack frame; the saved return address is overwritten. Reproduction (an unauthenticated single GET, no login required): curl "http://TARGET/cgi-bin/webproc?getpage=html/index.html&var:page=<1400 bytes>" terminates the CGI process with a segmentation fault, and a request with 30 var: parameters of 200 bytes each triggers the same crash through the aggregate path; verified in an emulated environment against the stock firmware binaries of both versions, where the observed crash shows the return address overwritten by data from the cookie-header constant. This flaw is located in the variable serialization path of the main handler and is therefore distinct from the CVE-2023-32132 through CVE-2023-32146 family: those flaws were assigned to other functions (for example CVE-2023-32142 concerns a strcpy in WEB_GetCgiVars) and D-Link fixed them in v6.15E.UB01, while the serialization path described here was left unpatched and crashes the fixed firmware at essentially the same request sizes. Code execution potential depends on memory layout and has not been claimed; the confirmed impact is remote denial of the web management service. Proposed CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H (6.5).
```

---

## Technical Disclosure

# CVE-TBD: Unauthenticated Stack Overflow in D-Link DAP-1360 webproc Variable Serialization

## Summary
The main request handler of the `/cgi-bin/webproc` CGI of the D-Link DAP-1360 (Rev F1) serializes all session variables into a fixed 1024-byte stack buffer using unbounded `sprintf` calls. An unauthenticated attacker can overflow this buffer — and corrupt the stack frame, overwriting the saved return address — by sending a single GET request whose `var:` query parameters exceed the buffer, crashing the web management service. The flaw is present and confirmed in the **final firmware release v6.15E.UB01**, even though that release was issued specifically to fix the related ZDI-reported webproc overflows.

## Affected Product
- Vendor: D-Link
- Product: DAP-1360, hardware revision F1
- Firmware: **v6.15E.UB01 hotfix (latest/final release, EOL)** — verified; also present and verified in v6.08b01.

## Vulnerability Details
- Type: Stack-based buffer overflow (CWE-121, out-of-bounds write CWE-787)
- Root cause: in the main request handler of `webproc`, after variable parsing, all variables are serialized into `char acStack_630[1024]`:
 ```c
 // second loop over web variables — unbounded, pointer already advanced
 iVar = sprintf(p, "%s%s=%s", sep, name, value); // e.g. "var:page=AAAA..."
 p += iVar;
 ...
 sVar = strlen(acStack_630);
 sprintf(acStack_630 + sVar,
 "Content-type: text/html\r\n...expires=Mon, 31-Jan-2050 16:00:00 GMT;...", ...);
 ```
 No bound is enforced on the accumulated length. Parsing/serialization happens **before any authentication decision**, so no credentials are required to reach the overflow.
- Crash evidence: with `var:page` ≈1400 bytes the saved return address is overwritten; under a debugger the faulting PC/RA contain bytes of the hard-coded cookie-header constant (`Mon, 31-Jan-2050 16:00:00 GMT`), proving control data is overwritten from the response-construction path.

## Proof of Concept (non-destructive)
Verified in an isolated qemu-user emulation lab against the untouched firmware binaries of both versions. No authentication required:

```bash
# single-parameter form (crashes the CGI child):
curl -G "http://TARGET/cgi-bin/webproc" \
 --data-urlencode "getpage=html/index.html" \
 --data-urlencode "var:page=$(python3 -c 'print("A"*1400)')"
# → connection terminated abruptly (CGI killed by SIGSEGV); the management
# interface child process dies; repeated requests deny the web service.

# aggregate form (same crash, each parameter below the single-field threshold):
curl -G "http://TARGET/cgi-bin/webproc" \
 --data-urlencode "getpage=html/index.html" \
 $(python3 -c 'print(" ".join("--data-urlencode \"var:h%d=%s\"" % (i,"B"*200) for i in range(30)))')
```

Observed thresholds in the lab: v6.15 survives `var:page=1360` and crashes at `1400`; v6.08 crashes from smaller sizes (its `WEB_GetCgiVars` also had an unbounded copy, which 6.15 bounds with `strncpy`). Parameter selection is irrelevant — any `var:`-prefixed name works (`var:page`, `var:menu`, `var:foo`, …).

Control: identical requests with `var:`-less names (e.g. `foo=<1400 bytes>`) do not crash — confirming the `var:` serialization path as the vulnerable code.

### Relationship to CVE-2023-32132 … CVE-2023-32146 (ZDI-23-530 … 538)
Those issues were assigned to other functions (e.g. CVE-2023-32142 = `strcpy` of `var:page` inside `WEB_GetCgiVars`) and D-Link addressed them in v6.15E.UB01 (verified: `errorpage`/`nextpage`/`getpage` at 20 KB no longer crash, `WEB_GetCgiVars` uses `strncpy`). The overflow documented here lives in the **variable-serialization + response-header construction of the main handler** — a different function, different buffer, and an independent fix point — and remains fully triggerable on the fixed firmware.

## Impact
- Confirmed: unauthenticated remote denial of the web management service (repeated requests keep killing CGI children). Code-execution potential depends on memory layout (the overwritten return address is currently data from a fixed header constant) and is **not** claimed.
- The product is EOL; the final firmware remains affected.

## CVSS 3.1
`CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` = **6.5** (scored on the confirmed denial-of-service impact per "score what you proved" practice).

## Discovery

Vendor notified: pending.
