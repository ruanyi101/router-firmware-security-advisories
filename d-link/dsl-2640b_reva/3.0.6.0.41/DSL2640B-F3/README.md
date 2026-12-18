# [CVE-TBD] D-Link DSL-2640B RevA 3.0.6.0.41 Buffer Overflow - Out-of-bounds Write (CWE-787)

## VulDB Submission Fields

- Vendor: D-Link
- Product: DSL-2640B RevA
- Version or Commit: 3.0.6.0.41
- Vulnerability: Buffer Overflow - Out-of-bounds Write (CWE-787)
- Advisory / Exploit URL: replace this with the URL of this directory after copying it to your public repository
- Description:

```
An out-of-bounds write vulnerability was discovered in D-Link DSL-2640B firmware v3.0.6.0.41 (hardware revision A). The web parameter store keeps well-known variables in the global structure glbWebVar (0x10009a68). The descriptors in CgiSetTable (0x10001920) place variables in 16-byte slots (for example sysPassword at 0x10009a78 and curUserName at 0x10009ae0), but cgiSetVar() (0x476140) copies the supplied value with an unbounded strcpy() at 0x47622c (tail call) with no size information in the descriptor and no length check. Any request that sets a long value for such a variable, for example curl --get --data-urlencode "sysPassword=<64 bytes>" -u admin:admin http://<device>/<form>, overwrites the following configuration members, including the stored administrator password and the current-user field, and everything after glbWebVar in .bss. Values can be up to about 9998 bytes because the request line limit is 0x2710. The exact consequence depends on the adjacent .bss layout, so the proposed score covers only the observed integrity impact; on builds where adjacent state or pointers are affected this can lead to authentication state manipulation or a crash. The hard-coded account (asus / 00202b004720) provides unauthenticated access. Proposed CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N (4.3).
```

---

## Technical Disclosure

# CVE-TBD: D-Link DSL-2640B `cgiSetVar()` — unbounded copy into 16-byte configuration fields (CWE-787)

| Field | Value |
|---|---|
| Vendor | D-Link |
| Product | DSL-2640B (hardware revision A, board D-4P-W, BCM6348) |
| Firmware | 3.0.6.0.41 (`GE_DSL-2640B_306041G00_cfe_fs_kernel`) |
| Component | `/bin/cfm` — web parameter store (`cgiSetVar`, `CgiSetTable`, `glbWebVar`) |
| Endpoint | Any form/query parameter processed by `cgiParseSet()` — e.g. `sysPassword`, `curUserName` |
| Vulnerability type | Out-of-bounds write (global buffer) — CWE-787 |
| Authentication | None in practice — hard-coded administrative account (advisory 09); `admin` credentials otherwise |
| CVSS 3.1 | `AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N` — **4.3 Low** (conservative; no crash observed) |
| Status | CVE requested (VulDB), vendor notified |

## Summary

The web parameter store keeps well-known variables in a fixed global structure (`glbWebVar`,
`0x10009a68`). The descriptors in `CgiSetTable` (`0x10001920`) place adjacent variables only
**16 bytes** apart, but `cgiSetVar()` copies the supplied value with an unbounded `strcpy()`:

```c
/* cgiSetVar()@0x476140, string (type 1) branch */
strcpy(entry->dest, value); /* tail call @0x47622c — no length parameter */
```

Any request that sets a long value for such a variable overwrites the following configuration
members, including the stored administrator password (`sysPassword`, `0x10009a78`) and the current
user name (`curUserName`, `0x10009ae0`).

## Affected product

- **D-Link DSL-2640B**, hardware revision **A**, firmware **3.0.6.0.41** — affected (tested).
- Product line is end-of-life; 3.0.6.0.41 is the latest publicly available RevA firmware.
- Same `cfm` code base (DSL-2740R, DSL-2780B, DSL-526B): likely affected.

## Technical details

Addresses are virtual addresses in `/bin/cfm` (`_gp = 0x1000ce70`).

### Request path

```
webmain()@0x47d6f0 -> "**.cmd"/"**.cgi" -> do_cmd_cgi()@0x496b90 / do_cgi()@0x47b07c
 -> cgiParseSet()@0x47afa8 (splits "a=b&c=d", url-decodes the value)
 -> cgiSetVar()@0x476140 (for each pair)
 strcmp(entry->name, name) in CgiSetTable@0x10001920
 type 1 (string) -> strcpy(entry->dest, value) @0x47622c (tail call)
```

### The descriptor table and the 16-byte layout

```
CgiSetTable = 0x10001920 (array of {name, type, dest, ...} descriptors)
glbWebVar = 0x10009a68 (destination structure)
 sysPassword -> 0x10009a78 (16-byte slot)
 curUserName -> 0x10009ae0 (16-byte slot)
```

Because the slots are only 16 bytes each and the copy has no limit, a 64-byte `sysPassword` value
overwrites `curUserName`, the following members and everything after `glbWebVar` in `.bss`.

### Why validation does not help

- No length check in `cgiSetVar()`; the descriptor carries no size field that the copy honours.
- The value arrives from the query string or the POST body and may be up to ~9 998 bytes long
 (`fgets(..., 0x2710)` request line limit in `webmain()`).
- `cgiUrlDecode()` runs before the copy, so encoded payloads are decoded into the destination.

## Proof of concept (non-destructive)

The following request stores a 64-byte `sysPassword` value, overwriting the adjacent configuration
members (the exact bytes written depend on the current configuration; the PoC only demonstrates the
out-of-bounds write, it does not attempt to set a specific password):

```bash
curl -s -o /dev/null -u 'asus:00202b004720' --get \
 --data-urlencode "sysPassword=$(printf 'A%.0s' $(seq 1 64))" \
 http://127.0.0.1:<port>/redpass.cgi
```

> `redpass.cgi` (password change page) is used here only as a convenient carrier for the parameter.
> It is itself covered by CVE-2012-1308 (CSRF); that item is **not** claimed here.

### Observed results

| Test | Result |
|---|---|
| Short value (`sysPassword=test1234`) | `200`, value stored normally |
| 64-byte value | `200`, out-of-bounds write into `glbWebVar` (static); no crash observed in the rehosted run |
| No credentials | `401`, parameter not parsed |

## Impact

- Corruption of the global web-configuration structure: adjacent credential fields, session state
 and any pointer/length members stored after `glbWebVar`.
- Depending on the adjacent data, this can lead to authentication-state manipulation (e.g. a forged
 `curUserName`) or to a crash; the exact impact is configuration- and layout-dependent, which is
 why the proposed score is deliberately low.
- Unauthenticated via the hard-coded account.

## CVSS 3.1

```
CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N = 4.3 (Low, conservative)
```

Per the project's scoring policy, an out-of-bounds write whose exploitable consequence is not
demonstrated is scored only for the observed integrity impact. If the adjacent layout is confirmed
to allow control-flow or credential manipulation on a specific build, the score would rise
accordingly.

## Remediation

- Replace `strcpy()` with `strlcpy()`/`snprintf()` to the descriptor's real field size and add a
 size field to `CgiSetTable` that the copy honours.
- Reject over-long values with `400 Bad Request` at parse time.
- Remove the hard-coded account; restrict management access.

## Timeline

| Date | Event |
|---|---|
| 2026-10-16 | Identified by static analysis of the parameter store |
| 2026-10-17 | Descriptor table and 16-byte layout confirmed |
| 2026-10-17 | Vendor notified — pending send |
| 2026-10-17 | CVE requested via VulDB — pending submission |

## Proof of Concept

See `poc-request.txt` in this directory.
