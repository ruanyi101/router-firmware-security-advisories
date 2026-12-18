# [CVE-TBD] D-Link DIR-600L REVB 2.17b02 Missing Authentication (CWE-306), XML Injection (CWE-91)

## VulDB Submission Fields

- Vendor: D-Link
- Product: DIR-600L REVB
- Version or Commit: 2.17b02
- Vulnerability: Missing Authentication (CWE-306), XML Injection (CWE-91)
- Advisory / Exploit URL: replace this with the URL of this directory after copying it to your public repository
- Description:

```
A missing authentication vulnerability was discovered in D-Link DIR-600L firmware v2.17b02 (hardware revision B, the latest and final firmware for this revision; the product is End-of-Life). The configuration handler hedwigcgi_main in htdocs/cgibin never calls sess_validate and does not check the return value of sess_get_uid, so any arbitrary uid cookie value is accepted without a session, and the request body is merged into the xmldb configuration database via xmldbc_read. By closing the uid and session wrapper tags early while keeping the document well-formed, an attacker escapes the intended /runtime/session/<uid>/postxml subtree and writes arbitrary regular nodes anywhere under /runtime. Reproduction: an unauthenticated POST /hedwig.cgi with Cookie: uid=escC and body <postxml><mark>I2</mark></postxml></escC></session><evilC>PWN3</evilC><session><escC> makes xmldbc -g /runtime/evilC return PWN3. Verified boundaries: attribute-bound nodes refuse writes, multi-root documents are rejected, and writes are limited to the /runtime subtree. Impact: unauthenticated tampering with runtime state and other sessions' configuration data, forming the base of a second-order chain (an administrator's later SETCFG/ACTIVATE action consumes the poisoned data into unsanitized setcfg loads and service restart scripts). The missing-authentication aspect of hedwig.cgi on this device family is publicly known since Hack2Win 2017 (DIR-850L); the /runtime sibling-node write escape technique has no prior public record. Proposed CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N (4.3).
```

---

## Technical Disclosure

# CVE-TBD: Unauthenticated xmldb write via XML structure escape in D-Link DIR-600L hedwig.cgi

## Summary

D-Link DIR-600L (rev B) firmware 2.17b02 — the latest and final firmware for
this hardware revision — performs no authentication on the configuration
handler `hedwig.cgi`: any `uid` cookie value is accepted without a session,
and the request body is merged into the device configuration database
(xmldb). By closing the wrapper tags early, an attacker can escape the
intended `/runtime/session/<uid>/postxml` subtree and **write arbitrary
regular nodes anywhere under `/runtime`** — tampering with runtime state and
poisoning other sessions' configuration data, which forms the base of a
second-order attack chain.

## Affected Product

- Vendor: D-Link
- Product: DIR-600L, hardware revision B (firmware image shared with DIR-600 rev Bx)
- Firmware: 2.17b02 (`DIR-600Bx_FW217b02.bin`, build 2014-03-13), the **latest**
 REVB release on D-Link's official legacy support site. The product is
 End-of-Life; no fix is available or expected.
- Firmware MD5: `2f953ec274caeab6bc643045da56ab29`

## Vulnerability Details

- Type: Missing Authentication for Critical Function (CWE-306); XML Injection (CWE-91) / Improper Input Validation (CWE-20)
- Root cause:

`hedwigcgi_main` (offset 0x0040d030 in `htdocs/cgibin`):

1. **Never calls `sess_validate` / `sess_ispoweruser`.** It only calls
 `sess_get_uid()` to read the `uid` cookie string (max 255 chars, only `;`
 filtered) and does not check its return value — **the session is never
 verified to exist**.
2. It wraps the uid and the request body (starting at `<postxml>`) into a
 fixed template and writes it to `/var/tmp/temp.xml`:

 ```xml
 <runtime><session><uid>UID</uid>ATTACKER_CONTENT</session></runtime>
 ```

3. `xmldbc_read(0, 2, "/var/tmp/temp.xml")` merges the document into the
 xmldb configuration database.

Two primitives were verified dynamically:

**A. Session-subtree write with any uid (no session required).**
`Cookie: uid=<arbitrary>` + a POST body starting with `<postxml>` lands the
content under `/runtime/session/<uid>/postxml/*`. Verified: after the
request, `xmldbc -g /runtime/session/testpoc2/postxml/module/device/time/timezone`
returned `5` with no session ever established.

**B. XML structure escape → write to arbitrary nodes under /runtime.**
By closing `<uid>`/`</session>` early and injecting sibling nodes (while
keeping the document single-rooted and well-formed), writes land anywhere
under `/runtime`:

## Proof of Concept (non-destructive)

Writes a marker value into the volatile runtime tree (`/runtime` lives in
RAM; it is rebuilt from defaults on boot — nothing persistent is modified).
No credentials needed; the `uid` cookie value is arbitrary:

```
POST /hedwig.cgi HTTP/1.1
Host: <target>
Cookie: uid=escC
Content-Type: text/xml

<postxml><mark>I2</mark></postxml></escC></session><evilC>PWN3</evilC><session><escC>
```

Observed result: HTTP 200 with

```xml
<?xml version="1.0" encoding="utf-8"?>
<hedwig>
 <result>OK</result>
 <node></node>
 <message>No modules for Hedwig</message>
</hedwig>
```

and on the device:

```
# xmldbc -g /runtime/evilC
PWN3
```

(full transcript: `evidence/hedwig_poc_transcript.txt`). Creating new deep
subtrees and overwriting existing regular leaf nodes were both verified.

Honest boundaries (verified, stated for accuracy):

- attribute-bound nodes (e.g. `devconfsize`) refuse the write;
- multi-root documents (closing `</runtime>` and starting a second root) are
 rejected by the parser;
- the write range is limited to the `/runtime/*` subtree.

Control case: without the escape, content stays confined to
`/runtime/session/<uid>/postxml/*` as intended; with a syntactically broken
document the merge is rejected.

## Impact

An unauthenticated remote attacker on the LAN side can tamper with the
xmldb `/runtime` subtree: forge or poison the configuration data of arbitrary
sessions (including injecting a `valid=1` marker into a forged, attacker
crafted session configuration) and overwrite runtime state nodes.

This is a **second-order attack-chain primitive**: when an administrator
later triggers a pigwidgeon SETCFG/ACTIVATE action, `wand.php` consumes the
poisoned session data — the injected service names flow unsanitized into
`/htdocs/phplib/setcfg/<svc>.php` loads and `service <svc> restart` script
generation, enabling stored, second-order command injection / file inclusion.

Note on novelty: the missing-authentication aspect of hedwig.cgi on this
device family is publicly known since Hack2Win 2017 (DIR-850L), and the
Cookie-header overflow CVE-2025-15194 is a different root cause (fixed in
this firmware line). The **"/runtime sibling-node write escape via XML
structure injection" technique documented here has, to our knowledge, no
prior public record** on any model; this advisory claims that technique, not
a brand-new authentication flaw.

## CVSS 3.1

`CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N` — **4.3 (Medium)**

Pre-authentication, LAN-adjacent, low complexity; demonstrated impact is
limited integrity loss (runtime configuration-database tampering). The
higher-impact second-order chain requires a subsequent administrative action
and is therefore not scored here.

## Discovery

Vendor notified: <date-of-email> (product is EOL; no response expected).

## Proof of Concept

See the poc file(s) in this directory.
