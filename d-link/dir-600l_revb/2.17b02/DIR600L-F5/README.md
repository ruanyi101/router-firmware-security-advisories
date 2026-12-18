# [CVE-TBD] D-Link DIR-600L REVB 2.17b02 Path Traversal / Local File Inclusion (CWE-22 / CWE-98), Information Exposure (CWE-200), Missing Authentication (CWE-306)

## VulDB Submission Fields

- Vendor: D-Link
- Product: DIR-600L REVB
- Version or Commit: 2.17b02
- Vulnerability: Path Traversal / Local File Inclusion (CWE-22 / CWE-98), Information Exposure (CWE-200), Missing Authentication (CWE-306)
- Advisory / Exploit URL: replace this with the URL of this directory after copying it to your public repository
- Description:

```
A path traversal vulnerability was discovered in D-Link DIR-600L firmware v2.17b02 (hardware revision B, the latest and final firmware for this revision; the product is End-of-Life). The fatlady.php script executed via hedwig.cgi concatenates the attacker-controlled service XML element directly into a file path (/htdocs/phplib/fatlady/<service>.php) with no dot-dot filtering, and hedwig.cgi performs no session validation (the uid cookie may be any string). Any existing .php file can therefore be loaded and executed with its output returned in the HTTP response. Reproduction: an unauthenticated POST /hedwig.cgi with body <postxml><module><service>../../webinc/getcfg/WIFI.WLAN-1.xml</service></module></postxml> returns the complete /wifi configuration tree including SSIDs, encryption modes and WPS state; DEVICE.ACCOUNT.xml and DDNS4.WAN-1.xml disclose account and DDNS/PPPoE data likewise. An unauthenticated LAN-side attacker can read virtually the entire device configuration database, including wireless keys and service credentials. Same root cause as CVE-2024-0769 (DIR-859) and the Hack2Win 2017 disclosure (DIR-850L); DIR-600L rev B was not listed as affected in either. Proposed CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N (6.5).
```

---

## Technical Disclosure

# CVE-TBD: Unauthenticated path traversal / local file inclusion in D-Link DIR-600L hedwig.cgi (fatlady service parameter) leading to full configuration disclosure

## Summary

D-Link DIR-600L (rev B) firmware 2.17b02 — the latest and final firmware for
this hardware revision — contains an unauthenticated path traversal in the
`service` element processed by `hedwig.cgi`/`fatlady.php`. The attacker
controlled service name is concatenated directly into a file path with no
`..` filtering, so any existing `*.php` file on the device can be loaded and
executed, and its output is returned in the HTTP response. Including the
configuration-export templates under `/htdocs/webinc/getcfg/` discloses the
device's full configuration tree — wireless keys, DDNS/PPPoE credentials,
port mappings and more — with no credentials required.

## Affected Product

- Vendor: D-Link
- Product: DIR-600L, hardware revision B (firmware image shared with DIR-600 rev Bx)
- Firmware: 2.17b02 (`DIR-600Bx_FW217b02.bin`, build 2014-03-13), the **latest**
 REVB release on D-Link's official legacy support site. The product is
 End-of-Life; no fix is available or expected.
- Firmware MD5: `2f953ec274caeab6bc643045da56ab29`

## Vulnerability Details

- Type: Path Traversal (CWE-22) / Local File Inclusion (CWE-98); Information Exposure (CWE-200); Missing Authentication for Critical Function (CWE-306)
- Root cause:

`htdocs/webinc/fatlady.php` (executed via `hedwig.cgi` → `xmldbc_ephp`)
concatenates the attacker-controlled `<service>` value directly into a file
path:

```php
// /htdocs/webinc/fatlady.php
$target = "/htdocs/phplib/fatlady/".$service.".php";
if (isfile($target)==1) dophp("load", $target);
```

There is no `..` filtering of any kind. In addition, `hedwig.cgi` itself
performs **no session validation**: `hedwigcgi_main` (offset 0x0040d030 in
`htdocs/cgibin`) never calls `sess_validate`/`sess_ispoweruser` and does not
check the return value of `sess_get_uid()` — the `uid` cookie may be any
arbitrary string.

Combining both facts, an unauthenticated attacker can make the device load
and execute any existing `*.php` file, with the file's output embedded in the
HTTP response.

## Proof of Concept (non-destructive)

Read-only request; no credentials needed (the `uid` cookie value is
arbitrary):

```
POST /hedwig.cgi HTTP/1.1
Host: <target>
Cookie: uid=lfi1
Content-Type: text/xml

<postxml><module><service>../../webinc/getcfg/WIFI.WLAN-1.xml</service></module></postxml>
```

Observed result: the HTTP response contains the device's complete `/wifi`
configuration tree — SSIDs, authentication/encryption modes, WPS state and
ACL policy (full capture: `evidence/wifi_config_disclosure.xml`, 50 lines of
XML obtained with zero credentials):

```xml
<wifi>
 <seqno>3</seqno>
 <max>2</max>
 <count>2</count>
 <entry>
 <uid>WIFI-1</uid>
 <opmode>AP</opmode>
 <ssid>dlink</ssid>
 <authtype>OPEN</authtype>
 <encrtype>NONE</encrtype>
 <wps><enable>1</enable><configured>0</configured>...
 ...
</wifi>
```

When a WPA/WPA2 pre-shared key is configured, the key travels in the same
tree and is disclosed likewise.

Additional verified targets on the same firmware:

- `../../webinc/getcfg/DEVICE.ACCOUNT.xml` → account names, group and session
 policy (password fields are masked `==OoXxGgYy==` when a password is set,
 and returned in clear when empty),
- `../../webinc/getcfg/DDNS4.WAN-1.xml` → the `/ddns4` tree including DDNS /
 PPPoE credentials when configured.

Control case: a well-formed, in-tree service name (e.g. a real fatlady
module) is loaded normally; a non-existent file simply produces
`<message>No modules for Hedwig</message>` — confirming the traversal, not
error handling, is what exposes the file content.

## Impact

An unauthenticated remote attacker on the LAN side can read virtually the
entire device configuration database (every service with a getcfg template),
including wireless keys, DDNS/PPPoE credentials, port-forwarding rules and
firewall policy. Beyond disclosure, the primitive executes arbitrary existing
`.php` files, which can be combined with pages that have side effects for
further impact.

This is the same root-cause pattern as CVE-2024-0769 (DIR-859) and the
Hack2Win 2017 disclosure (DIR-850L). DIR-600L rev B was never listed as an
affected product; this advisory documents the independent instance on this
product, confirmed exploitable on the latest firmware.

## CVSS 3.1

`CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` — **6.5 (Medium)**

Pre-authentication, LAN-adjacent, trivially exploitable, high confidentiality
impact (full configuration and credential disclosure), no integrity or
availability impact demonstrated for this primitive.

## Discovery

Vendor notified: <date-of-email> (product is EOL; no response expected).

## Proof of Concept

See the poc file(s) in this directory.
