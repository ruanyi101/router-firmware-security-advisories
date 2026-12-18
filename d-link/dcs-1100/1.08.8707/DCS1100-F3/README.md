# [CVE-TBD] D-Link DCS-1100 1.08.8707 Hidden Manufacturing Backdoor

## VulDB Submission Fields

- Vendor: D-Link
- Product: DCS-1100
- Version or Commit: 1.08.8707 (Rev.A, image `DCS-1100L_DCS-1130L_1.08_8707.bin`, SHA-256 `b472a423b7aa20855fa0b5ebd2508e337fb933c67e43630f3aba196bf5fe1c57`)
- Vulnerability: Hidden Functionality / Backdoor (CWE-912)
- Advisory / Exploit URL: replace this with the URL of this directory after copying it to your public repository
- Description:

```
A hidden manufacturing backdoor was discovered in D-Link DCS-1100 firmware v1.08.8707. The daemon /sbin/mfg_search is started at every boot by /etc/rc.d/init.d/mfg_search.sh and binds UDP port 5901. A 64-byte datagram beginning with the literal "ALPHA-MFG-TEST" and carrying command value 2 at offset 16 and a size at offset 20 makes the daemon open a TCP listener on the same port, accept a file of that size from the sender and, if the uploaded file contains the magic strings "mfg_pl1029cam" and "sn00py", install it as /tmp/mfg_pl1029cam (mode 0755) and execute it through system() with root privileges. No authentication or user interaction is required; the only restriction is that the client must be in the same subnet as the camera, which an attacker on the LAN satisfies trivially. The functionality is active for 90 seconds after each boot (the process exits with the alarm handler "alarm_handler: mfg_search exit (timeout)"), after which it is unavailable until the next reboot. Reproduction: send the 64-byte UDP datagram "ALPHA-MFG-TEST" + cmd=2 + size to port 5901/udp, then upload a shell script of that size containing the strings "mfg_pl1029cam" and "sn00py" over TCP port 5901; the device writes and executes it, so a marker file such as /tmp/mfg_pwned containing `id` (uid=0) appears within seconds. Proposed CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H (7.5).
```

---

## Technical Disclosure

### Summary

D-Link DCS-1100 Rev.A firmware 1.08.8707 ships a factory-test daemon, `/sbin/mfg_search`
(banner `mfg_search version 1.00.0822.2007`), which is started unconditionally at boot. It
implements a proprietary "ALPHA-MFG-TEST" protocol that allows a host on the same subnet to
upload and execute an arbitrary ELF/shell payload as root. This is an undocumented remote
code execution channel that is not reachable through the camera's authenticated interfaces.

### Affected Product and Firmware

- Vendor: D-Link
- Product: DCS-1100 Rev.A (DCS-1100L); the same image also targets DCS-1130L
- Firmware: **1.08.8707**
  - package SHA-256 `cacbd78ffdbd2d8cd87f1b9e25cd9fd5716800d5ee45d3e3a9a048ad839230e7`
  - image SHA-256 `b472a423b7aa20855fa0b5ebd2508e337fb933c67e43630f3aba196bf5fe1c57`
- Component: `/sbin/mfg_search` (ARM ELF, 19,040 bytes, stripped), started by
  `/etc/rc.d/init.d/mfg_search.sh` through the boot symlink
  `/etc/rc.d/rcS.d/S98mfg_search`
- Status: latest published firmware for the DCS-1100 Rev.A (end-of-life product)

### Vulnerability Details and Root Cause

`mfg_search` creates a UDP socket bound to `0.0.0.0:5901` and joins the 224.0.0.1 multicast
group (`init_socket`, 0x00009df4). The receive loop in `main` (0x0000aef0) accepts a 64-byte
datagram whose first bytes equal `"ALPHA-MFG-TEST"` (strcmp at 0x0000aef0+). The command
selector is the 32-bit word at offset 16 and the payload size at offset 20:

| value at offset 16 | action |
|---|---|
| 0 | CMD_SEARCH_DUT — status reply (discovery) |
| 1 | CMD_SET_IP — configure eth0/ra0 address with ioctl(SIOCSIFADDR) |
| 2 | CMD_BOOT_MFG — upload and execute a payload |

For CMD_BOOT_MFG the daemon calls `sub_A28C(client_ip, size)`, which:
1. creates a TCP socket bound to port 5901 and calls `listen()`;
2. `accept()`s a connection and rejects it unless the client is in the camera's subnet
   (`client_ip & netmask == local_ip & netmask`, a routing check, not an authentication);
3. `malloc(size + 8)`, reads `size` bytes from the socket;
4. writes them to `/tmp/mfg_pl1029cam_tmp` with mode 0755;
5. `popen("grep mfg_pl1029cam <file>")` and `popen("grep sn00py <file>")` — the file must
   contain both literals;
6. `kill -9 <pidof mfg_pl1029cam>`, `mv /tmp/mfg_pl1029cam_tmp /tmp/mfg_pl1029cam`;
7. `system("/tmp/mfg_pl1029cam &")` — executes the uploaded file as root;
8. `signal(SIGALRM, SIG_IGN)` — disables the 90-second watchdog.

The 90-second window is the `alarm(0x5A)` set in `main` before the receive loop; its handler
(`handler`, 0x00008cdc) prints `alarm_handler: mfg_search exit (timeout)` and calls `exit(0)`.
If a CMD_BOOT_MFG is processed within the window, the SIGALRM disposition is set to SIG_IGN
and the daemon stays alive until reboot.

### Vulnerable Component / Function / Call Chain

```
boot -> /etc/rc.d/rcS.d/S98mfg_search -> /sbin/mfg_search
      -> main 0x0000aef0        recvfrom(UDP/5901)
           strcmp(buf, "ALPHA-MFG-TEST")
           command = *(u32 *)(buf + 16)
           if command == 2:
              sub_A28C(client_ip, *(u32 *)(buf + 20))   @ 0x0000a28c
                 socket/bind/listen/accept  TCP/5901
                 read(size) -> /tmp/mfg_pl1029cam_tmp
                 popen(grep ...) ; system("/tmp/mfg_pl1029cam &")
```

### Authentication Requirements and Attack Conditions

- No authentication of any kind. The only check is that the TCP client's IP is in the same
  subnet as the camera (`boot_mfg`, "bad subnet" branch).
- An attacker on the LAN (or on the WAN side of a camera whose management port is forwarded)
  can reach UDP/TCP 5901.
- The functionality is only available during the first ~90 seconds after the device boots,
  unless it has already been successfully unlocked in that window. An attacker who can cause
  a reboot (power cycle, watchdog, or any of the denial-of-service issues in this firmware)
  can therefore reach it deterministically; an attacker can also simply wait for a reboot.

### Proof of Concept and Reproduction

The complete client is shipped as `poc.py` in this directory:

```
python3 poc.py <camera-ip>
```

It sends:

1. UDP 5901: 64 bytes — `"ALPHA-MFG-TEST\0"`, `struct.pack("<I", 2)` at offset 16,
   `struct.pack("<I", len(payload))` at offset 20;
2. TCP 5901: the payload, a shell script that contains the required literals
   `mfg_pl1029cam` and `sn00py` in a comment and then runs `id > /tmp/mfg_pwned`.

The daemon writes the payload to `/tmp/mfg_pl1029cam` with mode 0755 and executes it, so
`/tmp/mfg_pwned` appears on the camera containing `uid=0 gid=0`.

A non-destructive command (writing a marker file) is used deliberately; replacing it with any
other command yields arbitrary root code execution.

### Observed Results and Evidence

Reproduced on an isolated QEMU ARM chroot of the extracted root filesystem in a dedicated
dedicated network namespace with a point-to-point link between camera and client:

1. Within the boot window, the UDP request is acknowledged with a 64-byte
   `"ALPHA-MFG-TEST"` status datagram (status value 2), the TCP upload is accepted, and
   `/tmp/mfg_pwned` is created containing `uid=0 gid=0` — the uploaded script ran as root.
2. 95 seconds after daemon start, the same client gets no UDP reply and
   `Connection refused` on TCP 5901; the daemon log shows
   `alarm_handler: mfg_search exit (timeout)`. The window behaviour is therefore exactly as
   described.

### Security Impact

Unauthenticated (LAN) arbitrary code execution with root privileges during a window after
every boot. An attacker can disable the camera, use it as a foothold in the network, or
install persistent malware in `/tmp` (and, with the root shell, re-flash or modify the
configuration). The upload path is a plaintext, unauthenticated protocol with no integrity
check beyond two literal strings, and it is present in the latest firmware of an
end-of-life product.

### CWE and CVSS Vector

- CWE-912: Hidden Functionality (backdoor / debug functionality left in production)
- CWE-306: Missing Authentication for Critical Function
- CWE-78: OS Command Injection (`system()` on an attacker-supplied path)
- CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H (7.5)
  (AC:H because the channel is only open for ~90 s after each boot)

### Related CVEs / Novelty Analysis

The known DCS-1100/DCS-1130 vulnerabilities are CVE-2013-1599 (rtpd.cgi command injection),
CVE-2013-1601/1602/1603 (lums.cgi, RTSP cookie, hard-coded credentials), CVE-2017-8405
(RTSP authentication disabled), CVE-2017-8410 (rtspd Authorization memcpy), CVE-2017-8412
(mp4ts HTTP verb), CVE-2017-8413/8416 (dldps2121 UDP commands and strcpy), CVE-2017-8414
(orthrus) and CVE-2017-8415 (telnet hash). None of them relates to `/sbin/mfg_search`, to
port 5901, to the "ALPHA-MFG-TEST" protocol, or to the "mfg_pl1029cam"/"sn00py" payload
markers. Public searches for those strings and for the daemon name returned no advisory,
exploit or commit against this product; the 2025 DEF CON 33 talk on IoT backdoors discusses
D-Link CVE-2024-11062 and CVE-2024-48271, which concern different products and mechanisms.
This is assessed as a new, independent vulnerability.

### Suggested Remediation

- Remove `mfg_search` (and its boot symlink) from production firmware, or gate it behind a
  physical manufacturing jumper / signed manufacturing key.
- Never execute an uploaded file; if a factory test channel is unavoidable, require
  authentication and verify a vendor signature before execution.
- Restrict the daemon to a non-routable test interface and make it inactive in released
  images.

### Disclosure Status

Privately disclosed to the vendor through the team's coordinated process; no public advisory
exists yet. CVE identifier pending (CVE-TBD).
