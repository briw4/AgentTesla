# 04 · Network analysis

Traffic captured on the lab network (PCAP), plus the logs of the fake servers (INetSim).
**Raw PCAP files are not published**, because they contain the attacker's SMTP login in clear text.
The tables below are real tool output (a small read-only PCAP reader, `tcpdump`, and the INetSim mailbox).

## Findings and proofs

**1. In every run, the only unusual name the VM asked for was `api.ipify.org`.**
ipify is a legitimate service that returns your public IP. `.20` is the victim VM, `.10` is INetSim.
Attempts 1 and 2 are the first two automated detonations.

| Run        | Packet        | Time in capture | From → To     | What                                   |
| ---------- | ------------- | --------------- | ------------- | -------------------------------------- |
| Attempt 1  | #1204         | +104.2 s        | `.20` → `.10` | DNS query `api.ipify.org`              |
| Attempt 2  | #1225 / #1226 | +85.9 s         | `.20` ↔ `.10` | DNS query, then answer `192.168.56.10` |
| Attempt 2  | #1230         | +85.9 s         | `.20` → `.10` | TLS ClientHello, SNI = `api.ipify.org` |
| Run 2      | #2050 / #2051 | +222.0 s        | `.20` ↔ `.10` | DNS query and answer                   |
| Reboot run | #2702         | +266.2 s        | `.20` → `.10` | DNS query `api.ipify.org`              |

**2. Wireshark (run 2): the DNS query for `api.ipify.org`, answered by the fake server, followed by HTTPS (port 443) attempts.**
Frames 2050/2051, filter `dns || tcp.flags.syn==1`.
![Wireshark](proofs/01-wireshark-ipify.png)

**3. Sysmon shows *who* made that request: `RegSvcs.exe`, the injected process.**
This links the network traffic to the malware (T1016).
![Sysmon DNS](proofs/02-sysmon-dns-ipify.png)

**4. In runs 1 and 2 there was no exfiltration: zero mail or FTP packets.**

| `tcpdump` filter `tcp port 25 or 587 or 21` | Run 1 | Run 2 | Long run |
| ------------------------------------------- | ----- | ----- | -------- |
| Mail / FTP packets                          | 0     | 0     | 31       |

The VM had no saved credentials yet, so there was nothing to send.

**5. Long run: once I planted fake FileZilla credentials, the malware emailed them out.**
First the DNS lookup of the attacker's mail server, then SMTP on port 587:

| Packet   | Time in capture | What                                     |
| -------- | --------------- | ---------------------------------------- |
| #12791   | +1946.4 s       | DNS query `mail[.]expertsconsultgh[.]co` |
| #12792   | +1946.4 s       | INetSim answers `192.168.56.10`          |
| #12793 → | +1946.4 s       | SMTP session on port 587                 |

INetSim's fake mail server received this email. Excerpt of the real mailbox, decoded; CPU/RAM lines removed:
```
From: oppong@expertsconsultgh[.]co | To: info@ledcenter[.]by | Subject: PW_briwa/DESKTOP-6FGVBRG
Time: 11/11/2026 17:57:15
User Name: briwa
Computer Name: DESKTOP-6FGVBRG
OSFullName: Microsoft Windows 10 Pro
IP Address: <html>…INetSim default HTML page…</html>
Host: ftp.honeytoken-lab[.]test:21
Username: honey_user_lab
Password: HoneyPass-Lab-2026
Application: FileZilla
```
- The login uses `AUTH LOGIN` **without STARTTLS**, so the attacker's own login crosses the network in clear text. It is not shown here.
- The subject `PW_<user>/<computer>` is Agent Tesla's typical format, and it identifies the victim.
- `IP Address` contains the INetSim page because ipify was faked: this proves why the malware called ipify.
- The FileZilla account is my **fake honeytoken**, not a real credential.

**6. 25 minutes of simulated typing and copying produced no keylogger, clipboard or screenshot emails.**
A script typed 75 lines of bait text (fake logins) into Notepad and copied them to the clipboard:
![Fake user typing](proofs/03-fake-user-typing.png)
The mailbox afterwards held only `PW_` emails (one per launch), with zero `KL_` (keys), `SC_` (screenshots) or `CB_` (clipboard):
```
Subject: PW_briwa/DESKTOP-6FGVBRG
Subject: PW_briwa/DESKTOP-6FGVBRG
```
This matches the decrypted config: those modules are turned off.

## Summary

![Network flow](../diagrams/04-network-flow.svg)

Exfiltration is **conditional**: the malware only sends an email when it finds credentials. That is why there was none in runs 1 and 2.
