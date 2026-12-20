# 05 · Findings, IOCs and MITRE ATT&CK

## Static ↔ dynamic correlation
A finding is strongest when the code (static) and the behaviour (dynamic) agree.

### Confirmed

| Hypothesis                     | Static evidence                                         | Dynamic evidence                                                |
| ------------------------------ | ------------------------------------------------------- | --------------------------------------------------------------- |
| Multi-stage loader             | Entropy 7.97, `Assembly.Load`, 4 stages read in dnSpyEx | Payload only in memory                                          |
| Injection into a legit process | Loader code                                             | `RegSvcs.exe` with no arguments + pe-sieve `is_pe_replaced = 1` |
| Sandbox evasion by time        | `Thread.Sleep(37529)`                                   | 42 s silence before any action                                  |
| Persistence                    | Copy + task code                                        | Copy + task, restarted after reboot                             |
| Credential theft               | Password-store code in payload                          | Procmon reads of Edge + Credential Manager                      |
| Exfiltration by email          | Config: SMTP 587, SSL off                               | Email caught by INetSim (long run)                              |
| Public IP lookup               | Config: ipify = true                                    | DNS/HTTPS to `api[.]ipify[.]org`                                |

### Refuted

| Hypothesis                                 | Static evidence                        | Dynamic evidence                          |
| ------------------------------------------ | -------------------------------------- | ----------------------------------------- |
| Keylogger / screenshots / clipboard active | Code present, config = **false**       | Nothing in 25 min                         |
| Detects Procmon / VM                       | CAPA alert = PNG `IDAT` false positive | `PROCMON25` read = `CopyFile` side effect |

## Indicators of compromise (defanged)

| Type                                         | Value                                                                            |
| -------------------------------------------- | -------------------------------------------------------------------------------- |
| SHA-256 (sample = dropped copy)              | `c7834a1e61260b87156453c5281e2dc6f922d6ffdced1cec6ad2c5507680fa17`               |
| MD5                                          | `a4630655240e626711a0f8da0632faa2`                                               |
| SHA-256 stage 2 `Note.dll` (memory)          | `abed99881ce1e05907653d1697ae232575d0cf067fd5cc646e2e5ee9f7337c82`               |
| SHA-256 stage 3 `ReactionDiffusion` (memory) | `7ec118e70613ce2d9aee29cda2918ca710dde346c68d4da75c2ea0402e6d4391`               |
| SHA-256 final payload (memory dump)          | `c8e68f203b9337e1c2fcad8e7e07ef501ed983f5ea597172d7263631d65aad89`               |
| Dropped file                                 | `%APPDATA%\UdKqsDBADEYtex.exe` (ReadOnly + Hidden + System)                      |
| Scheduled task                               | `\Updates\UdKqsDBADEYtex`, trigger at logon                                      |
| Registry                                     | `HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\<sample and copy>`    |
| Process                                      | `RegSvcs.exe` with no arguments, child of an unknown executable                  |
| Command line                                 | `powershell Add-MpPreference -ExclusionPath "<path>"` from a user process        |
| SMTP server                                  | `mail[.]expertsconsultgh[.]co:587` (third-party domain, likely hacked)           |
| Sender / recipient                           | `oppong@expertsconsultgh[.]co` → `info@ledcenter[.]by`                           |
| Email subject                                | `PW_<user>/<computer>`                                                           |
| Domain (abused, legitimate)                  | `api[.]ipify[.]org`: don't block it on its own, watch *who* calls it             |
| User-Agent (from config)                     | `Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:99.0) Gecko/20100101 Firefox/99.0` |

## MITRE ATT&CK (observed or proven in code)

| Tactic              | Technique                                     | ID        |
| ------------------- | --------------------------------------------- | --------- |
| Execution           | User Execution: Malicious File                | T1204.002 |
| Defense Evasion     | Masquerading: Double File Extension           | T1036.007 |
| Defense Evasion     | Software Packing                              | T1027.002 |
| Defense Evasion     | Deobfuscate/Decode Files                      | T1140     |
| Defense Evasion     | Reflective Code Loading                       | T1620     |
| Defense Evasion     | Impair Defenses: Disable or Modify Tools      | T1562.001 |
| Defense Evasion     | Time Based Evasion                            | T1497.003 |
| Defense Evasion     | Process Hollowing                             | T1055.012 |
| Defense Evasion     | Hidden Files and Directories                  | T1564.001 |
| Persistence         | Scheduled Task                                | T1053.005 |
| Credential Access   | Credentials from Web Browsers                 | T1555.003 |
| Credential Access   | Windows Credential Manager                    | T1555.004 |
| Discovery           | System Network Configuration Discovery        | T1016     |
| Discovery           | System Information Discovery                  | T1082     |
| Command and Control | Mail Protocols                                | T1071.003 |
| Exfiltration        | Exfiltration Over Unencrypted Non-C2 Protocol | T1048.003 |

## How a defender can catch it
- **Hashes change** with every build (this campaign has 7 different hashes for 15 files), so watch **behaviour** instead.
- Alert on `RegSvcs.exe` started **with no arguments** by a non-Microsoft program.
- Alert on `Add-MpPreference -ExclusionPath` started by a user process.
- Alert on new scheduled tasks under `\Updates\` that point into `%APPDATA%`.
- Alert on outgoing SMTP (25/587) from workstations.
- **Cleanup order:** kill `RegSvcs.exe` → delete the task → remove the attributes (`attrib -r -s -h`) and delete the copy → remove the Defender exclusions → **change every saved password**.
