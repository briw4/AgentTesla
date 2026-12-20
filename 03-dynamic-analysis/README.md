# 03 · Dynamic analysis

Running the sample in the isolated VM and recording everything it does.

| Run        | Tools                                             | Goal                       |
| ---------- | ------------------------------------------------- | -------------------------- |
| Run 1      | Sysmon, Regshot, PCAP (10 min)                    | Global behaviour           |
| Run 2      | Procmon with no filter (3 min)                    | File and registry detail   |
| Long run   | pe-sieve, fake FileZilla credentials (honeytoken) | Injection and exfiltration |
| Final run  | 25 min of simulated typing and copying            | Keylogger test             |
| Reboot run | Sysmon before and after reboot                    | Persistence                |

## Overview

![Process chain](../diagrams/03-process-chain.svg)

**1. Process tree:** `TeslaAgent.exe` → `powershell.exe` ×2 → `schtasks.exe` → `RegSvcs.exe`, then the sample quits.
![Process tree](proofs/01-process-tree-procmon.png)

**2. Timeline:** 42 seconds of nothing, then everything happens within one second ([CSV](proofs/17-sysmon-timeline-run1.csv)).

| Time                | Event          | What happens                                          |
| ------------------- | -------------- | ----------------------------------------------------- |
| 11:43:37            | Process (ID 1) | `explorer.exe` starts `TeslaAgent.exe` (double-click) |
| 11:43:37 → 11:44:20 |                | **42 s with no action**                               |
| 11:44:20.119        | Process (ID 1) | `powershell Add-MpPreference -ExclusionPath`          |
| 11:44:20.144        | File (ID 11)   | Copy `%APPDATA%\UdKqsDBADEYtex.exe`                   |
| 11:44:20.232        | Process (ID 1) | `schtasks /Create /TN "Updates\UdKqsDBADEYtex"`       |
| 11:44:20.322        | Process (ID 1) | `RegSvcs.exe` with no arguments                       |
| 11:44:23.152        | DNS (ID 22)    | `RegSvcs.exe` → `api.ipify.org`                       |
| 11:44:23.976        | Network (ID 3) | `RegSvcs.exe` → `192.168.56.10:443`                   |

The 42 s silence is the `Thread.Sleep(37529)` found in the [static analysis](../02-static-analysis/).
The sample was double-clicked twice by accident, so the CSV shows the chain twice.

## Step by step

**3. Launch:** `explorer.exe` starts the sample. The hashes match (MD5 `A463…FAA2`, SHA-256 `C783…FA17`).
![Launch](proofs/02-sysmon-launch.png)

**4. Defense evasion:** `powershell Add-MpPreference -ExclusionPath` makes Defender ignore its copy (T1562.001).
![Exclusion](proofs/03-sysmon-defender-exclusion.png)

**5. Self-copy:** it writes `%APPDATA%\UdKqsDBADEYtex.exe`.
![Copy](proofs/04-sysmon-self-copy.png)

**6. Persistence:** `schtasks /Create /TN "Updates\UdKqsDBADEYtex"` (T1053.005).
![Task](proofs/05-sysmon-scheduled-task.png)

**7. Injection target:** it starts `RegSvcs.exe` **with no arguments**, which is very unusual.
![RegSvcs](proofs/06-sysmon-regsvcs.png)

## Confirmed by other tools

**8. Procmon:** same exclusion and task creation.
![Procmon persistence](proofs/07-procmon-exclusion-and-task.png)

**9. Regshot:** the new task and the two Defender exclusions in the registry.
![Regshot keys](proofs/08-regshot-keys-added.png)
![Regshot values](proofs/09-regshot-values-added.png)

## Injection (process hollowing)

**10. pe-sieve:** `RegSvcs.exe`'s code was replaced (T1055.012). Reports: [scan](proofs/14-pesieve-scan_report.json), [dump](proofs/15-pesieve-dump_report.json).

| Field                       | Value      | Meaning                                         |
| --------------------------- | ---------- | ----------------------------------------------- |
| `is_pe_replaced`            | `1`        | The code in memory is no longer `RegSvcs.exe`   |
| `ep_modified`               | `1`        | Its entry point was changed                     |
| `replaced` / `implanted_pe` | `1` / `1`  | A foreign PE was placed in the process          |
| `dump_mode`                 | `UNMAPPED` | The hidden module was extracted from memory     |

The dumped module (168,448 bytes, SHA-256 `c8e68f…aad89`) is the Agent Tesla payload from the [static analysis](../02-static-analysis/).

## Credential theft

**11. Reads Edge's saved passwords and the Windows credential vault (T1555.003, T1555.004).**
![Credential reads](proofs/10-procmon-credential-reads.png)

**12. Looks for about 40 other applications in 0.24 seconds** ([CSV](proofs/16-procmon-credential-search.csv)).

| Target                                            | Operations | Result                |
| ------------------------------------------------- | ---------- | --------------------- |
| Windows credential stores                         | 105        | SUCCESS 96 → **read** |
| Edge                                              | 22         | SUCCESS 20 → **read** |
| VPN / remote (OpenVPN, NordVPN, VNC…)             | 24         | NOT FOUND             |
| Other Chromium browsers (18)                      | 18         | NOT FOUND             |
| Other mail clients (Foxmail, Mailbird…)           | 15         | NOT FOUND             |
| Messaging (Discord, Telegram…)                    | 8          | NOT FOUND             |
| FTP / SSH clients (FileZilla, WinSCP…)            | 7          | NOT FOUND             |
| Chrome, Firefox/Thunderbird, Opera/Brave, Outlook | 14         | NOT FOUND             |

NOT FOUND = the app isn't installed in the VM.

## Persistence, tested with a reboot

**13. After infection:** a logon task and a hidden copy (`ReadOnly, Hidden, System`, T1564.001) with the same SHA-256 as the original.
![After infection](proofs/11-after-infection.png)

**14. After reboot:** the Task Scheduler starts the copy one second after logon, and the whole chain runs again.
![After reboot](proofs/12-after-reboot.png)

## A false lead: "PROCMON25"

**15. Not anti-analysis:** the Procmon driver key is read during the self-copy, because Windows' `CopyFile` checks every filter driver.
![During copy](proofs/13-procmon25-during-copy.png)

## Not observed

- No `Run` registry key: persistence relies only on the scheduled task.
- No keylogger, clipboard or screenshot activity in 25 minutes, which matches the config (see [04](../04-network-analysis/)).
- Nothing written to disk except its own copy: the payload stays in memory.
