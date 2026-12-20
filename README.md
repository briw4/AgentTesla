# AgentTesla-Malware

Static, dynamic and network analysis of an **Agent Tesla** sample (a .NET password stealer), done in an isolated lab.
Every finding below points to a screenshot or log that proves it.

**Lab:**
![VirtualBox](https://img.shields.io/badge/VirtualBox-183A61?logo=virtualbox&logoColor=white)
![Kali Linux](https://img.shields.io/badge/Kali_Linux-557C94?logo=kalilinux&logoColor=white)
![REMnux](https://img.shields.io/badge/REMnux-2E3440)
![INetSim](https://img.shields.io/badge/INetSim-2E3440)
![Windows 10](https://img.shields.io/badge/Windows_10-0078D6?logo=windows&logoColor=white)

**Static:**
![dnSpyEx](https://img.shields.io/badge/dnSpyEx-512BD4?logo=dotnet&logoColor=white)
![CAPA](https://img.shields.io/badge/CAPA-B22222)
![Python](https://img.shields.io/badge/Python-3776AB?logo=python&logoColor=white)
![PowerShell](https://img.shields.io/badge/PowerShell-5391FE?logo=powershell&logoColor=white)

**Dynamic:**
![Sysmon](https://img.shields.io/badge/Sysmon-0078D6)
![Procmon](https://img.shields.io/badge/Procmon-0078D6)
![Regshot](https://img.shields.io/badge/Regshot-0078D6)
![pe-sieve](https://img.shields.io/badge/pe--sieve-B22222)

**Network:**
![Wireshark](https://img.shields.io/badge/Wireshark-1679A7?logo=wireshark&logoColor=white)
![tcpdump](https://img.shields.io/badge/tcpdump-2E3440)

## Repository map

| Folder                                        | Content                                                                                       |
| --------------------------------------------- | --------------------------------------------------------------------------------------------- |
| [02-static-analysis](02-static-analysis/)     | Identification, the 4 stages, the 37 s wait, decrypting the malware's config                  |
| [03-dynamic-analysis](03-dynamic-analysis/)   | What it did when run: processes, evasion, persistence, injection, credential theft            |
| [04-network-analysis](04-network-analysis/)   | Wireshark/PCAP and the fake mail server: ipify, then SMTP exfiltration                        |
| [05-findings-and-iocs](05-findings-and-iocs/) | Static ↔ dynamic correlation, IOCs, MITRE ATT&CK, detection advice                            |
| [diagrams](diagrams/)                         | Summary diagrams: `.svg` to view, `.excalidraw` to edit on excalidraw.com                     |
| [tools](#tools)                               | My analysis scripts (see below)                                                               |

## The sample

| Field     | Value                                                              |
| --------- | ------------------------------------------------------------------ |
| File name | `Bank Information.pdf______….exe` (a fake PDF)                     |
| Source    | Public archive `2023-09-25-AgentTesla-malware-samples.zip`         |
| Type      | Windows PE32, .NET, packed (entropy 7.97/8)                        |
| Size      | 545,280 bytes                                                      |
| SHA-256   | `c7834a1e61260b87156453c5281e2dc6f922d6ffdced1cec6ad2c5507680fa17` |
| MD5       | `a4630655240e626711a0f8da0632faa2`                                 |
| SHA-1     | `d78c7254d8a950e7949c3c6688a2e0d3ca5f7ae7`                         |

## What it does
A fake PDF starts a packed .NET loader that waits 37 seconds, tells Defender to ignore it, copies itself and creates a scheduled task to restart at every logon, hides its real code inside the legitimate Microsoft program `RegSvcs.exe`, steals saved passwords, and emails them to the attacker.

![Attack flow](diagrams/05-attack-flow.svg)

## Key findings

|    | Finding                                                                                                        | Proven by                                          |
| --- | -------------------------------------------------------------------------------------------------------------- | -------------------------------------------------- |
| 1   | The file is a **4-stage loader**: the real malware only appears in memory.                                     | dnSpyEx (static)                                   |
| 2   | It **waits 37.5 s** before doing anything, to get past sandboxes.                                              | `Thread.Sleep(37529)` in code + 42 s gap in Sysmon |
| 3   | It adds **Defender exclusions** for itself and its copy.                                                       | Sysmon, Procmon, Regshot                           |
| 4   | It **copies itself** (hidden) to `%APPDATA%` and creates a **scheduled task** that restarts it at every logon. | Sysmon, Regshot, reboot test                       |
| 5   | It runs its payload inside **`RegSvcs.exe`** (process hollowing).                                              | pe-sieve: `is_pe_replaced = 1`                     |
| 6   | It asks **api.ipify.org** for the victim's public IP.                                                          | Sysmon DNS, Wireshark                              |
| 7   | It **steals passwords** from Edge and the Windows Credential Manager, and checks ~40 other apps, in 0.24 s.    | Procmon                                            |
| 8   | It **emails the stolen data** over SMTP (port 587, no encryption), only when it finds credentials.             | Fake mail server (INetSim)                         |
| 9   | Keylogger, clipboard and screenshot modules exist in the code but are **switched off** in this config.         | Decrypted config + 25 min test                     |

## Lab setup
The sample was only ever run inside an isolated Windows VM. Everything it tried to reach on "the Internet" was actually a fake server (INetSim).

![Lab topology](diagrams/01-lab-topology.svg)

- The sample stayed in a read-only quarantine folder on the host. It was never run there.
- It was copied into the VM with `VBoxManage guestcontrol`. Only text exports (CSV, XML, logs) and screenshots came back out.
- The VM was restored to the `clean-baseline` snapshot before and after every run.
- Defender and UAC were disabled **only in the VM**, so the malware could show its full behaviour.

The names `briwa` and `DESKTOP-6FGVBRG` that appear in the screenshots belong to the **throwaway victim VM**.

## Tools
My own scripts, in [tools](tools/). Run them only on an isolated analysis machine (REMnux or a lab VM).

| Script                                           | What it does                                                                                                                                         |
| ------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------- |
| [`pe_triage.py`](tools/pe_triage.py)             | Static PE triage: hashes, headers, .NET detection, sections + entropy, imports, resources. Only **reads** the file, never runs it. Needs `pefile`. |
| [`decrypt_strings.ps1`](tools/decrypt_strings.ps1) | My PowerShell rewrite of Agent Tesla's string decryptor `u.A(id)`. Decrypts the config class `A.b` from a pe-sieve dump, and **masks the SMTP password**. |

```bash
python3 -I tools/pe_triage.py sample.exe       
python3 -I tools/pe_triage.py sample.exe --md   
```
