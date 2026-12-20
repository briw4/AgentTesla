# 02 · Static analysis

Reading the file **without running it**: hashes, structure, then the .NET code in dnSpyEx.
Stages 2 and 3 were extracted inside the isolated VM by reflection only, so no malicious code ran.

## A. Identification

**1. It is a .NET program, 32-bit, disguised as a PDF.**
CAPA's header confirms the hashes and the format (raw output, run in the VM):
```
md5      a4630655240e626711a0f8da0632faa2
sha1     d78c7254d8a950e7949c3c6688a2e0d3ca5f7ae7
sha256   c7834a1e61260b87156453c5281e2dc6f922d6ffdced1cec6ad2c5507680fa17
format   dotnet
arch     i386
path     C:/Analysis/TeslaAgent.exe
```
- The original name ends in `.pdf____….exe` (double extension).
- The `.text` section has an entropy of **7.97/8**, so it is almost entirely encrypted data: the file is packed.

**2. Its metadata is fake.**
Company `dd`, description `ww`, original name `mfdw.exe`: random values meant to look like a normal app.
![Fake metadata](proofs/01-loader-fake-metadata.png)

## B. The four stages

The file is a chain of wrappers. Each stage decrypts the next one in memory:

![Loader stages](../diagrams/02-loader-stages.svg)

**3. Stage 1 decrypts a hidden resource and loads it in memory.**
It reads resource `Creeq`, XORs it with the key `HT57TQ8H7ZR9P5087VZH82`, then loads it with `Assembly.Load`. The word "Load" is hidden in an array so it doesn't appear as a plain string.
![Decrypt and load](proofs/02-loader-decrypt-and-load.png)

**4. Stage 1 passes hidden parameters in hex.**
`HQ = 6B444375` is "kDCu" (the image holding the payload), and `LQ = 777869` is "wxi" (its key).
![HQ / LQ](proofs/03-loader-hidden-parameters.png)

**5. Stage 2 decompresses stage 3 and runs it.**
It GZip-decompresses resource `WWW2` and calls `ReactionDiffusionLib.ReactionVessel`.
![GZip stage 3](proofs/04-stage2-gzip-stage3.png)

## C. The 37-second wait and a false alarm

**6. The first thing stage 2 does is sleep 37.5 seconds.**
`Thread.Sleep(37529)` is there so short sandbox runs see nothing (T1497.003). It explains the silence observed when the sample runs.
![Sleep](proofs/05-stage2-sleep-37s.png)

**7. CAPA's "anti-analysis" alert is a false positive.**
CAPA matched the regex `IDAT` (it looks for "ida.exe"), but `IDAT` is simply a PNG chunk name. Every match sits on a PNG `IDAT` header inside the file, so there is no analysis-tool detection here.
![CAPA](proofs/06-capa-false-positive.png)
![IDAT](proofs/07-idat-png-proof.png)

## D. The final payload and its configuration

I dumped the final payload from `RegSvcs.exe`'s memory with pe-sieve (see [dynamic analysis](../03-dynamic-analysis/)), then read it in dnSpyEx.

**8. The whole configuration sits in one class, `A.b`, and every value is encrypted.**
Each field calls `u.A(id)` to decrypt its value at runtime.
![Config class](proofs/08-config-class.png)

**9. The code sends stolen data by email.**
It uses `SmtpClient` with host, port, account and SSL taken from the config.
![SMTP code](proofs/09-smtp-send-code.png)

**10. I read the string decryptor `u.A` and rewrote it in PowerShell.**
It reads a 19,546-byte blob, where `id XOR first 4 bytes` gives the position of each string, then runs an XOR loop with a per-string key.
My version is in [`tools/decrypt_strings.ps1`](../tools/decrypt_strings.ps1).
![Blob](proofs/10-decryptor-blob.png)

**11. Keylogger and screenshot code exist, but only run if the config enables them.**
![Modules switch](proofs/11-modules-switch.png)
![Keyboard hook](proofs/12-keyboard-hook.png)
![Screen capture](proofs/13-screen-capture.png)

**12. The decrypted configuration (my script's output, password masked).**
The first line shows the payload's SHA-256 (`C8E68F…AD89`), the same file dumped by pe-sieve.
![Decrypted config](proofs/14-decrypted-config-output.png)

| Field | Value | Meaning |
|---|---|---|
| `m` / `l` | `mail[.]expertsconsultgh[.]co` / `587` | Attacker's SMTP server |
| `L` | `false` | **No SSL**: credentials travel in clear text |
| `N` | `oppong@expertsconsultgh[.]co` | Sending account (likely hacked) |
| `n` | *(masked, 11 chars)* | Account password |
| `O` | `info@ledcenter[.]by` | Where stolen data is sent |
| `D` / `d` | `true` / `hxxps://api[.]ipify[.]org` | Looks up the victim's public IP |
| `G` / `H` / `g` | `false` | Keylogger / clipboard / screenshots **off** |

**Conclusion:** this variant is a **password stealer only**. The attacker switched off the spying modules and sends the stolen data by unencrypted email.
