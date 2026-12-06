# C2SA INTEL — Digital Forensics Internship
## Module 2 | Weeks 3–4
### Volatile Memory Forensics, Process Tree Inspection, Injected Code & Rootkit Triage

**Track:** Digital Forensics and Incident Response (DFIR)  
**Cohort:** 1  
**Analyst:** Harish Choudhary  
**Framework:** Volatility 3 Framework 2.28.2  
**Analysis Environment:** Kali Linux (isolated VirtualBox VM)  
**Date:** December 2026

---

# 1. Case Overview & Evidence Integrity

## 1.1 Objective

The objective of this investigation was to perform volatile memory acquisition and forensic triage in accordance with the C2SA INTEL Module 2 curriculum.

The investigation focused on:

- Live RAM acquisition using WinPmem.
- Process hierarchy reconstruction.
- Detection of hidden or unlinked processes.
- Identification of suspicious executable memory regions.
- Static analysis of extracted memory regions.
- Network socket and process handle inspection.
- Extended DLL and kernel callback triage.

All activities were performed for authorized educational purposes using an isolated lab VM and a publicly released Cridex memory sample.

## 1.2 Tools Used

| Tool | Purpose |
|---|---|
| WinPmem | Live Windows RAM acquisition |
| Volatility 3 | Memory forensic analysis |
| sha256sum / certutil | SHA-256 integrity verification |
| strings | Static string extraction |
| file / xxd | Binary and PE header inspection |
| objdump | PE structure and import inspection |
| Kali Linux | Forensic analysis environment |
| VirtualBox | Isolated lab virtualization |

## 1.3 Evidence Inventory

### Evidence A — Live Windows RAM Capture

- Hostname: WIN-16M0CVL109G
- Operating System: Microsoft Windows Server 2025 Datacenter Evaluation
- OS Version: 10.0.26100
- Build: 26100
- Architecture: x64
- Virtualization: Oracle VirtualBox
- Acquisition tool: WinPmem
- Evidence file: `lab_memory_capture.raw`
- File size: 2,147,418,112 bytes

**SHA-256:**

`4946acebaecc521be9bcf16623e2923e1a25554b214971f392273a549b4180b1`

The hash was calculated using Windows `certutil` and independently checked after transferring the evidence to Kali Linux.

OS metadata was preserved in:

`evidence/task3.1/systeminfo.txt`

### Evidence B — Cridex Challenge Memory Sample

- Sample: Cridex
- Operating System: Windows XP SP3
- Build: 2600
- Architecture: 32-bit
- Evidence file: `cridex.vmem`
- File size: 536,870,912 bytes

**SHA-256:**

`02a63be2fcf3a63446c3c8ca9151aff963f888204d141e46c6be60ddde7c3e8d`

The sample hash was verified before forensic analysis.

## 1.4 Task 3.1 — Acquisition and OS Metadata Limitation

Live RAM acquisition using WinPmem completed successfully. The acquisition file was transferred to the Kali analysis VM and its SHA-256 hash was verified.

The Windows OS metadata was collected separately using `systeminfo`.

Volatility's `windows.info` plugin was also attempted against the acquired Windows Server 2025 memory image. During symbol resolution, Volatility attempted to retrieve and parse the Microsoft kernel PDB file. The operation repeatedly encountered an `InvalidAddressException` during PDB parsing. The Kali VM also experienced instability during this operation.

Therefore:

- RAM acquisition: Successful.
- SHA-256 verification: Successful.
- OS build metadata from `systeminfo`: Successful.
- Volatility `windows.info` output: Not successfully generated.

This is documented as a tool/symbol-processing limitation. The `systeminfo` output is not represented as a substitute for a successful Volatility `windows.info` result.

Supporting evidence:

- `evidence/task3.1/systeminfo.txt`
- `evidence/task3.1/screenshots/task3.1_systeminfo.png`
- `evidence/task3.1/screenshots/task3.1_ram_acquisition.png`
- `evidence/task3.1/screenshots/task3.1_sha256.png`
- `output/task3.1/banners.txt`
- `output/task3.1/symbol_debug.log`

---

# 2. Process Tree Anomaly Analysis

## 2.1 Methodology

The Cridex memory image was analyzed using:

- `windows.pstree`
- `windows.psscan`
- `windows.pslist`
- `windows.cmdline`

The purpose was to reconstruct parent-child process relationships and compare active process enumeration against pool-scanning results.

## 2.2 Process Hierarchy Findings

The process tree contained the following notable process relationships:

| PID | PPID | Process | Image Path | Start Time (UTC) |
|---:|---:|---|---|---|
| 4 | 0 | System | N/A | N/A |
| 368 | 4 | smss.exe | C:\WINDOWS\system32\smss.exe | 02:42:31 |
| 584 | 368 | csrss.exe | C:\WINDOWS\system32\csrss.exe | 02:42:32 |
| 608 | 368 | winlogon.exe | C:\WINDOWS\system32\winlogon.exe | 02:42:32 |
| 652 | 608 | services.exe | C:\WINDOWS\system32\services.exe | 02:42:32 |
| 664 | 608 | lsass.exe | C:\WINDOWS\system32\lsass.exe | 02:42:32 |
| 1004 | 652 | svchost.exe | C:\WINDOWS\System32\svchost.exe | 02:42:33 |
| 1484 | 1464 | explorer.exe | C:\WINDOWS\explorer.exe | 02:42:36 |
| 1640 | 1484 | reader_sl.exe | C:\Program Files\Adobe\Reader 9.0\Reader\Reader_sl.exe | 02:42:36 |

Additional service processes included `svchost.exe`, `spoolsv.exe`, `alg.exe`, and Windows Update processes.

## 2.3 Anomalous Parent PID Observation

The most notable process-tree observation involved:

- Process: `explorer.exe`
- PID: 1484
- Reported PPID: 1464

PID 1464 was not visible in the collected `pstree`, `psscan`, `pslist`, or `cmdline` outputs.

This creates an unresolved parent-process reference.

Possible explanations include a terminated parent process, an unavailable process object, or an enumeration limitation.

**Assessment:** This is an investigation lead, not conclusive evidence of malware or Direct Kernel Object Manipulation (DKOM).

## 2.4 Process Scanning Cross-Reference

The `windows.psscan` output contained 17 process records.

No additional process was identified by `psscan` compared with the process records observed through the other enumeration results.

This means no separate unlinked process was confirmed through this comparison.

## 2.5 Command-Line Analysis

The `windows.cmdline` output was reviewed for unusual execution arguments.

Notable observations:

- Windows system processes used expected system paths.
- `svchost.exe` instances included service-group arguments such as `-k netsvcs`, `-k rpcss`, and `-k NetworkService`.
- `wuauclt.exe` included a Windows Update-related argument.
- `reader_sl.exe` was associated with Adobe Reader.
- No obvious `cmd.exe` or PowerShell execution was observed in the collected output.

**Assessment:** The unexplained PPID for Explorer requires further investigation. The available process enumeration does not independently establish malicious process execution.

Evidence:

- `output/task3.2/pstree.txt`
- `output/task3.2/psscan.txt`
- `output/task3.2/pslist.txt`
- `output/task3.2/cmdline.txt`
- `output/task3.2/analysis_notes.txt`

Screenshots:

- `evidence/task3.2/screenshots/task3.2_pstree.png`
- `evidence/task3.2/screenshots/task3.2_psscan.png`
- `evidence/task3.2/screenshots/task3.2_cmdline.png`

---

# 3. Code Injection Hunting — Malfind Findings

## 3.1 Methodology

The `windows.malware.malfind` plugin was executed with the `--dump` option to identify suspicious Virtual Address Descriptor (VAD) regions.

The investigation focused on:

- PAGE_EXECUTE_READWRITE memory protections.
- Private executable memory regions.
- MZ/PE header indicators.
- Static strings.
- SHA-256 hashes.
- PE structure and imported APIs.

Extracted memory regions were inspected statically. No extracted binary or payload was executed.

## 3.2 Notable Malfind Findings

Two particularly notable regions were identified:

| PID | Process | VAD Start | VAD End | Protection | Observation |
|---:|---|---|---|---|---|
| 1484 | explorer.exe | 0x1460000 | 0x1480fff | PAGE_EXECUTE_READWRITE | MZ header detected |
| 1640 | reader_sl.exe | 0x3d0000 | 0x3f0fff | PAGE_EXECUTE_READWRITE | MZ header detected |

Additional RWX and executable regions were reported in `csrss.exe` and `winlogon.exe`.

The presence of RWX permissions alone is not sufficient to confirm code injection. The two regions containing MZ headers were prioritized for static inspection.

## 3.3 Extracted Region Hashes

| Process | Extracted Region | SHA-256 |
|---|---|---|
| explorer.exe (PID 1484) | `pid.1484.vad.0x1460000-0x1480fff.dmp` | `e00a1143fea8568f5bcbe2793c6b87032ba57f2fdd122266ea799658169d36b2` |
| reader_sl.exe (PID 1640) | `pid.1640.vad.0x3d0000-0x3f0fff.dmp` | `cbe5f4afd18753839d7e47ee41e6a6c1a1d03e806a77ba7a585ac7b7cad92450` |

All 14 extracted VAD dump hashes were recorded in:

`output/task3.3/dump_hashes.txt`

The extracted dump files are retained locally for analysis and are not intended for public repository upload.

## 3.4 Static String Analysis

Strings were extracted from the dumped regions and searched for HTTP, executable, DLL, command, and PowerShell-related indicators.

The two MZ-containing regions from Explorer and Reader contained matching strings, including:

- `LdrLoadDll`
- `HTTP/1.0`
- `HTTP/1.1`
- `HttpOpenRequestW`
- `HttpSendRequestExW`
- `HttpQueryInfoA`
- `CreateMutexW`
- `ReleaseMutex`
- `WS2_32.dll`
- `KERNEL32.dll`
- `ADVAPI32.dll`
- `SHLWAPI.dll`
- `SHELL32.dll`

These strings indicate the presence of Windows networking, DLL-loading, synchronization, and API-related references.

Strings alone do not establish the purpose or execution behavior of the code.

## 3.5 PE Header and Import Analysis

The two prioritized memory regions were inspected using `file`, `xxd`, and `objdump`.

Both were identified as:

- PE32 executable format.
- Intel 386 architecture.
- Windows GUI subsystem.
- Five PE sections.
- Image base: `0x00400000`.
- Entry point: `0xb500`.
- Size of image: `0x21000`.
- Timestamp: 6 June 2012, 15:39:46 UTC.

The PE imports included APIs such as:

- `VirtualAllocEx`
- `WriteProcessMemory`
- `CreateRemoteThread`
- `OpenProcess`
- `CreateFileMappingW`
- `MapViewOfFileEx`
- `CryptEncrypt`
- `CryptDecrypt`

Some of these APIs can be used in process injection and memory manipulation techniques.

However, the presence of injection-capable APIs in an import table does not prove that those APIs were invoked.

Both extracted PE regions showed matching headers, section layouts, and import information. This supports the observation that the same or highly similar executable image was present in both process address spaces.

## 3.6 LdrModules Correlation

The `windows.ldrmodules` plugin was used to inspect the suspicious process regions.

| PID | Process | Base Address | InLoad | InInit | InMem |
|---:|---|---|---|---|---|
| 1484 | explorer.exe | 0x1460000 | False | False | False |
| 1640 | reader_sl.exe | 0x3d0000 | False | False | False |

Both regions corresponded to the MZ-containing RWX regions identified through `malfind`.

The absence of the regions from the normal loader lists is a significant investigation lead. It does not independently prove malicious injection.

**Overall assessment:** The two process memory regions are suspicious and warrant further reverse engineering. The combined RWX permissions, MZ headers, unlinked loader-list observations, and matching PE characteristics provide stronger evidence than any single indicator alone. Nevertheless, this report does not claim confirmed code execution or malware attribution.

Evidence:

- `output/task3.3/malfind.txt`
- `output/task3.3/dump_hashes.txt`
- `output/task3.3/strings_findings.txt`
- `output/task3.3/pe_comparison.txt`
- `output/task3.3/ldrmodules_pid1484.txt`
- `output/task3.5/ldrmodules_pid1640.txt`

Screenshots:

- `evidence/task3.3/screenshots/task3.3_malfind.png`
- `evidence/task3.3/screenshots/task3.3_dump_hashes.png`
- `evidence/task3.3/screenshots/task3.3_strings_findings.png`
- `evidence/task3.3/screenshots/task3.3_pe_comparison.png`
- `evidence/task3.3/screenshots/task3.3_ldrmodules_pid1484.png`

---

# 4. Network Socket Reconstruction & Handle Inspection

## 4.1 Netscan Analysis

The `windows.netscan` plugin was attempted against the Cridex memory sample.

The plugin returned the following compatibility error:

`NotImplementedError: This version of Windows is not supported: 5.1 15.2600!`

The analyzed memory sample belongs to Windows XP SP3.

Consequently, no socket records could be reconstructed using this plugin.

**Important:** The absence of socket records in this output must not be interpreted as proof that no network connections existed.

The network IOC table therefore contains no confirmed socket-derived C2 indicators from this plugin execution.

## 4.2 Handle Analysis — Explorer.exe (PID 1484)

The handle output contained network-related objects, including:

- `\Device\Tcp`
- `\Device\Ip`
- `\Device\Afd\Endpoint`

WinINet-related mutexes were also observed:

- `WininetConnectionMutex`
- `WininetStartupMutex`
- `WininetProxyRegistryMutex`

These objects indicate that the process had references to Windows networking and Internet-related resources.

They do not independently establish an active remote connection or a malicious C2 destination.

## 4.3 Handle Analysis — Reader_sl.exe (PID 1640)

The Reader process contained:

- File handles associated with Windows and user directories.
- Mutant objects `XMM00000668` and `XMR8149A9A8`.
- Registry key handles associated with machine and user configuration.

No explicit TCP, IP, or AFD endpoint handles were identified in the collected output.

The presence of mutant objects alone is not proof of malware.

## 4.4 Handle Analysis — Winlogon.exe (PID 608)

The Winlogon process contained:

- `\Device\Tcp` handles.
- `\Device\Ip` handles.
- TCP/IP configuration registry references.
- Named pipes and normal system logon-related objects.

These findings indicate references to networking-related system resources but do not confirm malicious network activity.

## 4.5 Network IOC Table

| Local IP:Port | Remote IP:Port | Protocol | State | PID / Process | Assessment |
|---|---|---|---|---|---|
| Not available | Not available | Not available | Not available | Not available | Netscan unsupported for this Windows XP sample |

No external C2 IP address or port was confirmed through the available socket output. No network IOC is attributed to the sample based only on handle objects.

Evidence:

- `output/task3.4/netscan.txt`
- `output/task3.4/handles_pid1484.txt`
- `output/task3.4/handles_pid1640.txt`
- `output/task3.4/handles_pid608.txt`

Screenshots:

- `evidence/task3.4/screenshots/task3.4_netscan.png`
- `evidence/task3.4/screenshots/task3.4_handles_explorer.png`
- `evidence/task3.4/screenshots/task3.4_handles_reader.png`

---

# 5. Extended Research & Initiative — Optional Task 3.5

Additional Volatility plugins were explored beyond the minimum baseline.

## 5.1 LdrModules

The `windows.ldrmodules` plugin was used to inspect Explorer and Reader memory mappings.

Both prioritized MZ-containing regions showed `False` values for `InLoad`, `InInit`, and `InMem`.

These findings were correlated with the `malfind` results.

## 5.2 Kernel Callback Inspection

The `windows.callbacks` plugin was executed to inspect kernel callback registrations.

The output included:

- KeBugCheckCallbackListHead entries associated with NDIS and HAL.
- KeBugCheckReasonCallbackListHead entries associated with VIDEOPRT, mssmbios, and USBPORT.
- IoRegisterFsRegistrationChange entries.
- GenericKernelCallback entries without clear module attribution.
- IoRegisterShutdownNotification entries associated with system components.

Unattributed callback entries were treated as candidates for further validation, not confirmed rootkit hooks.

## 5.3 Optional Work Not Completed

The following optional activities were not completed:

- MemProcFS virtual filesystem and timeline analysis.
- Custom automated Volatility triage wrapper.
- Additional SSDT hook analysis.

These items are not represented as completed deliverables.

Evidence:

- `output/task3.3/ldrmodules_pid1484.txt`
- `output/task3.5/ldrmodules_pid1640.txt`
- `output/task3.5/callbacks.txt`

Screenshots:

- `evidence/task3.5/screenshots/task3.5_ldrmodules_readers.png`
- `evidence/task3.5/screenshots/task3.5_callbacks.png`

---

# 6. Investigation Limitations

The following limitations affected the investigation:

1. Volatility `windows.info` could not successfully parse the Windows Server 2025 kernel PDB during analysis. The Kali VM experienced instability during symbol processing.
2. OS build information was preserved separately using Windows `systeminfo`.
3. Volatility `windows.netscan` did not support the Windows XP 5.1 memory sample used for the Cridex exercise.
4. Missing VMware VMSS/VMSN metadata generated a warning when processing the Cridex VMEM sample.
5. RWX memory, MZ headers, unusual loader-list entries, and suspicious imports are indicators requiring contextual validation; none alone proves malicious execution.
6. No confirmed C2 IP address or port was recovered through the available netscan output.

These limitations are explicitly documented to maintain forensic transparency.

---

# 7. Conclusion

The Module 2 investigation covered live RAM acquisition, evidence integrity verification, process enumeration, process-tree analysis, code injection triage, static memory-region inspection, handle analysis, and extended callback inspection.

The most significant observations were:

- Successful WinPmem acquisition and SHA-256 verification of the Windows Server 2025 lab memory image.
- An unresolved parent PID reference for Explorer (PID 1484) in the Cridex process tree.
- Two suspicious RWX memory regions containing MZ headers in Explorer (PID 1484) and Reader (PID 1640).
- Matching PE characteristics and import information in the two extracted regions.
- Unlinked loader-list observations correlated with the suspicious regions.
- Network-related handles in Explorer and Winlogon, without confirmed C2 endpoints.
- Additional kernel callback information collected for extended triage.

The findings identify areas requiring further investigation but do not overstate unverified malware attribution, active C2 communication, or confirmed rootkit activity.

The investigation followed an evidence-preserving approach and maintained the distinction between observed indicators, analytical hypotheses, and confirmed findings.

---

# 8. Evidence and Repository Organization

The Module 2 directory contains:

- `evidence/` — memory samples, system metadata, and screenshots.
- `output/` — Volatility plugin outputs, analysis notes, and hashes.
- `Week3_4_DFIR_Memory.md` — this investigation report.

Raw memory images and extracted `.dmp` payloads are retained locally and must not be published in the public repository. Only safe reports, screenshots, and sanitized text outputs should be committed.

---

**End of Report**

C2SA INTEL — Digital Forensics Internship  
Module 2 | Weeks 3–4 | DFIR

---

# 9. Screenshot Evidence Gallery

## Task 3.1 — Live RAM Acquisition

![Windows System Information](evidence/task3.1/screenshots/task3.1_systeminfo.png)

![WinPmem RAM Acquisition](evidence/task3.1/screenshots/task3.1_ram_acquisition.png)

![RAM SHA256 Verification](evidence/task3.1/screenshots/task3.1_sha256.png)

## Task 3.2 — Process Analysis

![Process Tree](evidence/task3.2/screenshots/task3.2_pstree.png)

![Process Scan](evidence/task3.2/screenshots/task3.2_psscan.png)

![Process Command Lines](evidence/task3.2/screenshots/task3.2_cmdline.png)

## Task 3.3 — Code Injection Analysis

![Malfind Results](evidence/task3.3/screenshots/task3.3_malfind.png)

![Extracted Dump Hashes](evidence/task3.3/screenshots/task3.3_dump_hashes.png)

![String Analysis](evidence/task3.3/screenshots/task3.3_strings_findings.png)

![PE Comparison](evidence/task3.3/screenshots/task3.3_pe_comparison.png)

![LdrModules Explorer](evidence/task3.3/screenshots/task3.3_ldrmodules_pid1484.png)

## Task 3.4 — Network and Handle Analysis

![Network Scan](evidence/task3.4/screenshots/task3.4_netscan.png)

![Explorer Handles](evidence/task3.4/screenshots/task3.4_handles_explorer.png)

![Reader Handles](evidence/task3.4/screenshots/task3.4_handles_reader.png)

## Task 3.5 — Extended Triage

![Kernel Callbacks](evidence/task3.5/screenshots/task3.5_callbacks.png)

![LdrModules Reader](evidence/task3.5/screenshots/task3.5_ldrmodules_readers.png)
