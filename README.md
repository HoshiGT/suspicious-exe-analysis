
---


# Static Analysis of a Suspicious Windows Installer Stub

This writeup documents the static analysis of a suspicious Windows executable that was reported to briefly flash a command window when opened.

The original reporter suspected it might be malicious, so I decided to inspect the sample in a controlled way before attempting any execution.

---

## Sample Overview

- **Filename:** `豪猪平台-客户端.exe`
- **Approximate size:** ~10 MB
- **Initial user-reported behavior:** brief command window flash on execution

![file info](./Image/file-info.png)
```
SHA256:a0c5c2d349e667ccf4c76e7c5361c4e0ccc86c9b786e1e570e73bc60c05ceb78 
```
---

## Initial Identification

I first checked the basic file type:

```bash
file "豪猪平台-客户端.exe"
```

Result:

> PE32 executable (GUI) Intel 80386, for MS Windows, 7 sections

At first glance, nothing immediately abnormal was visible from the file type alone.

---

## Static Analysis

### 1. Initial ASCII String Extraction

I started with a basic ASCII string extraction pass:

```bash
strings "豪猪平台-客户端.exe" | less
```

![strings output](./Image/strings-output.png)

No immediately useful **ASCII** strings were recovered from this initial pass.

To inspect the sample more thoroughly, I moved to deeper PE and wide-string inspection.

---

### 2. Deeper PE / Wide String Inspection

```bash
objdump -x "豪猪平台-客户端.exe" | less
strings -el -n 6 "豪猪平台-客户端.exe"
```

This revealed several notable indicators about the executable’s actual role and capabilities.

---

## Evidence of Installer / Bootstrapper Behavior

### Advanced Installer Artifacts

The sample contains strings such as:

```text
Advanced Installer Enhanced UI
Caphyon.AI.ExtUI
```

These strongly indicate that the executable was built using **Advanced Installer**, a legitimate Windows packaging framework commonly used to create installer stubs and bootstrap launchers.

---

### MSI / MSIX Related Components

Additional strings include:

```text
msiexec.exe
Add-AppProvisionedPackage
Remove-AppPackage
.appinstaller
Windows.Management.Deployment.PackageManager
```

These suggest support for:

- MSI installation workflows
    
- MSIX / App Installer related deployment
    
- package provisioning and removal operations
    

This is consistent with an **installer orchestration role** rather than a standalone end-user application binary.

---

### PowerShell Invocation Capability

Relevant strings also include:

```text
\WindowsPowerShell\v1.0\PowerShell.exe
Add-AppProvisionedPackage -online -packagepath
```

This shows that the executable is capable of invoking **PowerShell-based installation logic** or deployment-related commands during execution.

This is not inherently malicious, but it does increase the importance of **runtime behavior inspection**.

---

### Build Path Evidence

One embedded path stood out:

```text
C:\ReleaseAI\stubs\setup\
```

This appears to be a **build-time developer path**, likely embedded during compilation or packaging.

This further supports the conclusion that the sample is a **packaged installer stub** rather than a custom standalone program.

---

### IPC Mechanism

The following named pipes were also present:

```text
\\.\pipe\ToServer
\\.\pipe\ToEnhandedUI
```

This suggests an **inter-process communication (IPC)** design, likely between the installer UI layer and a backend execution component.

Again, this is consistent with modern installer frameworks.

---

## Capability Analysis

### Process-Related APIs

The binary imports / references several process-related APIs:

```text
CreateProcessW
OpenProcess
ReadProcessMemory
TerminateProcess
```

These indicate that the executable is capable of:

- spawning child processes
    
- interacting with other running processes
    
- reading process memory
    
- terminating processes
    

These capabilities are powerful, but not unusual for installer frameworks, bootstrap loaders, or setup orchestration components.

---

### File System Operations

The sample also references common file-handling APIs:

```text
CreateFileW
WriteFile
CopyFileW
MoveFileW
DeleteFileW
GetTempPathW
GetTempFileNameW
```

These are consistent with:

- extracting embedded resources
    
- staging temporary files
    
- copying or replacing installed components
    
- normal installer behavior
    

However, they are also compatible with **dropper-like behavior**, so context matters.

---

### Networking Visibility

No obvious statically visible networking-related APIs were identified during the initial pass, such as:

- `WinHttp`
    
- `InternetOpen`
    
- Winsock / socket-related functions
    

However, this **does not rule out**:

- indirect networking via PowerShell
    
- dynamically resolved API loading
    
- network activity occurring only in later installation stages
    
- external payload retrieval triggered at runtime
    

So this observation should be treated as **inconclusive**, not as evidence of non-networked behavior.

---

## Initial Working Hypothesis

At this stage, the sample appeared to fit one of two possibilities:

### A. Legitimate installer / bootstrapper

### B. Installer wrapper used to stage or deliver another payload

Static analysis alone was not sufficient to distinguish between the two.

---

## Extracting Embedded Resources

To determine whether the executable contained embedded installation resources or payloads, I extracted its internal contents using:

```bash
binwalk -e "豪猪平台-客户端.exe"
```

![binwalk extraction result](./Image/04-binwalk-result.png)

Among the extracted content was:

```text
Microsoft Cabinet archive data
```

This confirms that the executable contains **embedded installation resources**, which is expected for a self-contained installer stub.

---

## Suspicious-Looking “Encrypted Data” Signature

One tool-reported signature suggested:

```text
mcrypt 2.5 encrypted data, algorithm: "eapAlloc"
```

At first glance, this appeared suspicious and could have suggested an embedded encrypted payload.

However, this result required validation rather than blind trust.

---

## Extracting CAB Content

I extracted the CAB archive using:

```bash
cabextract -d extracted_cab "_豪猪平台-客户端.exe.extracted/31EE18.cab"
```

This produced:

```text
transform_that_works.mst
```

---

## MST Analysis

The extracted file was:

> `transform_that_works.mst`

This is a **Windows Installer Transform (MST)** file.

MST files are commonly used to modify MSI installation behavior, including:

- installation properties
    
- custom actions
    
- execution flow
    
- target paths
    
- feature selection or installer logic
    

Further inspection showed:

```bash
file extracted_cab/transform_that_works.mst
```

Result:

> Composite Document File V2 (Windows Installer database format)

Approximate file size: ~20 KB

This strongly suggests that the file is a **small installer transform**, not the primary application payload itself.

---

## Re-evaluating the “Encrypted Data” Finding

To verify whether the earlier “mcrypt” detection was meaningful, I manually inspected the reported region using:

```bash
xxd -s 0x3829E1 -l 512 "豪猪平台-客户端.exe"
```

The extracted bytes contained readable Windows API names such as:

- `HeapAlloc`
    
- `LoadResource`
    
- `FindResourceW`
    
- `CreateProcessW`
    

This strongly suggests that the “mcrypt encrypted data” signature was a **false positive**, likely caused by pattern-based misidentification rather than genuine encrypted content.

This is a good reminder that **automated signatures must always be manually validated**.

---

## Updated Structural Understanding

At this point, the executable most likely represents:

1. an **installer/bootstrapper stub**
    
2. containing **MSI-related resources** (such as CAB + MST components)
    
3. responsible for **launching or orchestrating installation logic**
    

Importantly:

> The actual application logic or final payload was **not directly recovered** through this stage of static analysis.

That means the most relevant behavior may only emerge **during execution**, not from surface-level PE inspection alone.

---

## Current Assessment

Based on the available evidence, the sample appears to be:

- a **32-bit Windows PE GUI executable**
    
- built using **Advanced Installer**
    
- containing standard **MSI / MST / CAB** packaging components
    
- capable of invoking **PowerShell** and **msiexec**
    
- capable of performing **file staging** and **process execution**
    
- not currently showing confirmed evidence of an embedded encrypted payload
    

---

## Conclusion

At this stage, the sample is best characterized as:

> an **installer / bootstrapper**, not the final application payload itself

### What can be said with reasonable confidence

- It does **not currently present strong static evidence of a classic packed trojan or obvious standalone malware payload**
    
- It does appear to be a **real installation wrapper** built with a legitimate installer framework
    

### What cannot be concluded yet

- Whether the installer ultimately deploys something benign or malicious
    
- Whether PowerShell / MSI custom actions perform unsafe actions at runtime
    
- Whether additional components are dropped, unpacked, or fetched during execution
    

### Most important takeaway

The real risk, if any, is **unlikely to be in the visible PE shell alone**.

It is far more likely to exist in one of the following:

- embedded MSI/MSIX resources
    
- installer custom actions
    
- PowerShell execution paths
    
- dropped runtime components
    
- behavior triggered only during installation
    

So while the file is **not currently proven malicious**, it is also **not safe to trust based on static appearance alone**.

---

## Recommended Next Step

The next meaningful step is **dynamic analysis in a VM / sandbox**, with emphasis on:

- child process creation
    
- dropped files
    
- temporary extraction paths
    
- PowerShell invocation
    
- `msiexec` activity
    
- registry modifications
    
- scheduled tasks / persistence attempts
    
- network activity, if any
    

Only runtime observation will determine whether this is:

- a normal installer  
    or
    
- an installer wrapper used to stage something more suspicious
    
