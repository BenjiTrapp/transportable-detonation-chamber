# Kernel views

What a local kernel debugger says about a driver, a minifilter and the callbacks of this box, and what the inside view of a protected process waits for.

The Kernel Workbench — the `DRIVERS` and `EDR HUNTING` tabs — answers most of its questions from user mode. Two sections of its dossier cannot: **KERNEL**, what a kernel debugger sees, and **INSIDE**, the memory and modules of a protected process. This page is about those two, and about the third way to the second one.

Both sections are honest about their state rather than empty. A question this box cannot be asked is shown with the reason, never as a control that answers nothing.

## The measurement comes first

Whether local kernel debugging works on a box is **measured on that box**, by `scripts\probe-local-kd.ps1`. Nothing in the web UI guesses it. In the VM it lands at `C:\tdc\scripts\`, and the box's execution policy refuses a `.ps1` called by name, so the command is:

```
powershell -NoProfile -ExecutionPolicy Bypass -File C:\tdc\scripts\probe-local-kd.ps1 -Force
```

as Administrator. The panels name that command too, rather than only the file.

The reason is that nobody knows. Microsoft's documentation of local kernel debugging says what a local session can and cannot do, but says nothing about the architecture, and the Windows SDK ships `Debuggers\arm64\kd.exe` without promising that `kd -kl` works there. So TDC measures instead of assuming, and reports what it measured.

The probe decides in this order and stops at the first negative:

| Step | What it checks | Verdict when it fails |
|---|---|---|
| 1 | an elevated token | `error` |
| 2 | the `kd.exe` of the **OS** architecture (`Debuggers\arm64` or `x64`) | `unavailable`, with the path it looked for |
| 3 | Secure Boot off | `refused`, naming the two steps that would change it: Secure Boot off in the VM's firmware settings, then `bcdedit /debug on` in the guest. The probe takes neither; `make workbench-prep` and `scripts/set-workbench-mode.ps1 -On` are the two that do, and the reason names them |
| 4 | a kernel debugger enabled for this boot, read from the kernel | `refused` |
| 5 | `kd.exe -kl` answering one read command | `works`, or `refused` with what it printed |

It also runs as a provisioner on every boot, so a fresh box has a marker without anyone asking. It writes `C:\tools\kd\probe.json`, exits 0 on every path (a provisioner that runs always may not fail a boot), and **changes nothing**: no boot option, no registry value, no service. Turning Secure Boot off and `bcdedit /debug on` on is the operator's, with `make workbench-prep` on the host and `scripts/set-workbench-mode.ps1 -On` in the guest (see [Drivers](drivers.md#switching-to-the-workbench-posture)); the probe names both steps and takes neither.

The raw output of `bcdedit /enum` goes into the marker as evidence and is never parsed. This box answers in German, and a word like "on" or "Yes" says nothing there — the judgement comes from the kernel and the registry.

### The five states, and why `unprobed` is one of them

| State | What it means |
|---|---|
| `works` | a session opened and answered |
| `refused` | the box said no, with its reason (Secure Boot, kernel debugging off, what kd printed) |
| `unavailable` | no `kd.exe` for this architecture; `install-debuggers.ps1` installs it |
| `error` | the probe could not finish (no elevation, for instance) |
| `unprobed` | **nobody has measured.** Not "does not work" |

A measurement also belongs to the box it was made on. A marker from another Windows build reads `unprobed` again, and so does one whose posture has moved since: turn Secure Boot back on and `works` is no longer a statement about this box.

`unprobed` is also what you get from a marker that cannot be read, and from one measured against another Windows build: a Windows update moves the kernel, and an answer about a kernel that is no longer running is not an answer about this one.

## The session

One session for the whole box, because the kernel allows one local debugger. A second `open` is refused.

Commands go through a **positive** allowlist of read-only commands. The reason is in Microsoft's own page: a local session may write to kernel memory, and a write to the wrong place corrupts kernel structures and usually stops the machine. A deny list would be a list of every way to crash this box, and the first one forgotten is a bugcheck. So a command reaches `kd` only when its first token is named, verbatim — everything that writes, breaks in, executes, dumps or escapes to a shell is refused with a sentence, and `kd` never sees it.

What a local session cannot do at all, which the panel says out loud rather than offering: no execution (`g`, `p`, `t`), no breakpoints, no registers, no stacks (`k`), no dump, no `.crash`. Those are the debugger's limits, not the allowlist's. `q` is refused too, for a different reason: the session ends the debugger itself, and a `q` typed into the console would end it under an answer somebody is waiting for — CLOSE is the way.

While the box cannot be asked, the panel offers nothing: no query buttons, and the command field and RUN are disabled with the box's own reason on them. The reason itself stands once, in the state box at the top — not once per query, which is what it did before it was looked at in a browser.

One gap the console has by construction: a command typed there is checked against the allowlist, not against the symbol state. `dps nt!PspCreateProcessNotifyRoutine L40` typed by hand on a box with no symbol store runs, and kd answers with its own "could not resolve" — where the button for the same query refuses with the symbol reason instead. The console is the raw way in; the buttons are the guided one.

### The named queries

| Query | Command | Needs symbols |
|---|---|---|
| Driver object and dispatch table | `!drvobj <service> 7` | no |
| Device object and its security descriptor | `!devobj <address>` | no |
| Minifilter stack | `!fltkd.filters` | no |
| Process-creation callbacks | `dps nt!PspCreateProcessNotifyRoutine L40` | **yes** |
| Thread-creation callbacks | `dps nt!PspCreateThreadNotifyRoutine L40` | **yes** |
| Image-load callbacks | `dps nt!PspLoadImageNotifyRoutine L40` | **yes** |
| Protection of a process, from the kernel | `dt nt!_EPROCESS <address> Protection` | **yes** |

The callbacks are the EDR question user mode cannot answer: which routines hang in the kernel and whose they are. In `EDR HUNTING` the three callback queries stand under the agent's KERNEL section — but what comes back is the **box-wide array as kd dumps it**, with the module each entry resolves to beside the address. Nothing filters it by the agent: reading which of those entries belong to the agent you chose is yours, by the module names in the answer. The protection of the agent's own process needs its `_EPROCESS` address, which nothing in that tab has; the panel says so and points at `!process 0 0` in the KD panel.

A driver object is named by its **service**, not by its file, so the KERNEL panel of `DRIVERS` asks about the chosen record's service name. A record without one says to choose another driver rather than guessing a name.

## Symbols

The four queries above need `ntoskrnl.pdb`. Without a matching store they are **not asked**: `dps nt!Psp…` without symbols prints addresses nobody can attribute, and an unreadable answer is worse than a named absence.

The box has no real internet, so the store is built on the host:

```
make symbols KERNEL=path/to/ntoskrnl.exe
```

The PDB signature is **read out of that kernel**, never guessed from a build number: two boxes on the same build can carry different kernels, and a store built from a guess reports symbols that belong to someone else's kernel.

The store lands in `prebuilt/symbols` on the host and travels into the VM with `prebuilt/`, which the Vagrant paths put at `C:\vagrant\prebuilt`. The web UI looks there, then in `C:\tdc\prebuilt\symbols`, then in `C:\tools\kd\symbols` for a box where somebody copied it by hand, and the first one with a `store.json` wins. When a session opens, that directory is handed to `kd` as `_NT_SYMBOL_PATH` — **the local store only**, with no `srv*` and no `msdl.microsoft.com` behind it: the box has no real internet, and a debugger reaching for a symbol server would hang on every command instead of saying it has no symbols. Where there is no store, the variable is cleared rather than inherited.

| Symbol state | What it means |
|---|---|
| `ok` | the store matches this kernel |
| `stale` | a store for another kernel, with both signatures named — run `make symbols` again |
| `missing` | no store at all |
| `unread` | one of the two signatures could not be read, which is not the same as absent |

## The inside view, and why it is closed here

**INSIDE** — the memory, the modules and a dump of a protected process such as `MsMpEng.exe` — needs PPL, which MakeMePPL grants. On an arm64 box it will stay closed, and the panel says why rather than saying "not supported":

- MakeMePPL's own README requires a **Windows x64 test VM**, names Windows 11 24H2/25H2 as its tested target, and ships **no release**: the artifact has to be built, with VS2022 and the WDK.
- A kernel driver has **no compatibility mode** on arm64. Microsoft's words are that kernel drivers must be built as native Arm64; the x64 emulation of Windows on ARM covers user mode only. An x64 `MakeMePPL.sys` never loads here, however it is signed.
- The `PS_PROTECTION` offset MakeMePPL writes comes from a table per NT build that is x64. An arm64 one would have to be derived per build — a fork of that project, which this design rules out, and a wrong offset writes into a field nobody chose.

So `/api/ppl/status` reports an arm64 box as `unsupported_arch` with that reason, and INSIDE shows the architecture, the directory and the three files it would need:

```
prebuilt/makemeppl/<arch>/MakeMePPL.sys
prebuilt/makemeppl/<arch>/PplCtl.exe
prebuilt/makemeppl/<arch>/ppl_test.cer
```

The certificate is not optional: without it in `LocalMachine\Root` **and** `LocalMachine\TrustedPublisher`, `sc start` fails with a signature error no matter what test signing says. `install-makemeppl.ps1` imports it into both before it makes the service, and where the artifact is missing it says which files and exits cleanly — a missing optional tool does not fail a provision.

Two more things this page will not pretend about: the web UI never becomes PPL itself (a raised, short-lived helper answers for it, behind the `ProcessReader` seam the syscall map already uses), and a grant always clears again, whatever happened in between.

## The PPL spike: a grant through kd on arm64

The MakeMePPL route stays closed on arm64, but the byte it writes does not need a driver: a local kernel debugger may write writable kernel memory, and `EPROCESS.Protection` is such memory. Whether that carries on **this** box is measured, not assumed, by `scripts/spike-ppl-kd.py`. It runs in the VM with the web UI's Python, as Administrator, in the workbench posture:

1. Know BitLocker's state (`manage-bde -status C:`), shut the VM down, take a snapshot (`qemu-img snapshot -c tdc-before-ppl-spike <disk>`).
2. In UTM, turn the TPM 2.0 device off; start the VM; `set-workbench-mode.ps1 -Status` must report Secure Boot off; then `set-workbench-mode.ps1 -On -Reboot`.
3. `install-debuggers.ps1`, `make symbols KERNEL=<the box's ntoskrnl.exe>`, `make deploy`.
4. `make ppl-spike` (`.\make.ps1 ppl-spike` on Windows). It takes about eleven minutes.

It reads the posture first, from the web UI's `/api/posture`: without Secure Boot off **and** kernel debugging on for this boot, kd refuses whatever TDC does, so the spike stops with `incomplete` and does not start kd at all. Then it measures in this order and stops at the first no:

| Step | What it checks |
|---|---|
| `kd_works` | `kd -kl` opens and answers |
| `offset_from_pdb` | `dt nt!_EPROCESS Protection` names the offset, from the kernel's symbols |
| `offset_check` | the System process holds `0x72` at that offset; nothing is written before this |
| `write_test_process` | a `notepad.exe` the spike started suspended is raised to `0x31`, and the spike itself (unprotected) can no longer open it for reading |
| `read_msmpeng` | TDC's helper (`webui/ppl_helper.py`, started suspended, raised, resumed) reads `ntdll.dll` inside `MsMpEng.exe` |
| `restored_and_stable` | every grant was cleared, and the box still answers ten minutes later |

The verdict is `B` when all six passed: the inside view goes through kd. It is `A` when kd does not answer or the write does not take, and the MakeMePPL fork is next. It is `stop` when the byte is set and `MsMpEng.exe` still cannot be read; no driver would change that, because it writes the same byte. It is `incomplete` when the posture is not the one needed, or the offset cannot be read or checked: switch the posture, or load the symbols, and run it again. The result, with every measured value, goes to `C:\tools\kd\ppl-spike.json`.

What the spike writes, and what it never writes: only `0x31` and the byte read before (`0x00`), only into the `EPROCESS` of the two processes it started itself, and only after the offset was checked at the System process. Every grant is cleared in `finally`, and both processes are ended. The one way such a write reaches kd is `KdSessions.ask_fixed`, which takes the four command shapes of a grant and nothing else; the console's allowlist still refuses `eb`.

**Measured** on the UTM box, build 26300.10251:

- 2026-12-15, first run, **in the detonation posture** (Secure Boot on, kernel debugging off): kd refused with `The system does not support local kernel debugging … Local kernel debugging is disabled by default. You must run "bcdedit -debug on" and reboot to enable it. Debuggee initialization failed, HRESULT 0x80004001` (E_NOTIMPL). The spike, which did not read the posture then, called that `A`. That verdict was about the posture, not about kd; the spike now reads the posture first and says `incomplete`. Worth noting for the next run: the debugger on the box is `10.0.19041.685 ARM64`, the SDK of Windows 10 2004. If kd still answers E_NOTIMPL in the workbench posture, a current Debugging Tools for Windows (10.0.26100) is the next thing to try before the fork.
- 2026-12-15, **in the workbench posture** (TPM off, so UTM boots `edk2-aarch64-code.fd`; Secure Boot off as the firmware reports it; test signing and kernel debugging on), with the same `10.0.19041.685 ARM64` kd: **verdict `B`**. `kd -kl` answered; the offset of `EPROCESS.Protection` from the kernel's PDB is **`+0x6ba`**; the System process holds `0x72` there; a `notepad.exe` started suspended was raised to `0x31` and the unprotected spike could no longer open it; TDC's helper, raised the same way, read 16 bytes of `ntdll.dll` at `0x7ffe488a0000` inside `MsMpEng.exe`; both grants were cleared, and the box answered ten minutes later. Two things this run taught: kd prefixes its answers with its prompt (`lkd> `), which the readers now allow; and in this posture the box had stopped by itself three times before, 5 to 8 minutes after boot, without a bug check, a dump or a WER report (Kernel-Power 41 on the next boot). It did not stop during this run. Why it did is not known; the spike now writes each step to its result file as it is taken.
- 2026-12-15, the inside view itself, through the routes of the web UI: a session for `MsMpEng.exe` (PID 4224, PPL Antimalware) opened through kd, read 105 modules and measured 490 stubs of `ntdll.dll`, all intact (Defender hooks nothing in its own process); **Dump** wrote `defender-4224-….dmp`, 749 MB, and took **16 minutes** on this box. The reaper had closed that first session at its five minutes, in the middle of the dump; it now waits for a question that is being answered, and keeps a session whose clear failed. Close answered `cleared: true`, and no helper and no session file were left.

## The third way: an emulated x64 workbench

The only route to the upstream MakeMePPL on an Apple Silicon host is to run x86_64 Windows, and x86_64 cannot be virtualised there. QEMU's TCG interpreter runs it instead:

```
make workbench-vm ISO=path/to/windows-x64.iso
```

The script creates the disk, a firmware copy without Secure Boot, no TPM, and a start script, and prints the steps that follow: install Windows, turn on WinRM, `make deploy`, `install-debuggers.ps1`, test signing on (`set-workbench-mode.ps1 -On -Reboot`; this firmware has no Secure Boot to turn off), after that reboot `install-makemeppl.ps1` (it rolls back without test signing, so it cannot come first), then `probe-local-kd.ps1`.

What it costs, and what that makes it: the VM runs about an order of magnitude slower than the native box. It is a **workbench, not a detonation chamber**. A sample can measure the timing of a box this slow, and a verdict taken there would be a verdict about the emulator. Defender runs in it like in any Windows VM, which is what makes it useful — and MakeMePPL can be built in it, without touching the chamber.

**This path has not been tested end to end.** The script's arguments, its refusals and its dry run are covered by tests; installing Windows x86_64 under emulation on Apple Silicon was not done in this work. Treat the steps it prints as a route, not as a transcript.

## What none of this does

- Nothing writes to kernel memory except the protection byte of a process TDC started itself, through `KdSessions.ask_fixed` (0x31, then the byte read before), and never through the console's allowlist or a driver of ours.
- Nothing of the KERNEL views changes the posture of a box. `bcdedit`, test signing and the firmware are the operator's, switched only by `scripts/set-workbench-mode.ps1` in the guest - by hand, or by the posture button of the DASHBOARD after its warning was accepted and never while a detonation runs - and `make workbench-prep` on the host (see [Drivers](drivers.md#switching-to-the-workbench-posture)): the probe and the installers name the step and take it never, and no MCP tool switches it.
- No MCP tool reaches any of it: an agent does not drive a kernel debugger.
- Minifilters and callbacks are read, never touched.

**Next:** [Tool updates](updates.md)
