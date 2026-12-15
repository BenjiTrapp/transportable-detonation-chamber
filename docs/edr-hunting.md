# EDR hunting

What an EDR product is on this box: its protected process, its driver, its minifilter and its services, found by name and checked by signature.

The **EDR HUNTING** tab sits directly behind DRIVERS, and the two share one heading, *Kernel Workbench*, and one banner: the posture of the box, read as it is (see [Drivers](drivers.md#the-posture-of-the-box)). DRIVERS answers a question about a *file*. An EDR is not a file but a bundle, so this tab answers a question about a *product*: which of its parts does this machine have, what protects its process, and does the signature on each file say what the name says. The tab only reads. It loads nothing, unloads nothing and ends nothing, and it has no button that would.

## What an agent is

An **agent** is the definition of one product: the names its parts carry and the signers its files should have. The tab resolves the definition against the box, and every row of the answer is a **part** — a process, a service, a driver, a minifilter or a path. Each part says three things: its **state**, the **basis** (the sentence of the rule that found it, such as *named in the definition: driver `WdFilter.sys`*) and the verdict of its **signature**.

A part is found **by name**, never by signature. That is a measured choice, not a style. On the box (2026-12-03, UTM ARM64), `Get-AuthenticodeSignature` says:

| File | Signer (`CN=`, and `O=` of the subject) |
|---|---|
| `MsMpEng.exe`, `NisSrv.exe` (in `Platform\<version>`) | Microsoft Windows Publisher, `O=Microsoft Corporation` |
| `WdFilter.sys`, `WdNisDrv.sys` (in `System32\drivers\wd`) | Microsoft Windows, `O=Microsoft Corporation` |
| `WdBoot.sys` | Microsoft Windows Early Launch Anti-malware Publisher, `O=Microsoft Corporation` |

The `CN=` differs from file to file and the `O=` is the same on all of them. That is why Defender's `signers` is the one entry `Microsoft Corporation`: the `O=` of the subject matches every part, where a `CN=` would match one.

Microsoft signs nearly every file of the box, so "signed by Microsoft" as a rule for *finding* parts would pull all of Windows into Defender. And the driver of a third-party EDR usually carries Microsoft's *attestation* signature (*Microsoft Windows Hardware Compatibility Publisher*), which names the signing programme and not the vendor. So the names find the parts, and the signature then **confirms** a part or **contradicts** it: a file under the right name signed by somebody else is a finding in its own right.

There is no list of products shipped with the tab. A wrong template would be a wrong assignment under TDC's name; you name what you installed.

## Defender, built in

**Microsoft Defender** is the one built-in agent, because it runs on every box and costs nothing. Its definition is shown in DEFINITION and cannot be changed:

| Field | Values |
|---|---|
| `processes` | `MsMpEng.exe`, `NisSrv.exe`, `MpDefenderCoreService.exe` |
| `drivers` | `WdFilter.sys`, `WdNisDrv.sys`, `WdBoot.sys` |
| `services` | `WinDefend`, `WdNisSvc`, `MDCoreSvc`, `WdFilter`, `WdNisDrv`, `WdBoot` |
| `minifilters` | `WdFilter` |
| `paths` | none |
| `signers` | `Microsoft Corporation` |
| `modules` | `mpclient.dll`, `mpoav.dll` |

Microsoft Defender for Endpoint (the `Sense` service) is not in it. It exists only on onboarded boxes, and on every other box it would read *expected, not found* as noise. If you onboard a box, make an agent of your own for it.

Three things measured on the box are normal and are not findings:

- `WdBoot` is the early-launch driver. It is stopped once the system is up, so it reads *present, not running*.
- Several `Platform\<version>` folders lie side by side on disk. The version that runs is the one the `ImagePath` of the service `WinDefend` names, and a process is found by the image it is running, so an older folder makes no part.
- `fltmc filters` shows `WdFilter` at altitude `328010` with 6 instances, next to `SysmonDrv` at `385201` — TDC's own telemetry. The tab lists only the minifilters an agent names, so `SysmonDrv` appears only in an agent that names it.

## Your own agent

**NEW AGENT** opens DEFINITION empty. The form has a name and seven lists, one entry to a line:

| Field | What goes in | What it does |
|---|---|---|
| `processes` | base names of a process image: `MsMpEng.exe` | finds a part for every running instance of that image |
| `drivers` | base names of a `.sys`: `WdFilter.sys` | finds parts by the `ImagePath` of a service and by the DRIVERS records |
| `services` | service names, user and kernel services alike: `WinDefend` | finds the service, with its `ImagePath` |
| `minifilters` | filter names as `fltmc` shows them: `WdFilter` | finds the loaded filter, with altitude, frame and instances |
| `paths` | an absolute drive path you name: `C:\Program Files\Acme\agent.exe` | a part for exactly that file; it is *running* only if a process runs that exact image |
| `signers` | `O=` or `CN=` of the certificate subject a part should carry | **judges** the parts; finds none |
| `modules` | base names of the agent's own DLLs, `*` as the only wildcard: `umppc*.dll` | what HOOKS looks for as the owner of a hook |

The limits, which the form and the API refuse with a reason:

- At most **32 entries per list**, **512 characters per entry** and **32 agents** in the store. Empty entries and repeats (without regard to case) are dropped before the count. 512 is well past the 260 of `MAX_PATH`, so no real path is refused.
- `processes`, `drivers`, `services`, `minifilters` and `modules` take **base names**: no `\`, no `/`, no `..`. A `*` is allowed in `modules` only.
- A path is a **drive path** (`C:\…`). A `\\` path is refused, and so is a `..` part. A path you name is read-only to the tab: it is stat'ed on a drive of this box, and its signature is asked, so that a part can say *present*, *expected, not found* and *signed by*. A path that is not a file on a drive of this box (a share, a device) is never touched.
- An entry with a control character is refused. The name is at most 80 characters.
- A definition must name at least one process, driver, service, minifilter or path. One that names only signers or modules looks for nothing.
- The `id` is made from the name (`a-z`, `0-9` and `-`, at most 40 characters), or you give it. `defender` is reserved. **Only an `id` replaces**: a POST whose body carries the `id` of a stored agent overwrites that agent (the tab sends it when you edit one of your own). A POST without an `id` never overwrites: where the id its name makes is already stored, the answer is a `409` that names that agent and says to send its `id` to replace it, or to choose another name. Two names that make the same id are therefore two saves asking for one place, and the second is refused, not applied.

Own agents are stored in `webui/edr_results/agents.json`, a list, written whole or not at all (a temporary file, then a rename). The built-in agent is never in it. If the file cannot be read or holds a definition the rules above refuse, the tab lists Defender alone and says why in a notice; the next save would otherwise erase the file, so saving and deleting refuse until the file is fixed.

## Two words that are not one: *expected* and *not read*

Every part has a state. Two of them look alike and are different sentences, which is why the tab words them apart:

| State | The tab says | What it means |
|---|---|---|
| `running` | running | a process of that image runs; or a service is running |
| `loaded` | loaded | a minifilter is loaded; or a driver is in the kernel (a service of it is running, or a DRIVERS record has a `base`, which only the kernel's module list gives) |
| `present` | present, not running | the file or the service exists and does not run; a driver that is only registered, or only on disk, is this and not `loaded` |
| `present` with a `state_reason` | present, state not read | the part was found, but what would say whether it runs was not read: the state of its service could not be queried (`state` is `null`), or the process list that would show a process of a path you named could not be read or left entries out. The reason is shown beside the part. It does not say *not running*, because nobody checked |
| `expected` | expected, not found | the definition names it, the source that would show it **was read**, and it is not there. That is a finding, not an error |
| `unread` | not read | the source that would show it **could not be read**, with the reason beside the part |

`unread` is also what a source that **left entries out** gives. A service key that could not be opened, a service whose state could not be asked, a minifilter entry that did not decode: the source says it skipped them (`skipped`) and a part missing from it is *not read*, never *expected*. A part that was found is unaffected by this. The same holds for the DRIVERS records: if they cannot be read, a driver that no service names is *not read*.

Each source falls on its own. A box where `fltlib` is refused without administrator rights loses its minifilters and keeps its processes and services. Off Windows all three sources say that reading them needs Windows.

Every instance and every record is its own part: two running `MsMpEng.exe` are two parts, and two driver records at different paths are two parts. A service and a record that point at the same path are one part, whose basis names both.

## The signature checks, it does not collect

Each part that has a file is held against the `signers` of the definition. One Authenticode batch asks for all files of a read, and the answers are kept per path, size and modification time, so a file that changed is asked again. The verdict:

| Verdict | The tab says | When |
|---|---|---|
| `match` | signed by *the signer matched* | the signature is valid and the `O=` or `CN=` of its subject is one of the listed signers; the verdict names the signer it matched |
| `attested` | Microsoft attestation only | valid, and the signer is *Microsoft Windows Hardware Compatibility Publisher*, while the agent lists no Microsoft signer. It says the driver passed Microsoft's signing, not who made it |
| `mismatch` | signed by someone else | valid, but by somebody else: *a file under this name signed by …*. It is a finding, and the loudest line of the dossier: the tab puts it first |
| `unsigned` | unsigned | the file carries no signature |
| `invalid` | signature invalid | a signature whose check ended in a real failure (`HashMismatch`, `NotTrusted`, …), with its status named |
| `unread` | signature not checked | nobody checked, or the check reached no answer, with the reason: the definition names no signer, the part was not found, no path was read for it, the batch failed, the box is not Windows, the status was `UnknownError` or `unknown` — what the check answered, with no cause this tab knows — or the signature was `Valid` and named no subject to compare |
| `n/a` | – | a part with no file: a minifilter |

**A signature nobody checked is `unread` and never `match`.** A verdict also never reads as a clean bill of health: *match* says the file is what its name says, not that it is harmless, and the tab does not paint it in a colour of success.

A service `ImagePath` comes out of a registry that a detonated sample can write, so it is handled with care. The executable is cut out of it (the quoted part, or everything up to the first `.exe` or `.sys`), `%SystemRoot%` and `%windir%` are expanded, other `%VAR%` come from the environment of the web UI, and **an unknown `%VAR%` is left as it came**. A path that is not a file on a drive of this box — a share (`\\host\share\x.exe`, which opening would reach out to from inside the chamber) or a device — is **never opened and never verified**. The part keeps its path, because a service pointing at a share is a finding, and its signature says that the path was not opened. A path with no file at it says so too.

A value that is **no absolute path at all** is not a share either, and is not called one. A process the tab could not open is listed by Toolhelp under its bare name (`MsMpEng.exe`), and a service whose `ImagePath` holds an unset `%VAR%` resolves to nothing: both stay visible as the part's *name*, the part has **no path**, and its signature says *no file path was read for this part*.

## The protection level

For a process, the tab reads the `PS_PROTECTION` byte with `NtQueryInformationProcess` and shows it in words and as hex: the type in bits 0–2 (*none*, *light*, *full*) and the signer in bits 4–7. These are the values measured on the box:

| Process | Raw | The tab says |
|---|---|---|
| `MsMpEng.exe`, `NisSrv.exe`, `MpDefenderCoreService.exe` | `0x31` | PPL Antimalware |
| `lsass.exe` | `0x41` | PPL Lsa |
| `csrss.exe` | `0x61` | PPL WinTcb |
| an ordinary process | `0x00` | none |

A process that could not be opened has the level **not read**, which is not *none*: *none* is a process that was read and is not protected. The row of an agent in the list shows the level of its first running process, *no process running* where the process list was read and holds none, and *not read* with the reason where the list could not be read.

## What is in the dossier

A dossier has five fixed sections and one folded one.

**PARTS** is the list described above: kind, name, state, basis, signature, and what the box read of the part — PID, start time and protection for a process; the service state for a service or driver; altitude, frame and instances for a minifilter; the path. A driver part has **in DRIVERS ▸**, which opens the record with the same SHA-256, or says *not in the driver inventory yet* (run an INVENTORY in DRIVERS first). Under the list, the tab names the sources it could not read and why the signatures have no answer.

**BEHAVIOUR** is the behaviour of one running process: choose it with **BEHAVIOUR ▸** on its part. It shows what Sysmon recorded of that PID (`/api/sysmon?pid=`), counted by event ID and listed (the first 50), with **Open process** and **in LOGS ▸**. An agent with no running process says that. Where the process list could not be read, it says *that*, since it does not know whether a process runs. Without Sysmon there is nothing to list, and the tab says so instead of an empty table.

**HOOKS** is what the agent hooks in *other* processes, as far as the syscall measurements say. It reads the stored measurements of the SYSCALLS tab and lists the deviations whose `target_owner` is a module of the agent (`modules`, matched without regard to case). It states what its answer rests on:

| State | The tab says |
|---|---|
| `no-measurement` | no syscall measurement is stored: a SCAN in SYSCALLS of a process this agent watches is what would show its hooks |
| `none-names-this-agent` | *N* stored measurements, none with a hook into a module of this agent |
| `found` | the deviations, each with the measurement, the process, the syscall, the owner and the pattern (the first 200, with the full count) |
| `unread` | the scan history could not be read |

Only **stored measurements** are read, and only `modules` is matched. Nothing here measures a process now. And *none names this agent* is a result, not a gap: Defender typically hooks next to nothing in user mode (that is not measured here).

**INSIDE** (memory, modules, a dump of the protected process) and **KERNEL** (callbacks, the dispatch table of the driver, from a kernel debugger) are **closed** until their prerequisites are there, each with its reasons and no button, because a control that does nothing without the prerequisites costs the trust in everything else on the page. What they need:

- INSIDE needs PPL. A complete MakeMePPL artifact (`prebuilt/makemeppl/<arch>/` on the host) grants it; without one, on the arm64 box, the local kernel debugger does, once `make ppl-spike` measured on this box that it carries (verdict `B`, see [Kernel views](kernel-views.md#the-ppl-spike-a-grant-through-kd-on-arm64)). Either way only in the workbench posture. Then INSIDE is no longer closed: it offers **Open inside view** for each running process of the agent. TDC starts a helper of its own suspended, raises it to PPL-Antimalware, resumes it and asks it: the session shows how it was granted and when it ends (at most five minutes), the modules of the protected process and the hooks the syscall measurement finds in its `ntdll.dll`, and **Dump** writes a full-memory minidump to `C:\tools\ppl\dumps\`. **Close**, choosing another agent, the end of the five minutes and a restart of the web UI each clear the grant again. No MCP tool reaches any of it.

While a grant runs (some seconds through kd) every button of INSIDE waits and the one pressed says *Opening…*. A session the page did not open itself - after a reload, in another tab - is taken up from `/api/ppl/status`, so it can still be read and closed there.

![EDR HUNTING on the arm64 box with an inside session open: the posture banner in red with PPL through kd ready, the parts of Microsoft Defender with NisSrv.exe and MpDefenderCoreService.exe as PPL Antimalware (0x31) and WdFilter.sys loaded, and INSIDE saying PID 4460, granted through kd, session ends at 00:55:15, with DUMP and CLOSE and the modules of MsMpEng.exe read through the raised helper, from MsMpEng.exe and ntdll.dll on](../static/edr_inside_session.png)
- KERNEL needs a local kernel debugger, which needs Secure Boot off.
- Both views are closed whatever the posture is. **Secure Boot** on only *adds a reason*: it refuses test signing and `bcdedit /debug on`. The reason comes from the posture of the box, and where Secure Boot could not be read the reason says *that*.

**DEFINITION**, folded at the bottom, is the definition of the chosen agent: read only for Defender, an editable form with SAVE and DELETE for your own.

## The routes

Four routes serve the tab; the rows are in [API Reference — EDR hunting](api.md#edr-hunting). There are no MCP tools for it, and none that creates or deletes an agent.

| Method | Route | What it does |
|---|---|---|
| GET | `/api/edr/agents` | every agent, Defender first, with its summary |
| GET | `/api/edr/agents/<id>` | the dossier of one agent |
| POST | `/api/edr/agents` | create an own agent; a body that names an existing `id` replaces that agent, and one without an `id` whose `name` makes the id of a stored agent is refused with a `409` |
| DELETE | `/api/edr/agents/<id>` | delete an own agent |

The list answers all agents out of **one** snapshot. The answers below are shortened, with the values of the box where there was a measurement (the protection `0x31`, the altitude `328010` and its 6 instances) and illustrative values elsewhere:

```json
{
  "agents": [
    {"id": "defender", "name": "Microsoft Defender", "builtin": true,
     "summary": {"found": 13, "expected": 0, "unread": 0,
                 "protection": {"raw": "0x31", "type": "light", "signer": "antimalware", "word": "PPL Antimalware"},
                 "loudest": "match"}}
  ],
  "read_at": "2026-12-03T10:15:02.114000+00:00",
  "sources": {"processes": null, "services": null, "minifilters": null, "drivers": null}
}
```

`sources` has one entry per source: `null`, or why it could not be read. A store of own agents that cannot be read adds `agents_error` and still lists Defender.

The dossier carries the definition (as `agent`), the parts, the summary, `hooks`, `closed`, `read_at`, `sources` and `signature_error`. Two of its parts:

```json
{
  "dossier": {
    "parts": [
      {"kind": "process", "name": "MsMpEng.exe", "state": "running",
       "basis": "named in the definition: process `MsMpEng.exe`", "pid": 3128,
       "protection": {"raw": "0x31", "type": "light", "signer": "antimalware", "word": "PPL Antimalware"},
       "signature": {"verdict": "match", "subject": "…", "matched": "Microsoft Corporation", "detail": null}},
      {"kind": "minifilter", "name": "WdFilter", "state": "loaded",
       "basis": "named in the definition: minifilter `WdFilter`",
       "altitude": "328010", "frame": 0, "instances": 6,
       "signature": {"verdict": "n/a", "subject": null, "matched": null, "detail": "the part has no file"}}
    ],
    "hooks": {"state": "no-measurement", "count": 0, "measurements": 0, "hits": [],
              "detail": "no syscall measurement is stored"},
    "closed": {"inside": ["…"], "kernel": ["…"]},
    "signature_error": null
  }
}
```

`POST` takes the name and the lists:

```json
{"name": "Acme EDR",
 "processes": ["acme-agent.exe"], "drivers": ["acmefilter.sys"], "services": ["AcmeAgent"],
 "minifilters": ["AcmeFilter"], "signers": ["Acme Security Ltd"], "modules": ["acmehook*.dll"]}
```

and answers `{"agent": {…}}`, the definition as stored. The errors:

| Status | When |
|---|---|
| `400` | a definition that is not valid (the body says why), a store that already holds 32 agents, or an id that is not 1 to 40 characters of `a-z`, `0-9` and `-` |
| `404` | an id nobody has; on a **GET** where the store cannot be read, a `404` that says *that*, with `agents_error`, because it is not known that there is no such agent (a DELETE or POST on a broken store is a `409`) |
| `409` | the id `defender`, to replace or to delete: the built-in agent is not the store's; or a save without an `id` whose name makes the id of a stored agent (the reason names that agent and says to send its `id`); or **a store that cannot be read** — its state conflicts with the request, the operator fixes it in one command, and the file is left as it is, never overwritten |
| `500` | the store read fine and the machine refused the write |

## Limitations

- **Parts are found by the names you give.** An agent whose product renames its driver or its service in the next version shows *expected, not found* until the definition is changed.
- **A signature is not a verdict about the file.** *match* says the file is signed by a listed signer; any signer can sign malware, and a valid signature on a driver says nothing about whether it is a vulnerable one — that is the question of [DRIVERS](drivers.md).
- **A path you name is *running* only when a process runs that exact image**, and otherwise *present*. On Windows, a path with no file at it is *expected, not found*; off Windows the tab does not look for `C:\` paths at all, and the part stays *present*.
- **HOOKS reads stored measurements.** With no SCAN of the SYSCALLS tab behind it, it has nothing to say, and says that.
- **BEHAVIOUR needs Sysmon.** It shows what Sysmon's log holds of the PID; a process that started before Sysmon, or that Sysmon's configuration does not watch, shows less.
- **INSIDE opens only when a grant is ready**: in the workbench posture, with a MakeMePPL artifact or, on arm64, after a spike that said `B`. KERNEL needs a local kernel debugger, which needs Secure Boot off.
- Reading the processes, services and minifilters is **Windows only**.

**Next:** [Kernel views](kernel-views.md)
