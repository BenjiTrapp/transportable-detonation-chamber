# Drivers

Whether a driver on this box is a known-vulnerable one, and whether a deny rule
of this machine stops it.

The **DRIVERS** tab answers one question about a `.sys`, in two halves: is this
a driver somebody published as vulnerable or malicious (the LOLDrivers
catalog), and does a Code Integrity policy on this machine refuse to load it
(its deny rules)? Both halves are files on the VM, and the tab says what state
they are in. Nothing in this tab loads, unloads or installs a driver, nothing
changes the Microsoft blocklist, and nothing asks a kernel debugger: the whole
feature reads.

The question is the BYOVD one — *bring your own vulnerable driver*. An attacker
does not write a kernel exploit; they bring a signed driver with a known hole
in it, load it, and have the kernel. So "the catalog knows this file and no
rule of this box stops it" is the loudest thing this tab can say, and it is the
row it puts first.

## The three words of the verdict

The API answers `blocked`, `allowed` or `unknown`. Two of those three words
read as more than they are, so the tab spells them out and so does this page:

| What you see | The API's word | What it means, and what it does not |
|---|---|---|
| **blocked** | `blocked` | A deny rule of the policy matched this file, and the rule is named (its kind and its id). Code Integrity refuses to load the file while that policy is in force |
| **no rule matched** | `allowed` | A comparison was made and nothing matched. That is all it says — it is **not** "proven not blocked". About a driver the catalog knows, this is the BYOVD finding itself |
| **nothing is known** | `unknown` | Three different things, kept apart below. None of them is a clean bill of health, and none is ever shown in the colour of one |

`unknown` is not "clean". It has three causes, and the row carries the word of
its cause instead of the bare state so that they cannot be read as one:

- **no deny rule** — there is no deny rule on this box to check against: either
  there is no policy, or the policy was read and denies nothing. The answer
  cannot tell those two apart (`policy_source` is `null` for both). Nothing was
  compared and nothing was said, which is not the same as a deny rule looked
  for and not found.
- **nothing comparable** — the policy was read and carries deny rules, but
  nothing of this file could be held against them, so no comparison was made at
  all. What the catalog says about the file is a separate question.
- **not in the catalog** — the rules were compared, none matched, and the
  LOLDrivers catalog does not know the file. Almost every driver of a Windows
  box is in this state: no rule matching says nothing about a file nobody
  published as vulnerable.

## What the answer rests on, and what it could not reach

**FINDINGS**, under the list, says in words what the comparison rested on:
which digests and which names were held against the rules (the file's SHA-256
and SHA-1, the image's Authenticode SHA-256 and SHA-1, the signer's TBS hash,
the signer's root and publisher together, the file name). The file's MD5 is
never among them: a policy's hash rules are 20 or 32 bytes long and never 16, so
the MD5 serves the catalog lookup and has no rule it could be compared with.

What could **not** be reached is two different statements, and the panel keeps
them apart because conflating them makes both useless:

- **About this file** — the API's `complete: false`. A rule kind the policy
  carries that nothing *of this file* could be given for: an Authenticode digest
  that could not be computed because the image is not a readable PE, a signature
  nobody could ask about, a driver with no embedded signature at all, or a
  signature that was read and whose subject names no publisher this could take
  out of it — a subject with no common name, or one that does not come apart
  into relative names cleanly, which a publisher rule then has nothing to be
  held against. It means "no rule matched among what could be compared", never
  "no rule matches".
- **About the policy** — the API's `uncompared`. A kind of rule that **no**
  record could answer, so it is the same on every row of a run and is said once,
  with the verdict, rather than marked on each row:

| In `uncompared` | What the rule is, and why nothing here can answer it |
|---|---|
| `signer_narrowed` | A signer deny rule narrowed below its certificate root to **file attributes** (`<FileAttribRef>`), to an OEM id or to an EKU. Only the root is a TBS hash a driver can be held against, and matching that alone would read *blocked* for every other vendor under the same CA. 178 of the 217 signer rules of Microsoft's published list are narrowed that way — 144 of them carry a `<CertPublisher>` as well, which is the one condition of such a rule that *could* be answered while the other cannot. The 19 that deny a root outright and the 20 that narrow it to a publisher alone are compared (the second by root **and** publisher) |
| `filename_narrowed` | A file-name deny rule scoped to part of the range of file versions (`MinimumFileVersion` .. `MaximumFileVersion`). Code Integrity holds such a rule against the file's **own** `FileName` out of its version resource, and a record carries neither a file version nor an original file name. 3 of the 11 file-name rules of the published list are scoped that way: `klmd.sys` up to 2.13.0.10, `kprocesshacker.sys` up to 3.1.65535.65535, `amp.sys` up to 5.4.11.1. Which end of the range a bound names depends on which bounds the rule carries (below) |
| `unenforced` | A deny rule **the driver's own signing scenario does not carry**: a file rule no scenario references, or a signer only the user-mode scenario denies. Code Integrity applies a file rule only where a scenario does, so a file such a rule names loads, and reading it as a block would be a false *blocked*. 50 of the 1713 `<Deny>` rules of the published list are referenced from nowhere at all — the whole `ID_DENY_IOBITUNLOCKER_*` family, over a LOLDrivers entry; all 217 of its denied signers do sit in the driver scenario |

The version bounds of a file-name rule are read as Microsoft documents them in
[Understand App Control for Business policy rules and file rules](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/select-types-of-rules-to-create),
because which end of the range a bound names depends on which bounds are there:

| What the rule carries | What a `<Deny>` blocks | Compared here |
|---|---|---|
| both bounds | a version `>= MinimumFileVersion` and `<= MaximumFileVersion` | by the name, where that is `0.0.0.0` .. `65535.65535.65535.65535` — the shape all 11 live rules use |
| `MinimumFileVersion` alone | a version **less than or equal** to it — the minimum is the range's *upper* end | by the name only where it is `65535.65535.65535.65535`, which denies every version; `0.0.0.0` alone denies nothing |
| `MaximumFileVersion` alone | a version **greater than or equal** to it — the maximum is the range's *lower* end | by the name only where it is `0.0.0.0`; `65535.65535.65535.65535` alone denies one version |
| neither | every version | by the name |
| a bound that is no version | nothing readable | never — "this may not apply" is the only honest reading |

The published driver list writes both bounds on all eleven of its file-name rules,
so it is unaffected; the single-bound shapes are Microsoft's own all the same —
37 of the 661 `<Deny>` rules of the recommended user-mode block rules, as the
Surface reference policy carries them, are `MinimumFileVersion="65535.65535.65535.65535"`
with no maximum.

And one blind spot is in neither field, because nothing in a policy marks it:
a hash rule may be an Authenticode hash **or a page hash**, and the policy does
not say which. A page hash is never computed here, so such a rule is compared
with nothing, matches nothing, and no count can say how many of them there were.
It is named with every verdict all the same.

A note on the one comparison whose two sides are not the same thing: a file-name
rule is held here against the **base name of the path**, which is the only name
a record has, while Code Integrity holds it against the file's own `FileName`
attribute out of its version resource. The two agree for a file nobody renamed
and differ for one somebody did, in both directions. That the live values are
version-resource attributes and not path names is visible in the list itself:
one of them is `FileName="安全专用"`, which is no name a file on disk carries.

## The two files, and where they come from

Both live in `C:\tools\loldrivers`, and **CATALOG** beside FINDINGS shows the
state of each:

| File | What it is | Read by |
|---|---|---|
| `loldrivers.json` | The published LOLDrivers catalog: every known-vulnerable or malicious driver with the hashes of its samples | the catalog half |
| `policy.xml` | A Code Integrity policy, by default Microsoft's recommended driver block rules: the deny rules by hash, signer and file name | the deny-rule half |
| `policy.p7b` | The binary form of the same policy. TDC has no parser for it and places it unread, for whoever brings one | nothing |
| `tdc-release.txt` | The installer's marker: which file came from where, and when | nobody — it is there to be read by a person |

`missing` and `unreadable` are **states of a file**, never an empty catalog or
a policy that denies nothing: without the catalog nothing is recognised, without
the policy nothing is compared, and every driver then reads *nothing is known*.
A policy that was read and genuinely denies nothing says so in its own `note`.

`scripts/install-loldrivers.ps1` puts both there at provisioning. It is not one
of the tools the [UPDATES](updates.md) tab checks, so a newer catalog is a
re-run of that script — `vagrant provision --provision-with loldrivers`,
`python3 scripts/deploy-utm.py --install install-loldrivers.ps1`, or
`powershell -File C:\tdc\scripts\install-loldrivers.ps1 -Force` inside the VM.
On the host, `make loldrivers` (or `.\make.ps1 loldrivers`) fetches the same two
sources into `prebuilt/loldrivers`, which the installer prefers over
downloading them again — useful when the VM should fetch as little as possible.
Which path actually carries that folder up differs, and this is the part that
surprises people:

- **Vagrant (Hyper-V and the experimental QEMU path):** `prebuilt/` goes up
  with a file provisioner, so the host's copy is used.
- **`scripts/deploy-utm.py --install install-loldrivers.ps1`:** pushes
  `prebuilt/` first and then runs the installer, so the host's copy is used.
- **The guided UTM setup (`scripts/setup-macos-utm.sh`):** its provisioning
  package holds `config`, `webui`, `rules` and `scripts` — **not** `prebuilt`.
  The host's copy never arrives, and the installer downloads both files inside
  the VM. On that path `make loldrivers` only serves the deploy command above.

Either way nothing is required: a file that did not arrive is a named state and
the tab works, with every driver at *nothing is known*.

## Where a driver comes from

A row is a **file**, not a path and not a service: the sources are merged over
the SHA-256, so the same driver as a loaded module, as a file in
`System32\drivers` and as the image of a service is one row with every path and
every source it was found in. An inventory run reads three system sources:

| What a run reads | What it finds | The `source` it claims |
|---|---|---|
| The loaded kernel modules | Every driver in the kernel right now, with the base and size of the loaded image | `loaded` |
| The kernel services of the registry | The image path of every driver service. This is the one source that can name a driver **outside** `System32\drivers` — `\??\C:\temp\vuln.sys`, which is the BYOVD case; the `\??\` of the object namespace is stripped, so the same file is not two rows. A service key the run may not read is counted as `skipped` and named, never dropped in silence | `disk`, with the `service` name |
| The `.sys` files of `System32\drivers` | Every driver file in the folder Windows keeps them in | `disk` |

So the three enumerations carry two of the four source words. `dropped` (a
sample brought it) and `uploaded` (somebody handed it in) are the two stronger
claims a record can carry, and the filter offers them. `uploaded` is produced
where **Analyse code** (`POST /api/drivers/analyze` with a `path`) is given a
file whose bytes have no record yet; nothing produces `dropped` in this
release, so it finds nothing yet. Where they do apply they name the row,
because "a sample dropped this file" is recorded in no other field, while
*loaded* and *on disk* are states the machine still reports in `base`, `size`
and `service`.

**INVENTORY** builds all of it anew: find, read, hash, identify, verify,
match. A run takes as long as the box is big (hundreds of drivers, each hashed
and its signature verified) and the request gives up after 240 s with a `504` —
the run then carries on and stores what it built, because the next one would
take just as long. The line under the banner is the run's own report: what each
of the three sources answered (`ok`, `partial` with how many rows it had to
leave out, `failed` where it could not be read at all), and what the signature
batch answered, so **a run that came up short is never read as a complete
inventory**. A source that fails costs only itself; the run answers with the two
it has. The signature check is the fourth entry in that line because it is one
PowerShell run with one timeout for every path of the run: when it fails it
fails for the whole box, and then every record carries *not asked* instead of a
signer — which is a different statement from *no signer*, and the line says
which it was.

A path a driver source names is only opened when it is a file on a drive of this
box (`C:\...`). Those values come out of a registry a detonated sample can
write, and three shapes of them are not a driver file: a share
(`\??\UNC\host\share\x.sys`), which reading would reach out to and authenticate
against from inside the chamber; a device (`\\.\PhysicalDrive0`), which is
absolute and is not a file; and a path with a newline in it, which would put a
second line into the list the signature batch hands PowerShell. Each is carried
as `unreadable` with that as the reason — the row still names the path, because
a driver service pointing at a share is a finding.

One run is one entry in the shared scan history, never one per driver, and its
verdict there is `analyzed`: inspecting the drivers of a box is not a verdict
about a file. Records are kept on disk (`webui/driver_results`, the newest 600),
so a restart keeps them; each carries its own `analyzed_at`, and the report of
the run that built them belongs to the process that ran it.

## The posture of the box

The banner is the state of the machine every finding below was taken in, read
as it **is**: Secure Boot, HVCI, the Microsoft vulnerable-driver blocklist,
test signing, kernel debugging, and whether MakeMePPL is *loaded* (a module in
the kernel now, not a service that is registered somewhere). It is read from
the kernel (`NtQuerySystemInformation`) and from the registry, never from
`bcdedit`, which says what the next boot was asked for and says it in the
system's language.

It turns red in the **workbench** posture — one of those switches away from a
detonation chamber. That matters because a sample detonated in that state
behaves differently, and because a BYOVD finding is only readable in the
posture it was taken in: every record keeps its own copy of it, and the dossier
shows which switches were away when the record was made. A switch nothing could
read is named as *not read* and never as *off*: the default of a value Windows
does not write is not ours to know.

Switching the box into that posture is not part of this release; the banner
reports what it finds.

## The list and the dossier

The list puts the loudest finding first: a known-vulnerable driver that no rule
stops, then one whose block state could not be determined, then everything
else, by name. At most 600 rows are drawn. The filter above it — text (name,
path, signer, digest), BYOVD state, source — **dims** what does not match
instead of removing it, so a row keeps its place while you walk down the list.

Choosing a row opens its dossier. **IDENTITY** is what the file says it is:
every path and source, every digest a deny rule could be held against, what the
PE says it is (`kind`, `arch`, `subsystem` — a `.sys` extension decides
nothing, and a renamed DLL is not a driver), the signature with the facts read
out of its certificate table (see below), the catalog entry with its tags and
its link, and the posture the record was taken under. **STATIC** holds the
static findings of the file ([below](#static-findings)). **DYNAMIC** and
**KERNEL** name the later piece of work that fills them: the effect diff of a
load, and what a kernel debugger says.

The findings column of the list shows the number of static findings, and a dash
where nothing was measured: a `0` is a measurement ("no finding in what was
read") and a dash is none, and the list never shows a zero nobody counted.

## Static findings

Two passes read a driver's file; neither runs it, and neither loads it.

![The DRIVERS tab on the development Mac with the driver test fixtures, each analysed through its path: five uploaded records with their static-findings counts, and the dossier of code_x64_gs.sys - IDENTITY with a signature that cannot be verified off Windows, STATIC with both passes done and what the imports pass did not read, and the loudest finding, a high ioctl_code 0x22200f (METHOD_NEITHER, FILE_ANY_ACCESS) at 0x140001237 with Open in Rizin and its evidence opened; below, FINDINGS with the BYOVD answer and the static findings line by line, and CATALOG with the catalog and the policy read](../static/drivers_static.png)

| Pass | When | What it reads |
|---|---|---|
| **Imports and strings** | in every inventory, for every file it reads | the import table and the strings in the sections of the image, with `pefile` |
| **Code** | when you press **Analyse code** in STATIC (`POST /api/drivers/analyze`), one driver at a time | `DriverEntry`, the `IRP_MJ_DEVICE_CONTROL` handler it stores and the IOCTL codes that handler compares, read by rizin |

The code pass runs on a **copy** of the file in the rizin upload folder, in a
rizin session of its own that it always closes: it never opens the original
and never touches a session of the RIZIN tab. It reads x64 and ARM64 (both
natively on an ARM64 box); another architecture is *done* with a named limit —
the entry point is all that is read. It can take minutes, and the request gives
up after 300 s with the pass still going: the result is stored when it ends.
It is kept apart from the record, under the digest of the bytes, so the next
inventory of the same file keeps it and a changed file inherits nothing.

What the findings are:

| Finding | Pass | Rests on |
|---|---|---|
| `memory_primitive`, `process_primitive`, `model_primitive` | imports | an imported name (`MmMapIoSpace`, `ZwTerminateProcess`, `ZwOpenKey`, …); `ZwMapViewOfSection` only together with the string `\Device\PhysicalMemory` |
| `permissive_device` | imports | an SDDL string in the image that grants any local user access — Everyone, Users, Authenticated Users or Interactive, named in the finding: **high** for write or full access, **medium** for read access (enough to open the device for every IOCTL whose access is `FILE_ANY_ACCESS` or `FILE_READ_ACCESS`) — or `IoCreateDevice` imported with no SDDL string (a lead, flagged *needs corroboration*) |
| `no_access_check` | imports | a primitive imported and none of the access checks — always *needs corroboration* |
| `driver_entry` | code | the entry point, followed once through a tail jump, and the `MajorFunction` stores in it |
| `ioctl_dispatch` | code | the store into `MajorFunction[IRP_MJ_DEVICE_CONTROL]` |
| `ioctl_code` | code | each constant the handler compares with the request's control code — traced from the IRP to `Parameters.DeviceIoControl.IoControlCode`, so an NTSTATUS compare is not one — decoded as a `CTL_CODE`: **high** for `METHOD_NEITHER` with `FILE_ANY_ACCESS`, **medium** for `METHOD_NEITHER` alone, **low** otherwise; a code read in a function the handler calls is flagged *needs corroboration* |

Every finding has an **address** inside the image (the IAT slot of an import,
the string, or the instruction) and **Open in Rizin** takes a copy of the
driver to that address in the RIZIN tab. A finding without an address is not
made; the reason is a line in the pass's limits instead. **Needs
corroboration** marks a lead that nothing else supports yet.

A finding says what was *found*, not what the driver *does*. An import names
what a driver can call, not whether a caller can reach it or for whom; a string
is in the image, not necessarily handed to the device. Static findings do not
touch the BYOVD verdict, the row's severity or the order of the list.

`IoCreateDeviceSecure` comes from `wdmsec.lib` and is linked statically, so it
is **never in an import table** — a device made securely imports
`IoCreateDevice` too. That is why `permissive_device` rests on the SDDL string,
and why `IoCreateDevice` without one is only a lead.

**Limits are said, sentence by sentence**, in the STATIC panel under each pass
and in the answers of the API: no code was decoded by the import pass; an
import by ordinal or in the delay-load directory is not matched; a driver that
resolves routines by name at run time (`MmGetSystemRoutineAddress`) has an
import table that is not the whole list, and `no_access_check` is then not
reported; a KMDF driver's dispatch is behind `WdfIoQueueCreate` and a
minifilter's callbacks in its `FLT_REGISTRATION`, neither followed; a
`MajorFunction` table filled by a loop or a helper, or an IOCTL switch compiled
into a jump table, is not seen. The exact texts are in
[API Reference — Drivers](api-drivers.md#the-limits-as-the-passes-say-them). A
pass that did not run says so (*this pass has not been run on this record*), a
pass that ran and found nothing says *no static findings in what was read*, and
neither is the statement that the driver is clean.

**The signature** is not a finding: the certificate table lies outside every
section, so it has no address. What is read out of it extends the signature in
IDENTITY — the chain, the validity window of the signer, whether it held when
the driver was signed and whether it has expired since, whether every
certificate of the outer signature was signed with SHA-1 (*not known* where the
signature carries a nested signature or a timestamp, which are not read) — and
revocation is always *not checked*, because a file does not say. The
certificates are read from the file and not verified, and IDENTITY says so under
the list: any file can carry any certificate. Whether Windows accepts the
signature is a different statement, the verifier's.

**STATIC** shows both passes with their state and limits, the **Analyse code**
button, and every finding with its evidence, its address and *Open in Rizin*;
**FINDINGS** lists the same findings one row each, loudest first. In the
**RIZIN** tab, a driver opened from here has a **FINDINGS** pane in the dock
(see [Rizin](rizin.md)).

## In the LOGS tab

Every record of a run is mirrored into the `drivers` source of the
[LOGS](logs.md) tab, which is what makes a BYOVD finding searchable beside the
events it was found in:

```text
source=drivers finding=known_vulnerable_driver
source=drivers blocklist=unknown | stats count by driver_source
source=drivers finding=driver_load | table time, name, signer, signature_status
```

`finding=driver_found` is the file, `finding=known_vulnerable_driver` the BYOVD
answer about it, and `finding=driver_load` a driver load Sysmon reported (EID
6) — the one way to see that a sample loaded a driver at all. A static finding
of severity medium or high is an event of its own, `finding=` its type
(`memory_primitive`, `permissive_device`, `ioctl_code`, …) with `severity` its
own, `address`, `api` where there is one and `needs_corroboration` where it is
true; the low ones of a record are one `finding=static_findings` event that
counts them (`flags_high`, `flags_medium`, `flags_low`, and `flags_<type>` per
type), so the loads Sysmon reports are not pushed out of the source. The record
keeps every finding whole. A code pass that found what the stored one found is
not logged again. The provenance is
`driver_source`, not `source`, because every event of the store has a `source`
already. The fields are scalars: `blocklist` is the state alone and `posture`
the switches that were on, while the record the `sha256` names keeps the whole
of both.

## From an MCP client

Three tools, wired to the routes above:
`tdc_drivers_list(state, source, limit)` lists the records with the BYOVD
answer, the loudest first, capped, with the last run's report and how the last
code analysis ended beside the head
and "N static findings" on a row only where a pass measured it;
`tdc_driver_report(sha256)` is the dossier of one record in text, with its
static findings (address, severity, *needs corroboration*) and the limits of
both passes, and it says *not analysed* where no pass ran and *no static
findings in what was read* where one did and found nothing;
`tdc_driver_analyze(sha256)` runs the code pass of one stored driver and lists
the findings loudest first, capped, with the limits (a `504` is "still running",
and a `409` names the driver whose pass is). The first two are read-only. All
report the state in the API's own word *and* in the words that say what it
means, keep what *this file* could not answer apart from what *the policy* could
not be asked, and name the page-hash blind spot that is in neither.

There is deliberately **no** tool for loading or unloading a driver, none for a
kernel debugger, and none that starts an inventory run: an agent does not put
code in a kernel, and a 240-second run that writes to the shared timeline is a
press in the tab. `tdc_driver_analyze` takes a digest and never a path. The
routes are in
[API Reference — Drivers](api-drivers.md).

## Kernel Workbench

DRIVERS and the **EDR HUNTING** tab behind it are one workbench and carry one
heading, *Kernel Workbench*, and one banner, the posture of the box (see above).
They ask about different things. A driver record here is a **file**, identified
by its SHA-256. An EDR is a **bundle** — a protected process, its driver, its
minifilter, its services — so its tab answers about a *product*: which parts the
box has, found by name and checked by signature. The drivers of such a product
are the same records as here, and its part list links to them. The page is
[EDR hunting](edr-hunting.md).

## Limitations

- **A page-hash rule matches nothing**, and no field can say that it was one:
  nothing in a policy distinguishes a page hash from an Authenticode hash.
- **A signer rule narrowed to file attributes matches nothing** (see above) — 178 of
  the 217 signer rules of Microsoft's list narrow their root to a set of file
  attributes, to an OEM id or to an EKU, and a record carries none of those; a
  rule narrowed to a publisher **and** to file attributes is one of them, because
  answering one of two conditions is not answering the rule. The policy's own
  count of them is in `uncompared`. Compared are the 19 rules that deny a root
  outright and the 20 that narrow it to a publisher alone — those by root and
  publisher together, the publisher being the common name of the subject the
  signature reports, so they block the vendor they name and no other under the
  same CA. Winning the remaining 178 back needs the version resource and the
  attribute set a `<FileAttribRef>` points at. A driver with no *embedded*
  signature (a catalog-signed one, which most of the OS's own are) has no
  certificate chain to hash at all, and then neither kind has anything to be held
  against.
- **A file-name rule scoped to part of the version range matches nothing**, because
  a record carries no file version to answer it with — 3 of the 11 file-name rules
  of Microsoft's list. Winning them back needs the version resource of the image
  (`FileVersion` and `OriginalFilename`), which nothing in this release reads.
- **A file-name rule is compared by the base name of the path**, and Code
  Integrity compares it against the file's own `FileName` attribute. A renamed
  file is therefore answered differently here than by the kernel, in both
  directions.
- **A deny rule the driver's own signing scenario does not carry is not compared
  at all** — 50 of the 1713 deny rules of Microsoft's list, which Code Integrity
  never applies, and a signer only the user-mode scenario denies. They are read
  and counted (the policy carries them) and named in `uncompared`.
- The **catalog is x64**. On an ARM64 box it answers about the x64 drivers a
  sample brings; the box's own ARM64 drivers end up *nothing is known* rather
  than clean. Everything else here is architecture-neutral, because hashes and
  rules are data — see [ARM64 Compatibility](setup.md#arm64-compatibility).
- `policy.p7b` is **placed unread**. Only `policy.xml` is compared, so a box
  whose only policy is the binary one compares nothing.
- **Static findings are what a file shows, not what a driver does.** The import
  pass decodes no code; the code pass reads `DriverEntry`, one IOCTL handler
  and the functions it calls directly (the first eight), and misses a table
  filled by a loop, a jump table, a KMDF queue callback and a minifilter's
  callbacks — each is a named limit. The code pass needs rizin on the VM (`503`
  with the path where it is not), analyses one driver at a time and cannot run
  off Windows for a stored record (`501`).
- **Loading a driver and the kernel view** are not in this release, and the
  two panels that will hold them say so.
- Building the inventory is **Windows only**: off Windows `POST
  /api/drivers/inventory` answers `501`, every switch of the posture is `null`
  with that as the reason, and the list answers with whatever records are
  stored.
- A driver that resolves its kernel calls at run time (the
  `MmGetSystemRoutineAddress` trick) imports none of the four kernel modules
  that identify one (`ntoskrnl.exe`, `hal.dll`, `fltmgr.sys`, `wdfldr.sys`) and
  its `kind` is `unknown`, with that as the reason. The native subsystem alone
  does not make a driver, and nothing here reads one into it.
- A record whose bytes could not be read has **no SHA-256**: it is in the list
  with the reason, and it has no dossier, because a missing digest is not an
  identity.

**Next:** [EDR hunting](edr-hunting.md)
