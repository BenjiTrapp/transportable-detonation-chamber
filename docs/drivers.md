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

- **no policy** — there is none on this box to check against. Nothing was
  compared and nothing was said, which is not the same as a deny rule looked
  for and not found.
- **nothing comparable** — the policy was read and carries deny rules, but
  nothing of this file could be held against them, so no comparison was made at
  all. What the catalog says about the file is a separate question.
- **not in the catalog** — the rules were compared, none matched, and the
  LOLDrivers catalog does not know the file. Almost every driver of a Windows
  box is in this state: no rule matching says nothing about a file nobody
  published as vulnerable.

## What the answer rests on, and its two blind spots

**FINDINGS**, under the list, says in words what the comparison rested on:
which digests and which names were held against the rules (the file's SHA-256
and SHA-1, the image's Authenticode SHA-256 and SHA-1, the signer's TBS hash,
the file name), and which rule kinds the policy carries that nothing of this
file could be given for — that last part is the API's `complete: false`, and it
means "no rule matched among what could be compared", never "no rule matches".
The file's MD5 is never among them: a policy's hash rules are 20 or 32 bytes
long and never 16, so the MD5 serves the catalog lookup and has no rule it
could be compared with.

Two limits hold for **every** state, they are structural, and neither of them
is visible in a policy. They are named with every verdict:

- A hash rule of a policy may be an Authenticode hash **or a page hash**, and
  nothing in the policy says which it is. A page hash is never computed here,
  so such a rule is compared with nothing and matches nothing.
- A **signer deny rule narrowed below its root is compared with nothing**: a rule
  may narrow its certificate root to a publisher, to file attributes, to an OEM
  id or to an EKU, and nothing a record carries can answer that — so only the
  root would be left, and matching that alone would read *blocked* for every
  other vendor under the same CA. 198 of the 217 signer rules of Microsoft's
  published list are narrowed that way, so they match nothing here and the answer
  is not complete; the 19 that deny a root outright are compared.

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
claims a record can carry, and the filter offers them; nothing fills them in
this release, so they find nothing yet. Where they do apply they name the row,
because "a sample dropped this file" is recorded in no other field, while
*loaded* and *on disk* are states the machine still reports in `base`, `size`
and `service`.

**INVENTORY** builds all of it anew: find, read, hash, identify, verify,
match. A run takes as long as the box is big (hundreds of drivers, each hashed
and its signature verified) and the request gives up after 240 s with a `504` —
the run then carries on and stores what it built, because the next one would
take just as long. The line under the banner is the run's own report: what each
of the three sources answered (`ok`, `partial` with how many rows it had to
leave out, `failed` where it could not be read at all), so **a run that came up
short is never read as a complete inventory**. A source that fails costs only
itself; the run answers with the two it has.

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

Choosing a row opens its dossier. **IDENTITY** is what this release fills:
every path and source, every digest a deny rule could be held against, what the
PE says it is (`kind`, `arch`, `subsystem` — a `.sys` extension decides
nothing, and a renamed DLL is not a driver), the signature, the catalog entry
with its tags and its link, and the posture the record was taken under.
**STATIC**, **DYNAMIC** and **KERNEL** name the later piece of work that fills
them: the static findings of a driver, the effect diff of a load, and what a
kernel debugger says. A driver's `flags` are therefore empty today, and an
empty list is **not** "nothing found".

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
6) — the one way to see that a sample loaded a driver at all. The provenance is
`driver_source`, not `source`, because every event of the store has a `source`
already. The fields are scalars: `blocklist` is the state alone and `posture`
the switches that were on, while the record the `sha256` names keeps the whole
of both.

## From an MCP client

Two read-only tools, both wired to the routes above:
`tdc_drivers_list(state, source, limit)` lists the records with the BYOVD
answer, the loudest first, capped, with the last run's report beside the head;
`tdc_driver_report(sha256)` is the dossier of one record in text. Both report
the state in the API's own word *and* in the words that say what it means, and
both name the two blind spots.

There is deliberately **no** tool for loading or unloading a driver, none for a
kernel debugger, and none that starts an inventory run: an agent does not put
code in a kernel, and a 240-second run that writes to the shared timeline is a
press in the tab. The routes are in
[API Reference — Drivers](api-drivers.md).

## Limitations

- **A page-hash rule matches nothing**, and no field can say that it was one:
  nothing in a policy distinguishes a page hash from an Authenticode hash.
- **A signer rule narrowed below its root matches nothing** (see above) — 198 of
  the 217 signer rules of Microsoft's list narrow their root to a publisher, to
  file attributes or to an OEM id, and a record carries none of those; only the
  19 rules that deny a root outright are compared. Winning the rest back needs a
  rule's publisher beside its root, held against the `publisher` the signature
  already reports. A driver with no *embedded* signature (a catalog-signed one,
  which most of the OS's own are) has no certificate chain to hash at all, and
  then even those 19 have nothing to be held against.
- The **catalog is x64**. On an ARM64 box it answers about the x64 drivers a
  sample brings; the box's own ARM64 drivers end up *nothing is known* rather
  than clean. Everything else here is architecture-neutral, because hashes and
  rules are data — see [ARM64 Compatibility](setup.md#arm64-compatibility).
- `policy.p7b` is **placed unread**. Only `policy.xml` is compared, so a box
  whose only policy is the binary one compares nothing.
- The **static findings of a driver, loading one, and the kernel view** are not
  in this release, and the three panels that will hold them say so.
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

**Next:** [Tool updates](updates.md)
