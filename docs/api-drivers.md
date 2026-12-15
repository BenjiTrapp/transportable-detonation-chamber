# API Reference — Drivers

What the routes of the DRIVERS tab answer, field by field: a driver record,
the verdict of the deny rules, the static findings of its file, and the posture
of the box.

The one-row-per-route table of these routes is [below](#the-routes); every
other route of `webui/app.py` is in [API Reference](api.md) — every route has
exactly one row, on exactly one page
(`tests/test_docs.py::test_api_page_documents_every_route_and_nothing_else`).
The table left that page when the two pages together outgrew the site's cap on
one page, as the RIZIN tab's rows did before it. The sections after it are the
other half: the shapes behind those rows, and what each state of the verdict
does *not* say. The tab itself is [Drivers](drivers.md); the routes of EDR
HUNTING and the kernel views stay in [API Reference](api.md#edr-hunting).

Responses are JSON. Errors are `{"error": ...}` with `400` (a filter value that
is none, an id that is not 64 hexadecimal characters), `404` (no record under
that id), `409` (an inventory run is already going on), `501` (this is not
Windows: the drivers and the posture of a machine can only be read there),
`500` (the run failed, with the run's own report beside the message) or `504`
(the run outlived the request — see below).

## The routes

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/posture` | The posture of the box, as it is and not as it was meant to be: `secure_boot`, `hvci`, `blocklist`, `testsigning`, `kernel_debug`, `makemeppl`, each `true`, `false` or `null`, with `detail` naming per field what it was read from or why it could not be read, and `read_at`. Also the stance the box stands in: `stance` (`workbench`, `unread`, `capable` or `detonation`) and the lists `visible` (switches a sample can see, on their workbench value), `capable` (switches that only loosen what may load) and `unread` (switches nothing could read). Read from the kernel (`NtQuerySystemInformation`: the code integrity options carry test signing and HVCI, and the module list says whether MakeMePPL is loaded) and from the registry (Secure Boot, the vulnerable driver blocklist), never from `bcdedit`, which says what the next boot was asked for and says it in the system's language. A field is in the answer even when nothing could be read: a missing key would read as "off". Every record of this tab carries its own copy, because a BYOVD finding is only readable in the posture it was taken in. Kept for 15 s. Beside the switches, `ppl`: how PPL would be granted on this box (`via`, `ready`, `reason`, as in `/api/ppl/status`), not part of a record's copy |
| GET | `/api/posture/mode` | Where the posture button of the DASHBOARD goes and what it would change: `target` (`off` out of the workbench stance, `on` from every other), `mode`, `changes` (the switches `set-workbench-mode.ps1` writes that are not on that value yet - `testsigning`, `kernel_debug`, `blocklist` - each with `label`, `now`, `null` where nothing read it, and `after`), `after` (the stance the box comes back in; Secure Boot and the TPM are left as they are, so `-Off` on a box without TPM comes back `capable`), and why it cannot be pressed now: `refused` (`on` while Secure Boot is on or unread), `busy` (a submission, a network session or an INSIDE session runs), `switching` (`{mode, at}` once a switch ran and the box restarts), `unavailable` (no Windows guest, or no `C:\tdc\scripts\set-workbench-mode.ps1`). `instance` names this run of the web UI: after the restart another one answers |
| POST | `/api/posture/mode` | Switch the posture, after the warning of the DASHBOARD was accepted. Body `{"mode": "on" \| "off", "accepted": true}`; runs `C:\tdc\scripts\set-workbench-mode.ps1 -On\|-Off -Reboot` and answers `202` with `restarting`, `mode`, `after` and the script's `output` before the box restarts. `400` without a mode or without `accepted: true`; `403` for the MCP server (`X-TDC-Client: mcp`) and, as for every route, for a foreign Host or Origin; `409` with `busy` while a submission, a network session or an INSIDE session runs, while the box already restarts, and with `refused` for `on` while Secure Boot is on or unread; `501` where the script cannot run; `500` with its `output` when it failed, and then nothing restarts. Noted in LOGS (source `drivers`) |
| GET | `/api/drivers` | The driver records this box has, the loudest first (a known-vulnerable driver no rule denies, then one whose block state could not be determined, then the rest), from this inventory run and from the ones before it - each row with `sha256` (`null` where the bytes could not be read, and then `id` names it), `name`, `paths`, `source` and `sources`, `signer`, `signature_status`, `blocklist`, `catalog`, `kind`, `arch`, `state` and `detail`, `loaded`, `flag_count` (an integer, how many static findings the record carries), `flag_severity` (`high`, `medium`, `low`: all three counts), `static` (`none`, `imports` or `code`: what was measured - a `flag_count` of 0 is a measured zero only where `static` is not `none`), `severity` and `analyzed_at`. `run` is what the last run of this process said about itself - `state` (`running`, `done`, `failed`), `analyzed_at`, `took`, `detail`, `sources`, `signatures` (what the one Authenticode batch of the run answered, for the whole box at once), the counters and the state the catalog and the policy were read in, each a key in every state - or `null` where none has run: a run publishes it from its own thread, so after a `504` a client can still see which source came up short instead of reading a short inventory as a complete one. `analysis` is the same for the last code pass of `POST /api/drivers/analyze` - `sha256`, `state` (`running`, `done`, `failed`), `detail` (the named failure), `started_at`, `finished_at` - or `null` before the first, so a pass that ends after its `504` still says how it ended. In this process only; a restart keeps the records, which carry their own `analyzed_at`, and not the report of the run that built them. Params: `source` (`dropped`, `uploaded`, `loaded`, `disk`; held against every source of a record, not only the one it is shown under), `blocklist` (`blocked`, `allowed`, `unknown`); `400` for a value that is neither |
| GET | `/api/drivers/<sha256>` | One record whole, as `driver`, the dossier of the tab: its digests (the file's three and the Authenticode ones of the image), paths and sources, what it is (`kind`, `arch`, `subsystem`), its signature, the catalog entry, the blocklist verdict with what it rests on, what the machine says about the loaded image, the static `flags` and `static` (the state and the limits of the two passes, `imports` and `code`), the signature facts read out of the certificate table, the posture it was built under and `analyzed_at`; beside it `analysis`, how the last code pass of this process ended where it was this record's, else `null`. `400` for an id that is not 64 hexadecimal characters (a record whose bytes could not be read has no digest and is reachable only in the list), `404` when no record is stored under it |
| POST | `/api/drivers/inventory` | Build the inventory anew: the loaded kernel modules, the driver services of the registry and the `.sys` files of `System32\drivers`, merged per file, hashed, identified, verified and matched. Answers the `drivers` of this run with `count`, `found` (rows before they were merged over their digests), `known_vulnerable`, `blocked`, `allowed`, `unknown`, `flag_count`, the `catalog`, `policy` and `posture` it was read against, `analyzed_at`, `took` and the `scan_id` of its one entry in the scan history (one per run, never one per record; its verdict is `analyzed`, because a driver inspection is not a file verdict). `sources` names each of the three enumerations with `state`, `count`, `skipped` and `detail`: `failed` where it could not be read at all - it then costs only itself, and the run answers with the two it has rather than losing the loaded modules in silence - and `partial` where it answered but had to leave rows out, with how many in `skipped` and the first reason in `detail` (a refused service key is the one way a driver outside `System32\drivers` goes missing). `409` while a run is going on, `501` where this is not Windows, `504` after 240 s - the run then goes on and stores what it built, because the next one would take just as long; the `504` and the `500` carry the `run` as `GET /api/drivers` does, and the thread keeps it up to date afterwards |
| POST | `/api/drivers/analyze` | The code pass of one driver: `DriverEntry`, the `IRP_MJ_DEVICE_CONTROL` handler it stores and the IOCTL codes that handler compares, read by rizin out of a copy in the rizin upload folder (`<sha256[:16]>_<stem>.sys`; the original is never opened by rizin and the readable folders are not widened for it), in a rizin session of this pass's own that is closed whatever happens - never one of the RIZIN tab's. Body `{"sha256": <hex>}` for a stored record, whose bytes are read again from the first of its paths that still has them, through the same path guard as the inventory (`404` for no record, `409` with `"…changed or is gone"` where no path has those bytes any more), or `{"path": <file>}` for a file inside the readable folders (`403` outside, `413 {error, limit}` for one larger than the 64 MiB a driver is read up to): bytes that already have a record keep it as it is (its sources and loaded image stay), and only bytes with none become a record of their own with `source: "uploaded"` - and only when they are a PE the pass can read (`422` with what pefile raised, and no record, otherwise). rizin's answer about the file it opened is held against the record's SHA-256 (`409` where the copy changed before rizin opened it). The pass is kept beside the record under `drvcode_<sha256>` with its own `analyzed_at`, `posture` and `level` (`aaa`, or `aa` over a big file) and is joined into every read of the record - `static.code` and the `flags` of `/api/drivers`, `/api/drivers/<sha256>` and the inventory - so an inventory of the same bytes keeps it and a changed file inherits nothing; its medium and high findings go to LOGS one by one (`finding=ioctl_code`), the low ones as one `finding=static_findings`, and a pass that found what the stored one found is not logged again. Answers `{ok, driver, row}`. One pass at a time: `409 {"busy": true, "sha256"}` while one runs. `503` with the `path` where rizin is not installed, `502` where rizin's analysis failed, did not end within its limit plus 30 s, or rizin gave up (`RizinTimeout`, `RizinDied`, `RizinTooLarge`, `RizinBusy`, `SessionEnded`, named) - a failure never replaces a pass that is done - `500` for an `OSError` on reading or writing a file or an unexpected exception (`the code pass failed: …`), and `504 {"running": true}` after 300 s, when the pass goes on and is still stored |
| POST | `/api/drivers/<sha256>/rizin-copy` | A copy of the driver in the rizin upload folder for the RIZIN tab to open: `{"path"}`, the bytes read again as `/api/drivers/analyze` reads them and the copy held against the record's SHA-256. A copy that is there and matches is answered as it is, one that is gone (the upload folder is pruned) is made again. `400` and `404` as `/api/drivers/<sha256>`, `409` where no path of the record still has its bytes, `501` off Windows, `500` for another `OSError` on reading the bytes or writing the copy |
| GET | `/api/drivers/catalog` | What the box has to recognise a driver with: `catalog` (`state`, `path`, `source`, `entries`, `skipped`, `fetched_at` - the file's own mtime, since the catalog cannot know when it was downloaded) and `policy` (`state`, `path`, `version`, `rules`, `counts` per rule kind, `note` for a policy that denies nothing), each `ok`, `missing` or `unreadable` with the reason in `detail` |

## The blocklist verdict

One object, in every record and in every row, exactly as the matcher made it:

| Field | What it holds |
|---|---|
| `state` | `blocked`, `allowed` or `unknown` |
| `rule_kind` | On `blocked`: `hash`, `signer` or `filename` — which kind of deny rule matched. `null` otherwise |
| `rule_id` | On `blocked`: the id of that rule in the policy, which is the evidence. Always a rule that took part in the comparison — a rule left out of it (see `uncompared`) is never cited. `null` otherwise |
| `policy_source` | Where the rules came from (`xml`), or `null` where there is no deny rule at all: no policy, or one that was read and denies nothing. This is the field that separates two kinds of `unknown` |
| `basis` | What was actually compared, as keys: `sha256`, `sha1`, `authenticode_sha256`, `authenticode_sha1`, `signer_tbs`, `signer_publisher`, `filename`. Empty means nothing was compared |
| `complete` | **About this file.** `false` as soon as a rule kind the policy carries had no value *of this file* to be held against — a digest that could not be computed, a signature nobody could ask about, or a signature that was read and whose subject carries no common name this could take out of it (then a publisher rule has nothing to be held against, and that is reported here and not as a publisher that differs). It means "no rule matched **among what could be compared**", never "no rule matches" |
| `uncompared` | **About the policy.** The kinds of rule this policy carries that **no** record could answer, so the same on every row of a run: `signer_narrowed`, `filename_narrowed`, `unenforced` (table below). They matched nothing, and that is a gap in the coverage of every verdict here — not a gap in this file |

`complete` and `uncompared` are two fields on purpose. A `complete` that also
fell over the policy's own blind spots would be `false` on every row Microsoft's
published list produces, and a file whose Authenticode digest could not be
computed could no longer be told from one that was fully compared.

Reading the three states, which is the whole point of this tab:

- `blocked` — a deny rule matched this file, and `rule_kind` and `rule_id` name
  it. Code Integrity refuses to load the file while that policy is in force.
- `allowed` — **"no rule matched", not "proven not blocked".** A comparison was
  made (`basis` says over what) and nothing in it hit. The matcher answers
  `allowed` only about a file the catalog knows, so this state *is* the BYOVD
  finding: a known-vulnerable driver that the rules of this box do not stop.
- `unknown` — **not "clean"**, and three different things. They are told apart
  only by the two fields above, which is why the verdict is never collapsed
  into one word:

| Cause | How it reads | What happened |
|---|---|---|
| no deny rule | `policy_source: null`, `basis: []` | There is no deny rule on this box: no policy, or one that was read and denies nothing. Nothing was compared and nothing was said |
| nothing comparable | `policy_source` set, `basis: []` | The policy was read and carries deny rules, but nothing of this file could be held against them |
| not in the catalog | `policy_source` set, `basis` not empty | The rules were compared, none matched, and the LOLDrivers catalog does not know the file. This is where almost every driver of a Windows box lands |

### What `uncompared` names

Each of these is a rule the policy carries that Code Integrity either would not
apply to this kind of load, or applies on something a record does not have. None
of them may produce a `blocked`, and all of them stay in the policy's `rules` and
`counts` — the policy does carry them.

| Key | The rule, and what it would take to answer it |
|---|---|
| `signer_narrowed` | A signer deny rule narrowed below its certificate root to **file attributes** (`<FileAttribRef>`), to an OEM id or to an EKU. A record carries none of those, so only the root would be left, and matching that alone would read `blocked` for every other vendor under the same CA. 178 of the 217 signer rules of Microsoft's published list are narrowed that way (they stand on 54 of its 75 distinct roots, and **42** of the 75 are reached by no compared rule at all — among them the CA every attested third-party driver chains to), and 144 of them carry a `<CertPublisher>` as well — half a rule answered is no rule answered. Compared are the 19 rules that deny a root outright (`signer_tbs`) and the 20 that narrow a root to a publisher alone (`signer_publisher`, the root **and** the common name of the subject). Winning the rest back needs the version resource and the attribute set a `<FileAttribRef>` points at |
| `filename_narrowed` | A file-name deny rule scoped to part of the range of file versions (`MinimumFileVersion` .. `MaximumFileVersion`). Code Integrity holds it against the file's **own** `FileName` out of its version resource, and a record carries neither a file version nor an original file name. 3 of the 11 file-name rules of the published list are scoped: `klmd.sys` ≤ 2.13.0.10, `kprocesshacker.sys` ≤ 3.1.65535.65535, `amp.sys` ≤ 5.4.11.1. Which end of the range a bound names depends on which bounds are there (table below). Comparing them needs the version resource of the image |
| `unenforced` | A deny rule the driver's own signing scenario does not carry: a file rule no scenario references by `<FileRuleRef>`, or a `<Signer>` only the user-mode scenario's `<DeniedSigner>` names. Code Integrity applies a file rule only where a scenario does, so a file such a rule names **loads**. 50 of the 1713 `<Deny>` rules of the published list are referenced from nowhere at all (every `ID_DENY_IOBITUNLOCKER_*`) and all 217 of its denied signers sit in the driver scenario; a policy that references nothing anywhere says nothing about enforcement, and then every rule counts as enforced |

The version bounds of a file-name rule are read per shape, as Microsoft documents
them in [Understand App Control for Business policy rules and file rules](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/select-types-of-rules-to-create):
a lone `MinimumFileVersion` is the range's **upper** end on a deny rule and a lone
`MaximumFileVersion` its **lower** one.

| The rule carries | A `<Deny>` blocks | In `filenames` (compared by the name) |
|---|---|---|
| both bounds | `Minimum <= v <= Maximum` | only where that is `0.0.0.0` .. `65535.65535.65535.65535` |
| `MinimumFileVersion` alone | `v <= Minimum` | only where it is `65535.65535.65535.65535` (every version); `0.0.0.0` alone denies nothing and is `filename_narrowed` |
| `MaximumFileVersion` alone | `v >= Maximum` | only where it is `0.0.0.0` (every version); `65535.65535.65535.65535` alone denies one version |
| neither | every version | yes |
| a bound that is no version | nothing readable | no, it is `filename_narrowed` |

All eleven file-name rules of the published driver list spell both bounds, so the
single-bound shapes change nothing about it; they are Microsoft's own shapes all
the same (37 of the 661 `<Deny>` rules of the recommended user-mode block rules,
as the Surface reference policy carries them, are `Minimum`-only at the ceiling).

One blind spot is in neither field, because nothing in a policy marks it, and so
it is named wherever a verdict is shown: a hash rule may be an Authenticode hash
**or a page hash**, and nothing in the policy says which. A page hash is never
computed here, so such a rule is compared with nothing and matches nothing —
neither `complete` nor `uncompared` can express it.

A second statement the comparison makes and the kernel does not: a `filename`
rule is held here against the **base name of the path**, which is the only name
a record has, while Code Integrity holds it against the file's own `FileName`
attribute. The two agree for a file nobody renamed. That the live values are
version-resource attributes is visible in the list itself — one of them is
`FileName="安全专用"`, which is no name a file on disk carries.

## GET `/api/posture`

The state of the box, as it is and not as it was meant to be. Six switches,
each `true`, `false` or `null`, plus `detail` (per switch: what it was read
from, or why it could not be read) and `read_at`.

| Switch | Read from |
|---|---|
| `secure_boot` | the registry: `UEFISecureBootEnabled` under `HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State` |
| `hvci` | the kernel's code integrity options (`NtQuerySystemInformation`) |
| `blocklist` | the registry: `VulnerableDriverBlocklistEnable` under `HKLM\SYSTEM\CurrentControlSet\Control\CI\Config` |
| `testsigning` | the kernel's code integrity options |
| `kernel_debug` | the kernel: `SystemKernelDebuggerInformation`, the same information class a sample reads |
| `makemeppl` | the loaded module list — `true` means *loaded now*, which is more than `sc query`'s "registered" |

Never read from `bcdedit`: that says what the next boot was asked for, and says
it in the system's language. Every switch is a key even when nothing could be
read, because a missing key reads as "off" — `null` with its reason is a named
state. Kept for 15 s (the tab's banner polls this, and nothing of the posture
changes without a reboot). Off Windows every switch is `null` with that as the
reason.

### The stance

The answer also says which stance the box stands in, with three lists at the
top level. The six switches fall into two groups:

| Group | Switches | What it means |
|---|---|---|
| `visible` | `testsigning`, `kernel_debug`, `makemeppl` | a sample sees the difference: a watermark, `KdDebuggerEnabled`, a tool driver in the module list |
| `capable` | `secure_boot`, `hvci`, `blocklist` | a switch that only loosens what may load stands away from a detonation chamber; a sample sees nothing. It is not the workbench posture: while Secure Boot is on, that cannot be switched on yet |

| Key | Value |
|---|---|
| `stance` | `workbench`, `unread`, `capable` or `detonation`, decided in this order: a `visible` switch is on (`workbench`); else a `visible` switch is `null` (`unread`); else a `capable` switch is off (`capable`); else `detonation` |
| `visible` | the `visible` switches standing on their workbench value, in the order above |
| `capable` | the `capable` switches standing on their workbench value (off), in the order above |
| `unread` | every switch that is `null`. An unread `capable` switch is listed here but does not change the stance |

A switch nothing could read is never counted as off. Only `workbench` is a
warning; a box in its normal state (Secure Boot on, blocklist on, HVCI off) is
`capable`.

A record carries its own copy of this object, because a BYOVD finding is only
readable in the posture it was taken in. In the `workbench` stance `POST
/api/submit` and the passthroughs that detonate on the box refuse a request
without `acknowledge_posture` (409 with `posture_refused`); the route, what a
refusal holds and what a submission records of the posture are in
[`docs/api.md`](api.md) and [Drivers](drivers.md#what-a-submission-does-in-the-workbench-posture).
`stance` is worked out here from the six values, and a client that has a stored
record without it classes it by the same table.

## GET `/api/drivers`

`{"drivers": [row, ...], "count": n, "run": run | null}`, the loudest finding
first: a known-vulnerable driver no rule denies, then one whose block state
could not be determined, then the rest, by name. Every record the store holds,
from this run and from the ones before it.

| Field of a row | What it holds |
|---|---|
| `sha256` | The file's digest, and what addresses it. `null` where the bytes could not be read — `id` then names the row, and it has no dossier |
| `id` | What the record is stored under: the SHA-256, or `path:<first path>` for a record without one |
| `name`, `paths`, `source`, `sources` | The base name, every path the file was found under, the strongest source and all of them (`dropped`, `uploaded`, `loaded`, `disk`) |
| `signer`, `signature_status` | The Authenticode signer and what the check made of it. `signer: null` with `signature_status: "unknown"` is a signature that could not be **asked** about (the batch is one run for the whole inventory, and the record's `signature.detail` says why) — not a file without one, which is `NotSigned` |
| `blocklist` | The object above, whole |
| `catalog` | The LOLDrivers entry (`id`, `tags`, `category`, `link`, `commands`), or `null` where the catalog does not know the file |
| `kind`, `arch` | What the PE says it is. `kind` is `unknown` with a reason unless the image is a native-subsystem PE that imports a kernel module: a `.sys` extension decides nothing |
| `state`, `detail` | Whether the bytes could be read, and why not. `ok` says nothing about what the file is. A path that is no file on a drive of this box — a share, a device, a path with a newline in it — is `unreadable` with that as the reason and was never opened |
| `loaded` | `service`, `base`, `size` of the loaded image, or `null` for a file that is only a file |
| `flag_count` | How many static findings the record carries, as an integer. The import pass runs in every inventory, so a record the pass read has its count, and a `0` there is "nothing in what was read" (see `static`); a record stored before the pass has no measurement at all |
| `flag_severity` | `{"high": n, "medium": n, "low": n}`, all three keys, the findings of `flag_count` by their own severity (not the row's `severity`) |
| `static` | What was measured: `none` (no pass is done - `flag_count` is then no measurement, and the tab shows a dash and not a 0), `imports` (the import pass is done) or `code` (the code pass is done as well). A client must read `flag_count` together with this field |
| `severity` | `high` where the catalog knows the file and no rule matched (the BYOVD case), `medium` where the catalog knows it and nothing could be said, `low` otherwise. It is the BYOVD ladder alone and decides the order of the list: a `high` static finding does not move a row |
| `analyzed_at` | When this record was built, which can be older than the last run |

Filters: `source` (one of `dropped`, `uploaded`, `loaded`, `disk`, held against
every source of a record, not only the one it is shown under) and `blocklist`
(`blocked`, `allowed`, `unknown`); anything else is a `400`. `uploaded` is
produced by [`POST /api/drivers/analyze`](#post-apidriversanalyze) with a `path`
(bytes that have no record become one with `source: "uploaded"`), so it matches
those records; `dropped` is a valid value with no producer in this release and
matches nothing.

`analysis` is the same for the last code pass of
[`POST /api/drivers/analyze`](#post-apidriversanalyze) - `{sha256, state, detail,
started_at, finished_at}` with `state` `running`, `done` or `failed` - or `null`
before the first, so a pass that ends after its `504` still says how it ended.
Like `run` it is of this process.

`run` is what the **last inventory run of this process** said about itself, or
`null` where none has run. Every field is a key in every state, so a missing
one never reads as "nothing came up short":

| Field | What it holds |
|---|---|
| `state` | `running`, `done` or `failed` |
| `analyzed_at`, `took` | When it started, and how many seconds it took |
| `detail` | Why it failed, where it did |
| `sources` | One entry per enumeration — `kernel_modules`, `kernel_services`, `driver_files` — each with `state` (`ok`, `partial`, `failed`), `count`, `skipped` and `detail`. This is what keeps a short inventory from reading as a complete one |
| `signatures` | What the Authenticode batch answered: `state` (`ok`, `partial`, `failed`), `asked`, `answered` and `detail` where a path has no answer. It is one PowerShell run with one timeout (180 s) for every path of the run: past it the process is killed and its pipes are read for 10 s more, and where they are still open then, reading them is given up, so a run is never kept waiting by a process that inherited them. It fails for the whole box at once — and every record then carries no signer and a `detail`, which is *not asked* and not *no signer* |
| `count`, `found`, `known_vulnerable`, `blocked`, `allowed`, `unknown`, `flag_count` | The counters of that run: records, rows before the merge, and the verdicts among them. `allowed: n` is "no rule matched for n of them" and is only readable with the `uncompared` of those records beside it |
| `catalog`, `policy`, `posture` | What it was read against |
| `phase` | Where the run stands: `enumerate`, `read`, `verify`, `build`, `store`, `done` |
| `progress` | How far it is in that phase, `{"done", "total"}`, `total` being the rows of the phase. Published at every phase change and every 25 files |

A run publishes this from its own thread, so a client that polls after a `504`
still sees which source came up short. The records survive a restart of the web
UI; this report does not.

## GET `/api/drivers/<sha256>`

`{"driver": record}` — the record whole, which is a row plus everything a row
leaves out: all three digests of the file and the Authenticode digests of the
image (a digest that could not be computed is `null`, never a missing key — and
nothing to compare is what makes `complete` false), `subsystem` and
`kind_detail`, the whole `signature`
(`status`, `signer`, `publisher`, `tbs`, `tbs_candidates`, `signed_at`,
`detail`: `tbs` is the TBS hash of the topmost certificate the embedded
signature carries — the CA under the root on the machine, which is what a rule's
`CertRoot` usually names, and not the root certificate itself — and
`tbs_candidates` every TBS hash of that chain that was held against the signer
rules. `publisher` is the subject as the certificate spells it, and its common
name is what a rule's `<CertPublisher>` is held against: a rule that narrows a
root to one publisher blocks only where the root matches **and** that name does,
and where the subject is absent the rule is uncomparable for this file —
`complete` false, never "the publisher differs"), `flags`, `static` and the
`posture` it was built under. The signature, the static findings and the
code pass are described below. The answer is `{"driver": record, "analysis":
…}`: `analysis` is how the last code pass of this web UI process ended (the
shape of the `analysis` of `GET /api/drivers`) where it was this record's, and
`null` otherwise.

`400` for an id that is not 64 hexadecimal characters, `404` when no record is
stored under it. A record whose bytes could not be read has no digest and is
reachable only in the list.

## The static findings of a record

Two passes read the file's bytes, and a record says what each of them did in
`static`: `{"imports": pass, "code": pass}`, where a pass is always
`{state, detail, limits, analyzed_at, posture}` (the code pass adds `level`, the
rizin analysis it ran on: `aaa`, or `aa` over a big file). `state` is `done`,
`skipped` (the file is no driver the pass can read, and `detail` says why),
`failed` or `not_run`. A pass that is `not_run` says nothing about the file, and
a pass that is `done` says something about **what it read** - which is why each
carries `limits`, one sentence for each thing it did not reach.

| Pass | Runs | Reads |
|---|---|---|
| `imports` | in every inventory, and for a file `analyze` makes a record of | the import table and the strings in the sections of the image (`pefile`, no rizin) |
| `code` | on request, `POST /api/drivers/analyze`, one driver at a time | `DriverEntry`, the `IRP_MJ_DEVICE_CONTROL` handler it stores and the IOCTL codes that handler compares, out of a rizin session; x64 and ARM64 (any other architecture is `done` with a named limit and the entry point only) |

`flags` is the list of findings of both, loudest first (`high`, `medium`, `low`,
and by address inside a severity). A finding is

```json
{"type": "no_access_check", "severity": "medium", "detail": "MmMapIoSpace is imported and none of ... is.",
 "address": "0x140002038",
 "evidence": {"why": "...", "basis": "import", "primitive": "MmMapIoSpace", "checks_looked_for": ["SeAccessCheck", "..."]},
 "needs_corroboration": true}
```

`address` is lower-case hex and lies inside the image (`ImageBase <= va <
ImageBase + SizeOfImage`): a finding with no address is not made, and the
reason is a line in `limits`. `evidence.why` says what the finding rests on and
`evidence.basis` is `import`, `string` or `code`. `needs_corroboration` is a key
only where it is true: the finding is a lead and not a statement about the
driver. Static findings do **not** reach the BYOVD verdict or `severity`; the
`blocklist` is the same with or without them.

| `type` | Pass | Rests on | `address` |
|---|---|---|---|
| `memory_primitive` | imports | an import name; `ZwMapViewOfSection` only together with the string `\Device\PhysicalMemory` | the IAT slot, or the string for `ZwMapViewOfSection` |
| `process_primitive` | imports | an import name | the IAT slot |
| `model_primitive` | imports | an import name | the IAT slot |
| `permissive_device` | imports | an SDDL string in the image whose allow ACE grants any local user access - Everyone (`WD`, `S-1-1-0`), Users (`BU`, `S-1-5-32-545`), Authenticated Users (`AU`, `S-1-5-11`) or Interactive (`IU`, `S-1-5-4`), named in `evidence.trustee`: `high` for a write or full grant, `medium` for a read grant (enough to open the device for every IOCTL whose access is `FILE_ANY_ACCESS` or `FILE_READ_ACCESS`); or `IoCreateDevice` imported with no SDDL string, `medium` and `needs_corroboration` | the string, or the IAT slot of `IoCreateDevice` |
| `no_access_check` | imports | a primitive imported and none of the access checks (`SeAccessCheck`, `SeSinglePrivilegeCheck`, `SePrivilegeCheck`, `SeTokenIsAdmin`, `IoIsSystemThread`) - always `needs_corroboration` | the IAT slot of the first primitive |
| `driver_entry` | code | the entry point, followed once through a tail `jmp`; the `MajorFunction` stores in it | the function `DriverEntry` |
| `ioctl_dispatch` | code | the store into `MajorFunction[IRP_MJ_DEVICE_CONTROL]` | the handler |
| `ioctl_code` | code | the constants the handler compares with the request's control code, decoded as a `CTL_CODE`: the register is traced from the IRP (`rdx` / `x1`) through `CurrentStackLocation` (`+0xB8`) to `Parameters.DeviceIoControl.IoControlCode` (`+0x18`), and a `sub` chain starts only on that register. A function the handler calls is read where it is handed the code (or the IRP) in an argument register, and its codes are `needs_corroboration`. Only in the handler, never a byte scan of the image | the comparing instruction |

`ioctl_code` keys its severity on the decoded method and access of the code:
`high` for `METHOD_NEITHER` with `FILE_ANY_ACCESS`, `medium` for `METHOD_NEITHER`
alone, `low` otherwise. The evidence carries the decoded fields (`code`,
`device_type`, `function`, `method`, `access`). A constant compared with any
other register - an NTSTATUS a callee returned looks like a `CTL_CODE` - is not
a finding; how many there were is a line in `limits`.

**A pass is bounded**, because the bytes are a file off a machine under
analysis: one finding per distinct SDDL text, however often the image holds it,
with at most 16 further addresses in `evidence.also_at` and their number in
`evidence.also_count` (the same for `\Device\PhysicalMemory`); at most 4 limit
lines of one kind, then one *… and N more <kind>*; and at most 256 findings per
pass, the loudest first, with a line in `limits` saying how many were left out.

**`IoCreateDeviceSecure` is never in an import table**: it comes from
`wdmsec.lib` and is linked statically, so a device made securely imports
`IoCreateDevice` as well. That is why `permissive_device` rests on the SDDL
string (which `wdmsec` needs in the image) and why `IoCreateDevice` without
one is a lead, not a verdict.

### The limits, as the passes say them

Each is a sentence in `static.<pass>.limits`, and the ones with a variable part
are templates:

- Imports: *Only the import table and the strings in the image's sections were
  read; no code was decoded, so what a driver does with an import, and for whom,
  is not shown.* Added where it holds: *N import(s) are by ordinal and carry no
  name, so they are not matched against any list.* / *The delay-load import
  directory is not empty and was not read, so a function imported that way is not
  matched against any list.* / *Import names are matched without regard to the
  module they are imported from, so a listed name that another module exports
  counts as the kernel's.* / *`MmGetSystemRoutineAddress` is imported: the
  driver can look up kernel routines by name at run time, so its import table is
  not the whole list of what it calls* (and where a primitive is imported and no
  access check is, that the absence of an access check proves nothing and
  `no_access_check` is not reported; the same for `FltGetRoutineAddress`). A
  string with no address (outside every section), an import whose IAT slot lies
  outside the image (named; an access check imported that way still counts as
  imported), an SDDL string longer than 1024 characters and one that holds a deny
  ACE for any local user each have a sentence of their own.
- Code: *KMDF: the framework dispatches; EvtIoDeviceControl is registered through
  WdfIoQueueCreate and is not followed*; *minifilter: the callbacks are in the
  FLT_REGISTRATION and are not followed*; *DriverEntry stores no MajorFunction
  entry this pass recognises; a loop or a helper may fill the table*;
  *DriverEntry stores no IRP_MJ_DEVICE_CONTROL entry this pass recognises; a loop
  or a helper may fill it*; *the handler compares no constant this pass reads as
  an IOCTL code; a jump table is not read*; *the handler's control code was not
  traced: no load of Parameters.DeviceIoControl.IoControlCode … was read, so no
  constant it compares is read as an IOCTL code*; *N constant(s) the handler
  compares have the shape of a CTL_CODE but are not compared with the traced
  control code …*; *the handler calls N functions directly; the first 8 are
  read*; and for any other architecture, *no
  MajorFunction pattern for `<arch>` in this release; driver_entry is the entry
  point only*. A rizin command that gave no answer, or one in a shape the pass
  does not read, is a line that names the command.

### The signature facts

A signature is not a finding (the certificate table lies outside every section,
so it has no address). What is read from it extends `signature`:

| Key | What it holds |
|---|---|
| `certificates` | one per certificate in the table: `role` (`signer`, `chain` or `timestamp`), `subject`, `issuer`, `not_before`, `not_after` (ISO-8601 UTC) and `hash_algorithm` the certificate itself was signed with |
| `valid_at_signing` | the signer's validity window holds `signed_at`; `null` without a `signed_at` |
| `expired_now` | the signer's `not_after` is past; `null` without a signer |
| `sha1_only` | every certificate of the outer signature was signed with SHA-1; `null` without certificates, and `null` where the outer SignerInfo carries unsigned attributes (a nested signature or a timestamp may hold a SHA-256 signature, and neither is read) or the SignerInfos could not be walked |
| `revocation` | always `not_checked`: a file does not say whether a certificate was revoked, and nothing here asks |
| `facts_detail` | why a fact is missing, `null` where none is |
| `facts_scope` | what the facts rest on, always: the certificates were read from the file's bytes and not verified (any file can carry any certificate); only the certificate set of the outer SignedData was read; nested signatures (`1.3.6.1.4.1.311.2.4.1`) and RFC 3161 timestamp tokens were not. It adds that the PKCS#7 was read through cryptography's BER fallback where it was |

These are facts about the bytes of the file. Whether Windows accepts the
signature is `status`, from the verifier, and is a different statement.

## POST `/api/drivers/analyze`

The code pass of one driver. Body `{"sha256": <hex>}` for a stored record, or
`{"path": <file>}` for a file inside the readable folders. It answers
`{"ok": true, "driver": record, "row": row}`.

The record's bytes are read again from the first of its paths that still has
them (through the inventory's path guard), and rizin opens a **copy** in the
rizin upload folder, named `<sha256[:16]>_<stem>.sys`, whose hash is held
against the record's. The original is never opened by rizin and the readable
folders are not widened for it. The pass uses a rizin manager of its own with
one session (`max_sessions=1`) that it always closes: it never touches the
sessions of the RIZIN tab, which a second "tab" of the same file would move.

- **A `path` whose bytes already have a record** uses that record as it is: its
  sources and its loaded image stay. Only bytes with none become a record of
  their own, with `source: "uploaded"`, and only when they are a PE the pass can
  read (`422`, and no record, otherwise).
- **Where the result lives.** The code pass is stored apart from the record, as
  `drvcode_<sha256>` with its own `analyzed_at`, `posture` and `level`, and is
  joined into every read of the record (`static.code` and `flags` of
  `/api/drivers`, `/api/drivers/<sha256>` and the inventory). A later inventory
  of the same bytes therefore keeps it, a changed file (another SHA-256) inherits
  nothing, and a failed pass never replaces one that is done. Its medium and
  high findings go to LOGS one by one (`finding=ioctl_code`), its low ones as one
  `finding=static_findings`; a pass that found what the stored one found is not
  logged again.
- **One at a time.** `409 {"busy": true, "sha256": <the one that runs>}`.

| Status | Body | When |
|---|---|---|
| `200` | `{ok, driver, row}` | the pass ended and is stored |
| `400` | `{error}` | the body is neither `{"sha256"}` nor `{"path"}`, or the digest is no 64 hexadecimal characters |
| `403` | `{error}` | `path` is outside the readable folders |
| `404` | `{error}` | no record for that digest, or the `path` could not be read |
| `413` | `{error, limit}` | the `path` is larger than the 64 MiB a driver is read up to (`limit`, in bytes) |
| `409` | `{busy: true, sha256}` | another pass is running |
| `409` | `{error}` | no path of the record has those bytes any more ("changed or is gone"), or the copy changed before rizin opened it |
| `422` | `{error}` | a `path` that is no PE the pass can read (whatever pefile raised over it, named) |
| `501` | `{error}` | for a stored record, off Windows: its bytes cannot be read again |
| `500` | `{error}` | a file could not be read or written (an `OSError`), or the pass failed with an unexpected exception (`the code pass failed: <type>: <message>`) |
| `502` | `{error}` | rizin's analysis failed, did not end within its limit plus 30 s, or rizin gave up (`RizinTimeout`, `RizinDied`, `RizinTooLarge`, `RizinBusy`, `SessionEnded`, named) |
| `503` | `{error, path}` | rizin is not installed, at `path` |
| `504` | `{running: true}` | the request gave up after 300 s: the pass goes on and is still stored |

How the last pass ended, after a `504` too, is the `analysis` of
`GET /api/drivers`.

## POST `/api/drivers/<sha256>/rizin-copy`

`{"path"}`: a copy of the driver in the rizin upload folder for the RIZIN tab to
open, made the way `analyze` makes its own, with the copy held against the
record's SHA-256. A copy that is there and matches is answered as it is, and one
that is gone (the folder is pruned) is made again, so nobody owns it.

| Status | Body | When |
|---|---|---|
| `200` | `{path}` | the copy is there and matches the record's SHA-256 |
| `400`, `404` | `{error}` | as `GET /api/drivers/<sha256>` |
| `409` | `{error}` | no path of the record still has its bytes |
| `500` | `{error}` | an `OSError` reading the record's bytes or writing the copy |
| `501` | `{error}` | off Windows, where the bytes cannot be read again |

## POST `/api/drivers/inventory`

Builds everything anew — find, read, hash, identify, verify, match — and
answers the records of that run together with the counters, the `catalog`,
`policy` and `posture` it was read against, `analyzed_at`, `took`, the per-source
report, what the signature batch answered (`signatures`), and `scan_id`: the one
entry this run has in the scan history. One entry per run, never one per record,
and its verdict there is `analyzed`, because inspecting the drivers of a box is
not a verdict about a file.

The run has a thread of its own. `409` while one is going on, `501` where this
is not Windows, and `504` after 240 s — **the run then carries on and stores
what it built**, because the next one would take just as long. The thread itself
has a deadline of 900 s, checked cooperatively before every phase and every file
it reads and builds: a run past it is `failed` at its next check, with `detail`
"the run was past its deadline of 900 s at its next check, in phase <phase> after
<done> of <total>", and the box is free for the next run. A single read that never
returns is not interrupted, and a run that has reached `store` stores everything
it built. The `504` and the
`500` carry the `run` object as `GET /api/drivers` does, and the thread keeps it
up to date afterwards.

## GET `/api/drivers/catalog`

`{"catalog": ..., "policy": ..., "directory": "C:\\tools\\loldrivers"}`. Each
of the two is `ok`, `missing` or `unreadable` with the reason in `detail` —
states of a file, never an artifact of nothing: a broken download that read as
an empty catalog would leave every driver `unknown` and look like an answer.

| `catalog` | What it holds |
|---|---|
| `state`, `detail` | `ok`, `missing`, `unreadable` |
| `path`, `source` | The file, and that it is the `loldrivers` catalog |
| `entries`, `skipped` | How many entries were read, and how many the file carried that could not be used |
| `fetched_at` | The file's own mtime: when this copy arrived. The catalog cannot know when it was downloaded |

| `policy` | What it holds |
|---|---|
| `state`, `detail` | as above |
| `path`, `version` | The policy XML, and the version it names |
| `rules`, `counts` | How many deny rules, and how many of each kind (`hash`, `signer`, `filename`); only kinds that are there are counted. Every rule the policy carries is counted, the ones no verdict can be held against included (`uncompared` above) — the policy does carry them |
| `note` | Set for a policy that denies nothing: *this policy denies nothing: it carries no deny rule and no denied signer*. An empty policy is not a clean machine |

## What is not here

There is no route that loads a driver or unloads one. The posture is switched
by `scripts/set-workbench-mode.ps1` in the guest and `make workbench-prep` on
the host ([Drivers](drivers.md#switching-to-the-workbench-posture)); the one
route that changes it, `POST /api/posture/mode`, runs that script for the button
of the DASHBOARD after its warning was accepted, is locked while a detonation
runs, and is refused to the MCP server. Secure Boot and the TPM stay the host's
step. Loading a driver and the effect diff of a load come with
plan C2. The kernel debugger has read-only routes of its own, under
[Kernel debugger](api.md#kernel-debugger), and no MCP tool.

The MCP server exposes no inventory run and nothing that acts on the box:
`tdc_drivers_list`, `tdc_driver_report` and `tdc_posture` read,
`tdc_driver_analyze` reads the code of one stored driver (it takes a digest and
never a path) and keeps only its own result, and `tdc_submit_file` detonates a
sample, which in the workbench posture it does only with
`acknowledge_posture=True` ([MCP Server](api.md#mcp-server)). An agent does not
put code in a kernel.

**Next:** [Development](development.md)
