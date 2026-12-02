# Final fix wave — `feature/driver-workbench`

One pass over the two Criticals, the three Importants and the five Minors of the
adversarial whole-branch review. Everything below is done; nothing was deferred.

The live artifact was reachable, so both Criticals and Important 1 were measured
against `DriverPolicy_Enforced.xml` 10.0.29545.0 (`https://aka.ms/VulnerableDriverBlockList`,
parsed with this repo's own `driver_policy`), before and after.

| What was measured | Before | After |
|---|---|---|
| `<Deny>` rules read / counted | 1713 (1702 hash, 11 filename) | unchanged — the policy carries them |
| hash values a driver may be held against | every one, the 50 unreferenced included | 1610 (the 50 `ID_DENY_IOBITUNLOCKER_*` are out) |
| `filenames()` | 11 | 8; the 3 version-scoped in `narrowed_filenames` |
| denied signers | from every signing scenario | from the driver scenario (131) only — 19 outright + 56 narrowed roots, i.e. unchanged on this list |
| `ID_DENY_IOBITUNLOCKER_3`'s hash | `blocked` / `low` | `allowed` / `high` (BYOVD), `uncompared: ["unenforced"]` |
| a current `klmd.sys` | `blocked` by `ID_DENY_KLMD` | not blocked, `uncompared: [… "filename_narrowed" …]` |
| `ID_DENY_GDRV` (unscoped, referenced) | `blocked` | `blocked` — unchanged, as it must be |
| a file that brought every digest and every TBS candidate | `complete: False` | `complete: True` |
| a hash rule that matched, every value given | `complete: False` | `complete: True` |

---

## Critical 1 — a `<Deny>` no signing scenario references became a rule

`webui/driver_policy.py`

* `DenyRule` carries `enforced: bool = True`. `_file_rules` sets it from
  `_referenced(root)`: the `RuleID` set the **driver** signing scenarios
  reference by `<FileRuleRef>`. A policy with no `<FileRuleRef>` **anywhere**
  returns `None` from `_referenced` and every rule counts as enforced — which is
  what keeps the scenario-less fixtures (and hand-written policies) valid.
* New `comparable(rule)` — `rule.enforced and not rule.narrowed` — is the one
  definition of "a driver may be held against this rule", used by `digests()`,
  `filenames()`, `signers()` and by `driver_catalog._rule_id`.
* `unenforced_rules(policy)` is published the way `narrowed_signers()` is. It
  returns the `DenyRule`s and not their values, because the kinds differ and what
  a reader needs in order to look one up is the id.
* The false sentence is gone from the module docstring; the bullet now states
  what is checked, with the measured figures.

**Deviation from the brief, deliberate and in the same direction:** the brief said
to collect the `FileRuleRef` set of "the signing scenarios"; I scoped it to the
*driver* scenarios (`Value="131"`, plus a scenario that names no `Value` at all),
the same scope the brief asked for on the signer side. A `<Deny>` referenced only
from the user-mode scenario (12) does not stop a driver from loading, so counting
it as enforced would have been a second false-`blocked` path of exactly the shape
of Critical 1 — and the alternative would have been another waiver sentence in the
docstring. On the live list the two readings are identical (its only non-131
`FileRuleRef` is an `<Allow>`). `tests/test_driver_policy.py::test_a_file_rule_only_the_user_mode_scenario_references_is_not_enforced_for_a_driver`
pins it.

**The deferred finding in the same lines:** `_signer_rules` now reads
`<DeniedSigner>` from the driver scenarios only. A scenario that does not name a
`Value` counts as the driver one ("it did not say" is not "user mode"), and a
policy with no `<SigningScenario>` at all is read as before — otherwise a
hand-written fixture's rules would be lost rather than scoped. Measured: all 217
denied signers of the live list sit in scenario 131, so this is latent there.

Pinned by: `test_a_deny_rule_no_signing_scenario_references_is_no_rule_to_be_blocked_by`,
`test_a_policy_that_references_nothing_at_all_has_every_rule_enforced`,
`test_a_signer_the_user_mode_scenario_denies_is_no_rule_about_a_driver`
(`tests/test_driver_policy.py`);
`test_a_rule_no_signing_scenario_enforces_blocks_nothing_and_is_named`
(`tests/test_driver_catalog.py`);
`test_a_deny_rule_no_signing_scenario_references_does_not_block_a_driver`
(`tests/test_drivers_api.py`, end to end through the route, asserting
`severity: high` and that the rule is still counted in the policy).

## Critical 2 — a `FileName` rule matched the on-disk base name and ignored its version window

`webui/driver_policy.py`

* `_version_scoped(element)` reads `MinimumFileVersion` / `MaximumFileVersion`.
  An absent attribute is the open end of the window; a bound that is **not** a
  version counts as a bound ("this may not apply" is the honest reading). A rule
  with a window becomes `narrowed=True` — the shape the branch already had — so
  `filenames()` leaves it out, `counts` keeps it, and `narrowed_filenames()`
  publishes it.
* The docstring no longer names `MinimumFileVersion` as the bound, and states
  that a file-name match here is against the path's base name while Code
  Integrity matches the file's own version-resource attribute. Same statement in
  `driver_catalog`'s limits, in `docs/drivers.md` ("What the answer rests on…" and
  Limitations) and in `docs/api-drivers.md`, with `FileName="安全专用"` as the
  evidence that these values are attributes and not path names.

Pinned by: `test_a_file_name_rule_scoped_to_a_version_window_is_not_compared_by_the_name`
(`tests/test_driver_policy.py`, covering a `Maximum` bound, a `Minimum` bound, an
unreadable bound, an unscoped window and no window at all);
`test_a_file_name_rule_scoped_to_a_version_window_blocks_nothing_and_is_named`
(`tests/test_driver_catalog.py`); and the same end to end in
`tests/test_drivers_api.py`, which also asserts that an **unscoped** rule of the
same name still blocks.

## Important 1 — `complete` carried no information; `uncompared` is the new field

`webui/driver_catalog.py`

* The `signer_narrowed` pseudo-comparison is gone from `comparisons`.
* `blocklist_state` returns one more key: `uncompared: list[str]`, from
  `_uncompared(policy)` — `signer_narrowed`, `filename_narrowed`, `unenforced`,
  in that order, each present only where the policy carries such a rule. It is a
  statement about the policy and is therefore the same on every record of a run;
  `complete` is back to being about this file.
* The surfaces read `uncompared` where they leant on `complete`:
  * `app.js` — `DRIVER_UNCOMPARED_WORDS`, `driverUncomparedWords()`, and a
    paragraph plus list of its own in the FINDINGS panel. The row keeps the `*`
    and "the comparison is not complete" for `complete` **only**: a mark earned
    by a policy-wide gap would sit on all ~450 rows.
  * `mcp/server.py` — `_DRIVER_UNCOMPARED_WORDS` and a "Not compared, whatever
    this file brought …" line of its own in `tdc_driver_report`.
  * `docs/api-drivers.md` — `complete` and `uncompared` as two rows of the
    verdict table, with a table of the three keys; `docs/drivers.md` — the
    section is now "What the answer rests on, and what it could not reach", split
    into "about this file" and "about the policy"; `README.md` and the in-app help
    guide the same.
* The aggregate-counter concern is covered by this, as the ruling said: with the
  constant caveat gone, `allowed: n` beside a per-record `complete` again means
  something. `docs/api-drivers.md` says `allowed: n` is only readable with the
  `uncompared` of those records beside it.

Pinned by: `test_a_fully_compared_file_is_complete_even_where_the_policy_has_blind_spots`
(`tests/test_driver_catalog.py` — all three gaps at once, pinning the order of
`uncompared`, `complete: True` for a file that brought everything, and
`complete: False` as soon as a value is missing);
`test_what_the_policy_could_not_be_asked_is_said_apart_from_what_this_file_could_not`
(`tests/test_drivers_ui.py` — both paragraphs, and that the row is marked for the
file's gap only).

## Important 2 — a signature nobody could ask about rendered as an unsigned driver

* `webui/static/js/app.js`: `driverSignerWord(record)` — one definition for the
  row and the dossier. `signature.detail` set, or a status of `unknown` (or none),
  prints **"not asked"**; `NotSigned` prints "no signer". The tooltip says which of
  the two it is, and only of the one it is.
* `webui/app.py`: `_driver_verifier` now returns `(verify, report)` with
  `{"state", "asked", "answered", "detail"}` — `ok`, `partial` or `failed`, the
  batch's own `missing` reason where something is absent. It goes into
  `_DRIVER_RUN_FIELDS` as `signatures` (so it survives a 504 like `sources`), into
  the route's answer and into the history entry. `driversRunSignaturesHtml` draws
  it as the fourth source of the run line; a run that has not got there yet has no
  key and claims nothing.
* `mcp/server.py`: `_driver_signer_word` for the list line, and the batch in
  `_driver_source_report`.

Pinned by: `test_a_signature_batch_that_answered_for_nothing_is_a_named_state_of_the_run`
(`tests/test_drivers_api.py`, all three states),
`test_a_signature_nobody_could_ask_about_is_not_a_driver_without_one`
(`tests/test_drivers_ui.py`, row and dossier),
`test_tdc_driver_report_tells_a_signature_nobody_asked_about_from_an_unsigned_file`
(`tests/test_mcp.py`), and the extended run-line test in `tests/test_drivers_ui.py`.

## Important 3 — `_rule_id` could cite a rule that was excluded

`driver_catalog._rule_id` now requires `driver_policy.comparable(rule)`, which
covers all three exclusions at once (narrowed signer, version-scoped file name,
unenforced). Pinned by
`test_a_cited_rule_id_is_always_a_rule_that_took_part_in_the_comparison`
(one root denied both narrowed and outright, the narrowed `<Signer>` standing
first) and by the two Critical tests, which assert the rule that *was* compared
names itself.

## Minors

1. `webui/driver_record.py` — `from collections.abc import Callable, Mapping`.
   Pinned by `test_every_annotation_of_this_module_names_something`, which calls
   `typing.get_type_hints` on every function of the module.
2. `_severity` — `if record["catalog"] and state == "allowed"`. Pinned by
   `test_the_byovd_severity_asks_the_record_s_own_catalog_entry`.
3. `api_drivers_inventory` — the pre-thread release is in a `finally`, so only a
   started thread owns it. Pinned by
   `test_a_reader_that_raises_anything_else_still_frees_the_box_for_the_next_run`
   (a `RuntimeError` from the reader, then a run that goes through).
4. `_driver_local(path)` / `_driver_openable(path)` in `webui/app.py`: a path is
   opened only where it matches `[A-Za-z]:\\` with no control character in it.
   `_DriverSources.read_file`/`stat` go through the guard, so a refused path is a
   row with `state: unreadable` and the reason, and the path stays in the record —
   a driver service pointing at a share is still a finding. The same predicate
   filters the lines `_driver_verify_batch` writes for PowerShell
   (`_driver_verify_paths`), which is where the newline injection landed. Pinned
   by `test_a_path_that_is_no_file_on_a_drive_of_this_box_is_never_opened`
   (`\??\UNC\…`, a bare UNC path, `\\.\PhysicalDrive0`, a path with a newline —
   each asserting the state, the reason, and that the fake machine recorded no
   read) and `test_the_path_guard_is_the_one_the_signature_batch_uses`.
   `docs/drivers.md` and `docs/api-drivers.md` state it.
5. The "no policy" wording: `policy_source: null` is also a policy that denies
   nothing, so the word is now **"no deny rule"** and the sentence names both
   causes — in `app.js` (`driverUnknownCause`), `driver_record._verdict`,
   `mcp/server.py` (`_driver_word`, `_driver_said`), the help guide, `README.md`,
   `docs/drivers.md`, `docs/api-drivers.md` and `docs/api.md`.

---

## Tests that had to be corrected, and why each was wrong

* `tests/samples/drivers/policy_small.xml` — its file-name rule carried
  `MinimumFileVersion="65535.65535.65535.65535"`, which is no shape Microsoft
  writes (the plan asks this fixture to follow the published schema) and which
  reads as a rule bounded at the wrong end. Corrected to the published shape
  (`MinimumFileVersion="0.0.0.0" MaximumFileVersion="65535.65535.65535.65535"`),
  with a comment saying why, so the fixture is an *unscoped* rule and the scoped
  case lives in the tests that are about the version window. Four tests depended
  on it.
* `test_driver_catalog.py::test_a_narrowed_signer_rule_is_compared_with_nothing_and_says_so`
  asserted `complete is False` for a file that had brought every value a compared
  rule kind wanted. That is the behaviour Important 1 names: it now asserts
  `complete is True` with `uncompared == ["signer_narrowed"]`, and the docstring
  says which ruling corrected which.
* `test_drivers_api.py::test_a_driver_under_a_narrowed_signer_rule_is_not_blocked`
  — the same assertion, end to end; same correction, same reason in the docstring.
* `test_driver_record.py::test_an_unknown_blocklist_state_is_never_written_as_allowed`,
  `test_drivers_api.py::test_the_blocklist_dict_reaches_the_api_verbatim` and
  `::test_a_signer_deny_rule_now_blocks_a_signed_driver` compare the whole verdict
  dict: `"uncompared": []` added. `test_drivers_ui.py` and `test_mcp.py` row
  fixtures the same.
* `test_drivers_ui.py::test_the_three_causes_of_unknown_are_told_apart` asserted
  `"policy" in word`. The word is now "no deny rule"; it asserts `"deny rule" in
  word` and that the text names both causes. `test_mcp.py::test_tdc_drivers_list_…`
  asserted `"no policy" in out` and now asserts the new word, with the reason in
  a comment.
* `test_drivers_ui.py::test_the_assets_moved_on` — `app.js?v=` bumped to 181.
* `test_drivers_ui.py` `BLOCK_CONSTS` / `HELPERS` — the block's new constant and
  its three new helpers (the coverage test asserts the lists cover the block).

No test was weakened: every corrected assertion is a stronger or an equal
statement about the new truth, and each carries the reason in its docstring or in
a comment beside it.

## Test command

`.venv/bin/python -m pytest -q --timeout=25 --timeout-method=thread` →
**1 failed, 8555 passed, 2 skipped** in 18:51. The one failure is the expected
unrelated `tests/test_firewall_api.py::test_a_way_out_that_will_not_close_is_retried_recorded_and_shown`
(the venv's `sys._base_executable`). `tests/test_rizin.py` passed this run.
`node --check webui/static/js/app.js` → OK.

## What I did not do, and concerns

* **Left as follow-ups, per the brief:** the unused `friendly_name`, the
  `source: "p7b"` contract comment, the page-hash count in the CATALOG panel, the
  `_ResultStore` cap of 600, the three copies of the unknown-cause ladder, the
  `drivers` log source staying `ok` when the Sysmon reader fails.
* **`uncompared` is per-policy but lives in every record.** That is the ruling
  ("about the policy"), and a record has to be self-contained the way its
  `posture` is — but it does mean ~450 copies of the same three strings per run in
  the store, and a reader of two records cannot tell from them alone whether the
  policy changed between the runs. The CATALOG panel would be the place for a
  per-policy copy; it reads `/api/drivers/catalog`, which has no verdict in it, so
  that is a change of that route's shape and not of this wave.
* **The version window is only ever a reason not to compare.** Winning those
  three rules back needs the image's version resource (`FileVersion`,
  `OriginalFilename`), which nothing in this release reads;
  `docs/drivers.md` says so under Limitations.
* **`_driver_local` refuses a path on a mapped network drive too** (`Z:\x.sys`
  passes the regex but the open then goes to the share). The regex cannot see
  that, and `os.stat` on a letter is what the three system sources have always
  done; refusing drive letters wholesale would refuse every real driver. Named
  here rather than guessed at.
* **The signature batch's `asked`/`answered` are counted in
  `_driver_verifier`, not inside the batch**, so a monkeypatched batch that
  answers for a path the guard would drop is counted as unanswered. Only tests do
  that; a run never hands a non-local path to the verifier, because such a row is
  already `unreadable`.

---

# Addendum — the version-bound fix (the scoped re-review's one mandatory item)

`_version_scoped` read `MinimumFileVersion` as the low end of the range whatever
else the rule carried, which **inverts both single-bound cases**. Microsoft
documents the semantics per shape (*Understand App Control for Business policy
rules and file rules*, the note under the file rule levels, fetched 2026-12-02):
a lone `MinimumFileVersion` on a `<Deny>` blocks a version **less than or equal**
to it, and a lone `MaximumFileVersion` blocks **greater than or equal**.

## The semantics implemented (`webui/driver_policy.py`, `_version_range`)

| The rule carries | What a `<Deny>` blocks | The range read | Every version? |
|---|---|---|---|
| both bounds | `Min <= v <= Max` | `(Min, Max)` | only where `0.0.0.0` .. `65535.65535.65535.65535` |
| `MinimumFileVersion` alone | `v <= Min` — the minimum is the **upper** end | `(floor, Min)` | only where `Min == 65535.65535.65535.65535` |
| `MaximumFileVersion` alone | `v >= Max` — the maximum is the **lower** end | `(Max, ceiling)` | only where `Max == 0.0.0.0` |
| neither | every version | `(floor, ceiling)` | yes |
| a bound that is no version | nothing readable | `None` | no — "this may not apply" |

`_version_scoped(element)` is now one line over it: `_version_range(element) !=
(floor, ceiling)`. `_file_version` lost its `default` parameter — presence is the
caller's question now, not the parser's.

## The five bound shapes, both directions, and what each answers

| The rule | Denies | `filenames()` / verdict | `uncompared` |
|---|---|---|---|
| `Min=0.0.0.0 Max=65535…` | every version | compared → `blocked` | `[]` |
| `Min=0.0.0.0 Max=2.13.0.10` | up to 2.13.0.10 | not compared → `allowed` | `["filename_narrowed"]` |
| `Min=2.0.0.0 Max=65535…` | from 2.0.0.0 up | not compared → `allowed` | `["filename_narrowed"]` |
| **`Min=65535…` alone** | **every version** | compared → `blocked` | `[]` |
| **`Min=0.0.0.0` alone** | **nothing (`v <= 0.0.0.0`)** | not compared → `allowed` | `["filename_narrowed"]` |
| `Min=2.13.0.10` alone | up to 2.13.0.10 | not compared → `allowed` | `["filename_narrowed"]` |
| **`Max=0.0.0.0` alone** | **every version** | compared → `blocked` | `[]` |
| **`Max=65535…` alone** | **that one version** | not compared → `allowed` | `["filename_narrowed"]` |
| `Max=2.13.0.10` alone | 2.13.0.10 and up | not compared → `allowed` | `["filename_narrowed"]` |
| neither bound | every version | compared → `blocked` | `[]` |
| a bound that is no version | unreadable | not compared → `allowed` | `["filename_narrowed"]` |

The four rows in bold are the ones the old code got wrong, and they are two
errors and not one: `Min=65535…` and `Max=0.0.0.0` were read as scoped and now
block (the **false `allowed`** — Microsoft's own "deny every version" idiom), and
`Min=0.0.0.0` and `Max=65535…` were read as unbounded and now do not (the **false
`blocked`** with the rule cited and `uncompared: []`).

## Measured against the live artifact — unchanged, as it had to be

`https://aka.ms/VulnerableDriverBlockList` (a ZIP, not a CAB), parsed with this
repo's own `driver_policy`, before **and** after the change, both the current and
the legacy XML of `DriverPolicy_Enforced` 10.0.29545.0:

| | Before | After |
|---|---|---|
| `counts` | `{hash: 1702, filename: 11, signer: 217}` | identical |
| `filenames()` | 8 of 11 | **8 of 11**, the same eight |
| `narrowed_filenames()` | `amp.sys`, `klmd.sys`, `kprocesshacker.sys` | identical |
| `signers()` / `narrowed_signers()` / `unenforced_rules()` | 19 / 56 / 50 | identical |
| `_uncompared()` | `[signer_narrowed, filename_narrowed, unenforced]` | identical |

Why: all 11 live file-name rules spell **both** bounds (`0.0.0.0` .. a maximum)
and none of the 1702 hash rules carries a bound at all — measured directly, both
formats. So the artifact this branch ships is untouched and the fix is about the
shapes a merged, older or hand-written policy brings.

That the single-bound shape is Microsoft's own was measured too, not assumed:
the recommended user-mode block rules as the Surface reference policy carries
them (`UserBlockRules.xml`) have **37 of their 661 `<Deny>` rules** written
`MinimumFileVersion="65535.65535.65535.65535"` with no maximum, plus 4 more
`Minimum`-only rules with real values. The *currently published* recommended
block rules page writes `0.0.0.0` .. `65535.65535.65535.65535` instead — 0
single-bound rules of either kind — so the idiom is in Microsoft's reference
policies and in earlier revisions of that list rather than in today's page. The
fixture comment and the docs say exactly that and no more.

## The three items named with it

1. **`tests/samples/drivers/policy_small.xml`** — `ID_DENY_B` keeps the
   representative both-bounds shape, and a new `ID_DENY_C`
   (`FileName="EveryVersion.sys" MinimumFileVersion="65535.65535.65535.65535"`,
   referenced from scenario 131) restores the `Minimum`-only case the last wave
   deleted. The comment no longer claims the old shape is "no shape Microsoft
   writes": it says which shape each of the two is, what a lone minimum means on
   a `<Deny>`, that Microsoft writes it (with the measured 37 of 661), and that
   the fixture having no `Minimum`-only rule is how the inverted reading went in
   unnoticed. The fixture's rule count went 3 → 4, which
   `tests/test_driver_scripts.py` asserts in the `SOURCES.md` stamp.
2. **`webui/driver_policy.py` `_signer_rules`** — a `<Signer>` only the user-mode
   scenario denies is now carried with `enforced=False` instead of dropped: it is
   in `rules` and `counts`, out of `signers()`, named by `unenforced_rules()` and
   therefore in `uncompared` as `unenforced` — the same treatment the file-rule
   half already gave such a rule. `note` no longer says "this policy denies
   nothing: it carries no deny rule and no denied signer" about a policy that
   denies a signer. A policy with no `<SigningScenario>` at all is still read as
   before (every denied signer enforced), because nothing there says user mode.
   New helper `_denied_signers(sources)`.
3. **`webui/templates/index.html`** — the FINDINGS panel's `data-info` was "what
   the BYOVD answer rests on, what could not be compared, and the two blind
   spots"; it now reads "what of **this file** could not be compared, which kinds
   of rule **this policy** carries that nothing here can answer", the split the
   panel body already made. Pinned by a new markup test.

## The surfaces

* `docs/drivers.md` and `docs/api-drivers.md` each gained a table of the bound
  shapes with Microsoft's own wording and a link to the page, beside the
  `filename_narrowed` row; both say that the live driver list spells both bounds
  on all eleven rules and is therefore unaffected.
* Because a **signer** can now be unenforced, the `unenforced` wording that said
  "no signing scenario of the driver **references**" (file-rule language) became
  "the driver's own signing scenario does not carry: a file rule no scenario
  references, or a signer only the user-mode scenario denies" — in
  `webui/static/js/app.js` (`DRIVER_UNCOMPARED_WORDS`), `mcp/server.py`
  (`_DRIVER_UNCOMPARED_WORDS`), `docs/drivers.md` (the table row and the
  Limitations bullet), `docs/api-drivers.md` and the in-app help paragraph.
  `app.js?v=` 181 → 182, and the minimum in `test_the_assets_moved_on` with it.
* `driver_policy`'s module docstring, `comparable`, `filenames`,
  `narrowed_filenames`, `unenforced_rules`, `_file_rules` and the `DenyRule`
  field comment no longer describe a bound as an open-ended window, and
  `driver_catalog._uncompared` names both halves of `unenforced`.

## Tests added or corrected

Added:

* `test_driver_policy.py::test_which_versions_a_deny_rule_reaches_is_read_per_bound_shape`
  — 12 parametrized shapes (`VERSION_BOUND_SHAPES`, each with Microsoft's reading
  as its `why`), every one asserting **both** `filenames()` and
  `narrowed_filenames()`, so a shape cannot fall out of both at once. Both
  single-bound shapes appear at both ends of the range, which is what the
  inverted reading needs in order to fail.
* `test_driver_policy.py::test_the_fixture_keeps_a_minimum_only_rule_beside_the_published_shape`
  — the fixture's four rules and its two file-name rule ids, so the
  `Minimum`-only case cannot be removed again without a failure.
* `test_driver_policy.py::test_a_denied_signer_with_no_signing_scenario_at_all_is_enforced`.
* `test_driver_catalog.py::test_the_verdict_on_a_file_name_rule_follows_its_bound_shape`
  — 8 shapes through `blocklist_state`, each asserting the state, the cited
  `rule_id`, the `basis` and whether `uncompared` names the gap. A non-matching
  hash rule is in each policy so that `allowed` is "a comparison was made" and
  not the `unknown` of a policy with nothing comparable.
* `test_driver_catalog.py::test_a_signer_only_the_user_mode_scenario_denies_blocks_nothing_and_is_named`
  — the same signer in scenario 131 (`blocked`) and in 12 (`unknown`,
  `uncompared: ["unenforced"]`, `counts == {"signer": 1}`, `note is None`).
* `test_drivers_api.py` — the version-window route test gained the two
  `Minimum`-only rounds end to end: `65535.65535.65535.65535` alone →
  `blocked` by `ID_DENY_KLMD_MIN` with `uncompared: []`, `0.0.0.0` alone →
  `allowed` with `uncompared: ["filename_narrowed"]`.
* `test_drivers_ui.py::test_the_findings_panel_title_keeps_this_file_and_this_policy_apart`.

Corrected, with the reason in the test:

* `test_driver_policy.py::test_a_signer_the_user_mode_scenario_denies_is_no_rule_about_a_driver`
  → `…_is_carried_but_not_enforced`. It asserted `rules == ()`, `counts == {}`
  and a `note` — i.e. it pinned the dropped rule, and with it a `note` that said
  the policy denies nothing about a policy that denies a signer. It now asserts
  the carried-but-unenforced shape, and its docstring says which assertion was
  wrong and why.
* `test_driver_policy.py::test_filename_rules_are_lowercased` — two names now,
  the fixture's second file-name rule being comparable too.
* `test_driver_policy.py::test_a_file_name_rule_scoped_to_a_version_window_is_not_compared_by_the_name`
  — its `Minimum`-only case was named `fromhere.sys` with a comment reading the
  bound as "from 2.0.0.0 up". The verdict was right by accident (scoped either
  way); the name and the comment taught the inverted reading, so it is `upto.sys`
  with the documented reading beside it.
* `test_driver_scripts.py` — "3 deny rules" → "4 deny rules" (the fixture's new
  rule), with a comment naming the four.
* `test_mcp.py::test_tdc_driver_report_surfaces_the_blocklist_state` and
  `test_drivers_ui.py::test_what_the_policy_could_not_be_asked_is_said_apart_from_what_this_file_could_not`
  — the `unenforced` phrase they matched changed; both now assert **both** halves
  of the broader sentence rather than the one substring, which is a stronger
  statement than before.

No test was weakened: every corrected assertion pins more than it did.

## Test command

`.venv/bin/python -m pytest -q --timeout=25 --timeout-method=thread
tests/test_driver_policy.py tests/test_driver_catalog.py tests/test_driver_record.py
tests/test_drivers_api.py tests/test_drivers_ui.py tests/test_mcp.py tests/test_docs.py`
(plus `tests/test_driver_scripts.py`, which the fixture change reaches) → **332
passed** in 15s. `node --check webui/static/js/app.js` → OK.

The full suite (8582 collected) → **one failure**, the expected unrelated
`tests/test_firewall_api.py::test_a_way_out_that_will_not_close_is_retried_recorded_and_shown`
(the venv's `sys._base_executable`); `tests/test_rizin.py` passed this run.

**A third failure the first full run turned up, caused by this change and fixed:**
`tests/test_site.py::test_every_address_carries_every_word_of_its_markdown`. The
website is built from `docs/` at test time and that test compares the words of
the markdown with the words of the page — and `_markdown_words` reads markdown
**line by line**, so a link whose `[...]` text wraps across a newline is not
recognised as a link and its URL leaks into the expected words. Both of the new
`learn.microsoft.com` links wrapped that way. They are each on one line now,
which is how every other link in `docs/` is written. Worth knowing for the next
doc edit: in `docs/`, a link never wraps. `tests/test_site.py`,
`tests/test_wiki.py` and `tests/test_docs.py` → 157 passed.

## What I could not verify, and concerns

* **The single-bound semantics are Microsoft's prose, not an observed kernel
  behaviour.** Nothing here executes Code Integrity, so the three readings rest
  on the documentation page (quoted in `_version_range` and linked from both doc
  pages) and on HarmJ0y's CIP decoder, which writes the same rule in reverse
  ("if it's a deny rule and MaximumFileVersion is null, the version will be set
  to 65535.65535.65535.65535"). A box-level confirmation would need a signed
  test driver and an enforced policy per shape.
* **`65535.65535.65535.65535` as "no bound" is an assumption of Microsoft's own
  encoding**, not a special case in the XML: a rule with
  `MinimumFileVersion="65535.65535.65535.65534"` alone is read as scoped, which
  is literally right (it denies all but the top version) and practically a
  rule nobody writes.
* **A `Minimum`-only rule at the ceiling now produces a `blocked` where the
  pre-fix code said `unknown`/not-blocked.** That is the documented answer and
  the direction the doctrine prefers, but it is a *new* `blocked` path: if
  Microsoft's prose were wrong about the direction, this is the line that would
  have to move back. It is one function and one test table.
* **The user-mode denied signer is still latent on the live list** (all 217 sit
  in scenario 131), so item 2 is measured only against fixtures end to end; the
  live measurement shows it changes nothing there.
* `uncompared` is still ~450 copies of the same strings per run, and the CATALOG
  panel is still the place a per-policy copy belongs — unchanged from the wave
  above, and still not this commit's.
