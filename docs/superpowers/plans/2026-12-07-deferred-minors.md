# The deferred minors of the Kernel Workbench — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Close all 33 minor findings that the reviews of the EDR HUNTING plan (27) and the kernel-views plan (6) recorded as deferred, each with a test that keeps it closed.

**Architecture:** Every item gets its test first. Several items were fixed later without their ledger line being struck, so the test is the deliverable either way: where it fails, the code is fixed; where it passes, the item was already closed and the test now stops it from reopening. That is the whole point of writing the test before looking at the code — it tells the truth about which of the 33 are real.

**Tech Stack:** Python 3.12, Flask, pytest; vanilla JS tested through `node -e`; PowerShell checked by reading and by `pwsh` parsing.

**Spec:** `docs/superpowers/specs/2026-12-03-edr-hunting-design.md` and `docs/superpowers/specs/2026-12-04-kernel-views-design.md`. The findings themselves are in `.superpowers/sdd/2026-12-03-edr-hunting/progress.md` and `.superpowers/sdd/2026-12-04-kernel-views/progress.md`, each on its own `minor (deferred)` line.

## Global Constraints

- A verdict names what it rests on and never claims what it did not check.
- `expected` ≠ `unread`. An unchecked signature is `unread`, never `match`. `unprobed` ≠ "does not work". A `None` nobody read is not a `False`.
- No fourth finding vocabulary: `match`, `attested`, `mismatch`, `unsigned`, `invalid`, `unread` and nothing else.
- No button that does nothing, and no control offered where the answer cannot be given.
- Nothing writes to the kernel. Nothing changes the posture of the box by click. No MCP tool reaches load/unload/kd.
- Test command: `.venv/bin/python -m pytest -q --timeout=25 --timeout-method=thread --ignore=tests/test_rizin.py`. It passes with **no** deselects as of `23a33e2`.
- Asset versions in `webui/templates/index.html` move when a sheet or `app.js` changes; the minima are pinned in `tests/test_kernel_views_ui.py` and `tests/test_drivers_ui.py`.

## Review Focus

1. **A `None` that reads as a negative.** A service whose `dwCurrentState` is a value nobody mapped, an informational `NTSTATUS`, a part whose source errored: each must read as unread, not as "does not run" or "not there". Items 7, 9, 24 own this; their tests feed the unmapped value and assert the unread wording.
2. **A user-given path that cannot be read.** An unset `%VAR%`, a share, a device, a path that is not there: the refusal text has to name the actual reason, not the nearest one. Item 14 owns this.
3. **A store that is there but broken.** `GET` answers 404 with a reason; `DELETE` and `POST` on the same store must not answer 500. Item 23 owns this.
4. **Two readers of the same bytes disagreeing.** `app.py` and `scripts/fetch-symbols.py` each parse the CodeView record; the same kernel must give the same signature or the symbol state is a coin toss. Item KV-3 owns this.
5. **Two requests at once.** The one kd session, the cold signature batch, the store write: each has a path no test drives. Items 12, KV-1 own this.

---

### Task 1: The reading code's honesty edges

**Files:**
- Modify: `webui/edr_agents.py` (`find_parts`, `_summary`, `_clean_list`, the hooks match)
- Modify: `webui/edr_system.py` (the service state and the buffer retry)
- Test: `tests/test_edr_agents.py`, `tests/test_edr_system.py`

**Interfaces:**
- Consumes: nothing from later tasks.
- Produces: the part shape and the `summary` dict every later task reads; `edr_system.services()` rows with `service_state` possibly `None`.

**Items:** EDR-1 (valid-without-subject), EDR-5 (protection dict copied), EDR-7 (user path part `present` when the source errored), EDR-9 (unmapped `dwCurrentState` / informational `NTSTATUS`), EDR-10 (`_left_out` computed twice), EDR-24 (found service with state `None`), EDR-8 (buffer retry growth).

- [ ] **Step 1: Write the failing tests**

```python
def test_a_valid_signature_that_names_no_subject_is_unread_not_a_mismatch():
    out = edr_agents.signature_verdict({"status": "Valid", "publisher": None, "signer": None}, ["Microsoft"])
    assert out["state"] == "unread" and "None" not in out["detail"]

def test_the_summary_hands_out_a_copy_of_the_protection():
    dossier = ...  # one running process part with a protection
    summary = edr_agents.summary(parts)
    summary["protection"]["word"] = "changed"
    assert parts[0]["protection"]["word"] != "changed"

def test_a_part_whose_source_errored_is_unread_not_present():
    # the process source failed; a user-given path must not read as `present`
    assert part["state"] == "unread" and part["unread_reason"]

def test_a_service_state_nobody_mapped_is_unread_not_stopped():
    assert edr_system._service_word(9999) is None  # and the part reads unread, not "does not run"
```

- [ ] **Step 2: Run them and see which fail**

Run: `.venv/bin/python -m pytest tests/test_edr_agents.py tests/test_edr_system.py -q --timeout=25 --timeout-method=thread -k "unread or copy or mapped"`
Expected: each test either fails (the item is real) or passes (the item was already closed — record that in the ledger with the line it closes).

- [ ] **Step 3: Fix what failed**

The unread wording comes out of the one place that writes it. `_left_out` is computed once per branch and passed. The buffer retry uses `max(returned, 2 * len(buffer))`.

- [ ] **Step 4: Run the two files whole**

Run: `.venv/bin/python -m pytest tests/test_edr_agents.py tests/test_edr_system.py tests/test_edr_api.py -q --timeout=25 --timeout-method=thread`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git commit -m "fix(edr): a value nobody mapped reads unread, and the summary hands out a copy"
```

---

### Task 2: The definition gate and the two matching rules

**Files:**
- Modify: `webui/edr_agents.py` (`_clean_list`, `_pattern`, the hooks match)
- Test: `tests/test_edr_agents.py`

**Items:** EDR-2 (`?` and `[..]` are literal — verify only), EDR-3 (hooks matches the basename, the brief says `target_owner.lower()`), EDR-4 (no per-entry length cap).

- [ ] **Step 1: Write the failing tests**

```python
@pytest.mark.parametrize("pattern,name,hit", [("Wd?ilter.sys", "WdFilter.sys", False),
                                              ("Wd[Ff]ilter.sys", "WdFilter.sys", False),
                                              ("Wd*.sys", "WdFilter.sys", True)])
def test_only_a_star_is_a_wildcard_in_modules(pattern, name, hit): ...

def test_an_entry_longer_than_the_cap_is_refused():
    with pytest.raises(edr_agents.DefinitionError):
        edr_agents.validate({"name": "x", "modules": ["a" * (edr_agents.MAX_ENTRY + 1)]})

def test_a_deviation_whose_owner_is_a_full_path_still_matches_its_module():
    # the ruling of this task decides whether the basename match stays; the test pins whichever
```

- [ ] **Step 2: Run them**

Expected: the wildcard tests pass (EDR-2 was closed by Task 5's Ruling 16 — record it), the cap test fails.

- [ ] **Step 3: Add `MAX_ENTRY` and the per-entry check; rule on the hooks match and pin it**

`MAX_ENTRY` is a module constant beside `MAX_ITEMS`. The hooks ruling goes in the ledger with its cost.

- [ ] **Step 4: Run and commit**

```bash
git commit -m "fix(edr): an entry has a length, and the module match is only ever a star"
```

---

### Task 3: The store, the batch and the paths

**Files:**
- Modify: `webui/app.py` (the agent store write, the signature batch, the `/api/edr/agents` routes)
- Test: `tests/test_edr_api.py`

**Items:** EDR-11 (no `fsync`, mkstemp mode, `os.replace` on Windows), EDR-12 (no single-flight on cold batches), EDR-13 (`sources.*` ignores `skipped`), EDR-14 (unset `%VAR%` gets the share/device text), EDR-23 (`DELETE` on a broken store is 500), EDR-27 (the save docstring).

- [ ] **Step 1: Write the failing tests**

```python
def test_a_store_that_cannot_be_read_answers_404_on_every_method():
    # GET already does; DELETE and POST must not answer 500
    for method in ("get", "delete"):
        assert getattr(client, method)("/api/edr/agents/x").status_code != 500

def test_an_unset_variable_in_a_path_says_that_and_not_the_share_text():
    assert "is not set" in part["unread_reason"] and "share" not in part["unread_reason"]

def test_a_source_that_was_skipped_says_so_in_sources():
    assert out["sources"]["drivers"] and "skipped" in out["sources"]["drivers"]
```

- [ ] **Step 2: Run them, fix what failed**

The write gets `os.fsync` on the handle and `0o600` on the temp file, and a `PermissionError` from `os.replace` answers 409 with the reason rather than 500. The batch takes the one lock it already has. `sources.*` carries `skipped`.

- [ ] **Step 3: Run and commit**

```bash
git commit -m "fix(edr): a store that will not read says so on every method, and a path says its own reason"
```

---

### Task 4: The words

**Files:**
- Modify: `docs/edr-hunting.md`, `docs/api.md`, `webui/app.py` (the save docstring), `webui/static/js/app.js` (the row word)
- Test: `tests/test_docs.py`, `tests/test_edr_ui.py`

**Items:** EDR-16 (the row word for a list `match`), EDR-20 ("refused outright"), EDR-21 ("carries the definition" — the key is `agent`), EDR-22 (the signer table shows CN only), EDR-25 ("next to nothing" unmeasured), EDR-26 (`plan D/E` — verify only), plus the three folded into Task 6b by Ruling 20: the single-backslash `\Device\` path, "a device keeps its path", and the `UnknownError` sentence that guesses a cause.

- [ ] **Step 1: Write the failing tests**

```python
def test_the_page_does_not_say_secure_boot_refuses_both_outright():
    assert "refused outright" not in read("docs", "edr-hunting.md")

def test_the_page_names_the_key_the_answer_actually_carries():
    assert "carries the definition" not in page or "`agent`" in page

def test_the_signer_table_carries_the_organisation_that_was_measured():
    assert "O=Microsoft Corporation" in page
```

- [ ] **Step 2: Run, fix the wording, run again**

Each sentence is replaced with what was measured, not with a softer version of the same claim.

- [ ] **Step 3: Commit**

```bash
git commit -m "docs(edr): the sentences say what was measured"
```

---

### Task 5: The tab's own behaviour

**Files:**
- Modify: `webui/static/js/app.js`, `webui/static/css/style.css`
- Test: `tests/test_edr_ui.py`

**Items:** EDR-17 (a refresh of the same agent blanks BEHAVIOUR), EDR-18 (the sha256 link accepts uppercase while DRIVERS compares lowercase), EDR-19 (the eyebrow without `:has()` support).

- [ ] **Step 1: Write the failing tests**

```python
def test_a_refresh_of_the_same_agent_keeps_the_behaviour_it_has():
    # edrShowBehaviour(same pid) must not blank the panel to "Reading…"

def test_a_sha256_from_this_tab_reaches_drivers_in_the_case_drivers_compares():
    assert out === "abc...".toLowerCase()
```

- [ ] **Step 2: Run, fix, run**

The eyebrow gets a fallback that does not depend on `:has()`.

- [ ] **Step 3: Bump the asset versions and commit**

```bash
git commit -m "fix(edr): a refresh keeps what it has, and a hash travels in one case"
```

---

### Task 6: The kd session's unexercised paths

**Files:**
- Modify: `tests/fake_kd.py`, `tests/test_kd_session.py`, `webui/app.py` or `scripts/fetch-symbols.py` (the one CodeView reader), `webui/app.py` (`KD_EXE_DEFAULT`)
- Test: `tests/test_kd_session.py`, `tests/test_symbol_fetch.py`, `tests/test_kd_api.py`

**Items:** KV-1 (two concurrent commands: `KdBusy`, `GATE_WAIT`), KV-2 (a multi-line over-cap answer), KV-3 (two CodeView parsers), KV-4 (`KD_EXE_DEFAULT` hardcodes arm64), KV-5 (the weak `"g"` and `"1"` assertions).

- [ ] **Step 1: Write the failing tests**

```python
def test_a_second_command_while_one_runs_is_refused_and_the_first_still_answers():
    # fake_kd gains a mode that holds an answer open

def test_a_multi_line_answer_over_the_cap_ends_the_session_and_says_which():
    # fake_kd gains a mode that answers in many lines

def test_the_two_codeview_readers_agree_on_the_same_bytes():
    assert app._kd_codeview(data) == fetch_symbols.codeview(data)
```

- [ ] **Step 2: Run, fix, run**

The CodeView record is read in one place and imported by the other. `KD_EXE_DEFAULT` is derived from the host architecture.

- [ ] **Step 3: Commit**

```bash
git commit -m "test(kd): the paths nobody drove, and one reader for the CodeView record"
```

---

### Task 7: The tests the reviews named as missing, and the warnings

**Files:**
- Test: `tests/test_edr_agents.py`, `tests/test_edr_api.py`, `tests/test_site.py`, `tests/test_wiki.py`

**Items:** EDR-6 (hooks 200 cap/count, `summary` found, `validate` trim/dedup, `attested` not firing for a Microsoft-naming agent), EDR-15 (a route-level test of `skipped` reaching a part), KV-6 (the `datetime.utcnow()` DeprecationWarnings).

- [ ] **Step 1: Write the tests**

Each names the behaviour it pins, in the style of the file it joins.

- [ ] **Step 2: Replace `datetime.utcnow()` with `datetime.now(datetime.UTC)` in the two test files**

Run: `.venv/bin/python -m pytest tests/test_site.py tests/test_wiki.py -q -W error::DeprecationWarning`
Expected: PASS

- [ ] **Step 3: The whole suite, with no deselects**

Run: `.venv/bin/python -m pytest -q --timeout=25 --timeout-method=thread --ignore=tests/test_rizin.py`
Expected: exit 0

- [ ] **Step 4: Deploy, check the box, commit**

```bash
git commit -m "test(edr): the four the review named, and a route-level skipped"
```

---

### Task 8: Close the branch

- [ ] **Step 1: Every one of the 33 ledger lines is struck or re-ruled, with the commit that closed it**
- [ ] **Step 2: Full suite, no deselects, exit 0; `node --check` on `app.js`; `pwsh` parses every touched `.ps1`**
- [ ] **Step 3: Deploy to the box and read the two tabs in a browser**
- [ ] **Step 4: Report what is still open — Task 6b of the EDR plan waits on C1 — and hand the branch over with `superpowers:finishing-a-development-branch`**
