# EDR HUNTING — Implementierungsplan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ein zweiter Tab `EDR HUNTING` neben `DRIVERS`, beide unter der
Klammer „Kernel Workbench". Er zeigt Agents als Produkte, mit Defender als
eingebautem Standard und eigenen, benannten Agents. Jeder Teil nennt seine
Grundlage, ist über die Signatur geprüft und zeigt die Verhaltenshälfte. Die
Innen- und die Kernel-Sicht stehen benannt geschlossen da.

**Architecture:**
- Die Logik liegt in einem reinen Modul, `webui/edr_agents.py`: Definitionen,
  Prüfung, Auflösung, Urteile.
- Die Momentaufnahme der Box liest `webui/edr_system.py` über ctypes und `winreg`.
  Jede Quelle fällt für sich.
- `app.py` hält die gespeicherten Definitionen, den Signatur-Cache, den Join gegen
  die Syscall-Historie und vier Routen.
- Der Tab ist ein eigener Block in `app.js`. Er benutzt das Haltungsbanner von
  DRIVERS, baut es aber nicht um.

**Tech Stack:** Python 3.12, Flask, ctypes, Vanilla JS, pytest, node.

**Spec:** `docs/superpowers/specs/2026-12-03-edr-hunting-design.md`, bindend. Daneben gilt
`docs/superpowers/specs/2026-11-30-driver-workbench-design.md` (Doktrin, *Anti-Ziele*,
*Architektur ist ein Parameter*), wo jenes schweigt.

**Abhängigkeit:** Plan C1 (`feature/driver-posture`) baut gerade Banner, Inventar-Frist
und Secure-Boot-Schritt. Tasks 1–5 berühren nichts davon. **Task 6 wartet auf den Merge
von C1** und rebased darauf.

## Global Constraints

- **Doktrin:** ein Urteil benennt, worauf es beruht, und behauptet nie, was es nicht geprüft hat.
  - `expected` heißt „die gelesene Quelle hat ihn nicht".
  - `unread` heißt „die Quelle war nicht lesbar". Die beiden werden nie vermischt.
  - Ein ungeprüftes Signatururteil ist `unread`, nie `match`.
- **Kein viertes Fund-Vokabular.** Ein Teil mit `mismatch` ist eine Zeile in PARTS. Es gibt keine neue `MemoryFinding`-Art und keine `flags`.
- **Nur lesen.** Keine Route lädt, entlädt oder beendet etwas. Es gibt kein MCP-Werkzeug in diesem Plan (C1 zählt die Werkzeuge gerade von 52 auf 53).
- **Win32 nur per ctypes oder `winreg`**, kein Fremdbinary. Ausnahme ist die bestehende PowerShell-Signaturprüfung `_driver_verify_batch`.
- **Reine Logik in `webui/*.py`**, importierbar ohne Flask und Windows. Jedes neue `webui/*.py` steht an **fünf** Deploy-Stellen:
  - `scripts/deploy-utm.py` `WEBUI_FILES`;
  - `Makefile` `deploy:` und `deploy-app:`;
  - `make.ps1` `'deploy'` und `'deploy-app'`;
  - dazu im Baum von `docs/troubleshooting.md`.
- **Drei Listen gleich und in derselben Reihenfolge:**
  - die `data-tab`-Buttons in `webui/templates/index.html`;
  - die README-Zeilen unter `### Web UI Tabs`;
  - die `<h4>` in `#help-usage`.
  Der neue Eintrag heißt überall `EDR HUNTING`, `data-tab="edr"`, und steht direkt hinter `DRIVERS`.
- **Routen:** jede Route hat genau eine Zeile in `docs/api.md`.
- **Assets:** `?v=` bumpen, wenn sich JS oder CSS ändert. Stand bei `48c2be6`: `style.css` 111, `theme-cyberpunk.css` 43, `app.js` 189, `theme-layout.css` 14 bleibt. Task 6 hebt alles über die Stände von C1 und zieht die Minima in `tests/test_drivers_ui.py::test_the_assets_moved_on` mit.
- **Der DRIVERS-Block von `app.js` bleibt, wo er ist.** Seine geschlossenen Listen in `tests/test_drivers_ui.py` ändern sich nur in Task 6, für den gemeinsamen Vorspann.
- **Statusfarben stehen in beiden Stylesheets.** Kein Erfolgsgrün für `unread` oder `attested`. Rot ist nur das Banner in `workbench` (`test_only_the_posture_banner_may_be_red` muss weiter grün sein).
- **Testkommando:** `.venv/bin/python -m pytest -q --timeout=25 --timeout-method=thread --ignore=tests/test_rizin.py`.
  - Bekannt und nicht unser: `tests/test_firewall_api.py::test_a_way_out_that_will_not_close_is_retried_recorded_and_shown`.
  - Ebenso `tests/test_site.py::test_the_ten_features_become_cards_with_their_picture`; C1 repariert es in `4d10808`.
- `node --check webui/static/js/app.js` muss durchlaufen.

## Review Focus

1. **Ein Box-Leser ohne Admin oder ein verweigertes `fltlib`:** die Minifilter-Teile stehen auf `unread` mit dem Grund. Kein Teil steht auf `expected`, und die Zusammenfassung zählt sie nicht als fehlend. → Task 1 `test_an_unreadable_source_makes_its_parts_unread_not_expected`, Task 2 `test_one_failing_source_does_not_take_the_others`.
2. **Zwei laufende Instanzen desselben Prozesses und mehrere Platform-Versionen von `MsMpEng.exe` auf der Platte:** Es gibt zwei Prozess-Teile, jeder mit eigener PID. Treiber-Records mit demselben Basisnamen erscheinen alle. Nichts wird still zusammengelegt. → Task 1 `test_every_instance_and_every_record_is_its_own_part`.
3. **Eine Datei mit dem Namen des Agents und fremder Signatur** (`WdFilter.sys`, signiert von „Evil Ltd"): Das Urteil ist `mismatch`, und der Agent trägt es als lautestes Urteil in Liste und Dossier. → Task 1 `test_a_foreign_signer_is_mismatch_and_the_loudest`, Task 4 `test_a_mismatch_is_the_loudest_line_of_the_dossier`.
4. **Bösartiger Text von der Box** in Namen, Pfaden, Subjects und Definitionen eines Nutzers: Er erreicht die Seite nur escaped. Eine Definition mit `..\`, `\\host\share`, Steuerzeichen oder 33 Einträgen wird mit `400` und Grund verweigert. → Task 1 `test_a_definition_is_refused_with_a_reason`, Task 4 `test_text_from_the_box_reaches_the_page_escaped`.
5. **`defender` als ID eines eigenen Agents, und DELETE auf den eingebauten:** beides gibt `409`, und die gespeicherte Datei bleibt unverändert. → Task 3 `test_the_builtin_agent_cannot_be_replaced_or_deleted`.

---

## Dateien

| Datei | Verantwortung |
|---|---|
| `webui/edr_agents.py` (neu) | `DEFENDER`, `validate`, `agent_id`, `decode_protection`, `signature_verdict`, `find_parts`, `with_signatures`, `hooks`, `summary`, `closed_sections` |
| `webui/edr_system.py` (neu) | `Win32EdrApi` (Prozesse mit `PS_PROTECTION`, Dienste, Minifilter), `decode_filter_info`, `snapshot` |
| `webui/app.py` | Speicher der eigenen Agents, Momentaufnahme mit aufgelösten `ImagePath`s, Signatur-Cache, Messungen, vier Routen |
| `webui/templates/index.html`, `webui/static/js/app.js`, `webui/static/css/style.css`, `theme-cyberpunk.css` | Tab-Button, `#tab-edr`, Block `EDR HUNTING`, Vorspann „Kernel Workbench" in beiden Tabs, Hilfe-`<h4>` |
| `tests/test_edr_agents.py`, `tests/test_edr_system.py`, `tests/test_edr_api.py`, `tests/test_edr_ui.py` (neu); `tests/conftest.py` | Tests; die Agents-Datei eines Tests liegt in `tmp_path` |
| `docs/edr-hunting.md` (neu), `docs/README.md`, `docs/api.md`, `docs/drivers.md`, `docs/troubleshooting.md`, `README.md` | Doku |
| `scripts/deploy-utm.py`, `Makefile`, `make.ps1` | die zwei Module an den fünf Stellen |

---

### Task 1: Die Logik — `webui/edr_agents.py`

**Files:**
- Create: `webui/edr_agents.py`, `tests/test_edr_agents.py`
- Modify: `scripts/deploy-utm.py` (`WEBUI_FILES`), `Makefile` (`deploy:` und `deploy-app:`), `make.ps1` (`'deploy'` und `'deploy-app'`), `docs/troubleshooting.md` (Baum, neben `driver_record.py`)

**Interfaces:**
- Produces (alle rein, kein I/O):
  - `DEFENDER: dict` — die Definition aus dem Design, wörtlich:
    - `id "defender"`, `name "Microsoft Defender"`, `builtin True`;
    - `processes ["MsMpEng.exe","NisSrv.exe","MpDefenderCoreService.exe"]`;
    - `services ["WinDefend","WdNisSvc","MDCoreSvc","WdFilter","WdNisDrv","WdBoot"]`;
    - `drivers ["WdFilter.sys","WdNisDrv.sys","WdBoot.sys"]`;
    - `minifilters ["WdFilter"]`;
    - `paths []`;
    - `signers ["Microsoft Corporation"]`;
    - `modules ["mpclient.dll","mpoav.dll"]`.
  - `LIST_FIELDS = ("processes","drivers","services","minifilters","paths","signers","modules")`, `MAX_ITEMS = 32`, `MAX_AGENTS = 32`, `RESERVED = frozenset({"defender"})`.
  - `class DefinitionError(ValueError)` — `str(exc)` ist der Grund für den Nutzer.
  - `agent_id(name: str) -> str` — klein, alles außer `[a-z0-9]` wird zu `-`, mehrfache `-` werden eins, auf 40 Zeichen gekürzt. Bleibt nichts übrig, folgt `DefinitionError`.
  - `validate(body: dict) -> dict` — eine normalisierte Definition mit `builtin False`.
    - `id` = `body["id"]`, falls gesetzt (muss `^[a-z0-9-]{1,40}$` erfüllen), sonst `agent_id(name)`.
    - `name` ist Pflicht, 1–80 Zeichen, ohne Steuerzeichen.
    - Jedes Feld aus `LIST_FIELDS` ist eine Liste von Strings, höchstens `MAX_ITEMS`, jeder Eintrag getrimmt, Duplikate ohne Rücksicht auf Groß-/Kleinschreibung entfernt, ohne Steuerzeichen.
    - `processes`/`drivers`/`services`/`minifilters`/`modules` sind Basisnamen: kein `\`, kein `/`, kein `..`. `*` ist nur in `modules` erlaubt.
    - `paths` müssen `^[A-Za-z]:\\` erfüllen, dürfen nicht mit `\\` beginnen und keinen Teil `..` haben.
    - Mindestens eines von `processes`, `drivers`, `services`, `minifilters`, `paths` ist nicht leer.
    - Die Prüfung gegen `RESERVED` macht **nicht** `validate`, sondern die Route (Task 3).
  - `decode_protection(raw: int | None) -> {"raw": "0x31"|None, "type": "none"|"light"|"full"|None, "signer": str|None, "word": str}`.
    - `type` steht in den Bits 0–2 (0 `none`, 1 `light`, 2 `full`).
    - `signer` steht in den Bits 4–7: 0 `none`, 1 `authenticode`, 2 `codegen`, 3 `antimalware`, 4 `lsa`, 5 `windows`, 6 `wintcb`, 7 `winsystem`, 8 `app`; sonst `"signer <n>"`.
    - `word`: `None` → `"not read"`, `0` → `"none"`, `light` → `"PPL " + Signer`, `full` → `"PP " + Signer`. Der Signer wird dabei als `Antimalware`, `WinTcb`, `Lsa` … geschrieben.
  - `signature_verdict(answer: dict | None, signers: list[str], reason: str | None) -> {"verdict", "subject", "matched", "detail"}`.
    - `answer` hat die Form der Einträge von `app._driver_signatures`: `{"signer","publisher","status",…}`; `publisher` ist das ganze Subject.
    - Die Urteile und ihre Reihenfolge stehen im Design (*Signatururteil eines Teils*).
    - `matched` ist der getroffene Eintrag aus `signers`. Verglichen wird ohne Rücksicht auf Groß-/Kleinschreibung gegen `O=` und `CN=` des Subjects.
    - Bei `attested` lautet `detail` wörtlich *"Microsoft's attestation signature: it says the driver passed Microsoft's signing, not who made it"*.
    - Ohne `signers` gilt `unread` mit `detail` *"the definition names no signer"*.
  - `VERDICT_ORDER = ("mismatch","invalid","unsigned","unread","attested","match","n/a")` — lautestes zuerst.
  - `find_parts(definition: dict, snapshot: dict, records: list[dict]) -> list[dict]` — die Teile ohne Signaturen.
    - `snapshot` hat die Form von `edr_system.snapshot()` (Task 2), mit aufgelösten `path`s an den Diensten (Task 3).
    - `records` sind DRIVERS-Records mit `{sha256, path, name, loaded}`.
    - Ein Teil ist `{"kind", "name", "state", "basis", "path", "pid", "started", "protection", "sha256", "service_state", "altitude", "frame", "instances", "unread_reason"}`. Nicht zutreffende Felder sind `None`.
    - `kind` ist einer von `process`, `service`, `driver`, `minifilter`, `path`.
    - `basis` ist ein Satz:
      - *"named in the definition: process `MsMpEng.exe`"*;
      - *"named in the definition: driver `WdFilter.sys`, the ImagePath of service `WdFilter`"*;
      - *"named in the definition: driver `WdFilter.sys`, the driver inventory"*;
      - *"named by the user: `C:\…`"*.
    - Zustände: `running` (Prozess, laufender Dienst), `loaded` (Treiber mit `loaded`, Minifilter), `present` (Datei oder Dienst ohne Lauf), `expected`, `unread`.
    - Reihenfolge: Definition, dann Fund.
  - `with_signatures(parts: list[dict], signatures: dict, reason: str | None, signers: list[str]) -> list[dict]` — setzt `part["signature"]`.
    - Der Schlüssel in `signatures` ist der klein geschriebene Pfad.
    - Ein Teil ohne `path` bekommt `{"verdict": "n/a", …}`.
    - Ein `expected`- oder `unread`-Teil bekommt `unread` mit seinem eigenen Grund.
  - `hooks(definition: dict, measurements: list[dict] | None) -> {"state": "no-measurement"|"none-names-this-agent"|"found"|"unread", "count": int, "hits": [{"measurement","at","process","pid","syscall","target_owner","pattern","state"}], "detail": str|None}`.
    - `measurements` ist `[{id, at, process, pid, deviations: [...]}]`. `None` heißt, die Historie war nicht lesbar (Zustand `unread`).
    - Treffer: `fnmatch.fnmatch(target_owner.lower(), pattern.lower())` über `definition["modules"]`.
    - Die Treffer werden auf 200 gekappt, `count` ist die volle Zahl.
  - `summary(parts: list[dict]) -> {"found": int, "expected": int, "unread": int, "protection": dict, "loudest": str}`.
    - `found` zählt `running`/`loaded`/`present`.
    - `protection` ist die des ersten laufenden Prozess-Teils, sonst `decode_protection(None)` mit `word` *"no process running"*.
    - `loudest` folgt `VERDICT_ORDER`.
  - `closed_sections(posture: dict | None) -> {"inside": [str], "kernel": [str]}` — die Gründe, wörtlich:
    - `inside` hat immer *"The inside view (memory, modules, a dump) needs PPL, which plan E grants through MakeMePPL. No MakeMePPL artifact is installed on this box: plan E installs it from prebuilt/makemeppl/<arch>/ on the host."*
    - `kernel` hat immer *"The kernel view (callbacks, the driver's dispatch table) needs the local kernel debugger of plan D."*
    - Ist `posture["secure_boot"] is True`, kommt zu beiden *"Secure Boot is on, which refuses test signing and bcdedit /debug on."*
    - Ist `posture` `None` oder ist `secure_boot` `None`, kommt *"Whether Secure Boot is on could not be read."*

- [ ] **Step 1: Failing tests schreiben**

```python
from edr_agents import (DEFENDER, DefinitionError, agent_id, validate, decode_protection, signature_verdict,
                        find_parts, with_signatures, hooks, summary, closed_sections)

def snap(processes=(), services=(), minifilters=(), errors=None):
    errors = errors or {}
    return {"processes": {"rows": list(processes), "error": errors.get("processes")},
            "services": {"rows": list(services), "error": errors.get("services")},
            "minifilters": {"rows": list(minifilters), "error": errors.get("minifilters")}, "read_at": "t"}

MSMPENG = {"pid": 4340, "image": r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe",
           "started": 1.0, "protection": 0x31}
WDFILTER_SVC = {"name": "WdFilter", "type": 2, "state": "running", "path": r"C:\Windows\System32\drivers\wd\WdFilter.sys"}

def test_protection_0x31_is_ppl_antimalware():
    assert decode_protection(0x31) == {"raw": "0x31", "type": "light", "signer": "antimalware", "word": "PPL Antimalware"}
    assert decode_protection(None)["word"] == "not read" and decode_protection(0)["word"] == "none"
    assert decode_protection(0x62)["word"] == "PP WinTcb"

def test_microsoft_signs_defender_and_the_subject_names_the_match():
    v = signature_verdict({"status": "Valid", "publisher": "CN=Microsoft Windows, O=Microsoft Corporation, C=US"},
                          ["Microsoft Corporation"], None)
    assert v["verdict"] == "match" and v["matched"] == "Microsoft Corporation"

def test_attestation_says_nothing_about_the_vendor():
    v = signature_verdict({"status": "Valid", "publisher": "CN=Microsoft Windows Hardware Compatibility Publisher, "
                           "O=Microsoft Corporation"}, ["CrowdStrike, Inc."], None)
    assert v["verdict"] == "attested" and "not who made it" in v["detail"]

def test_a_foreign_signer_is_mismatch_and_the_loudest():                       # Review Focus 3
    parts = with_signatures(find_parts(DEFENDER, snap(services=[WDFILTER_SVC]), []),
                            {WDFILTER_SVC["path"].lower(): {"status": "Valid", "publisher": "CN=Evil Ltd, O=Evil Ltd"}},
                            None, DEFENDER["signers"])
    assert any(p["signature"]["verdict"] == "mismatch" for p in parts)
    assert summary(parts)["loudest"] == "mismatch"

def test_a_signature_nobody_checked_is_unread_and_never_match():
    v = signature_verdict(None, ["Microsoft Corporation"], "Get-AuthenticodeSignature did not answer within 180s")
    assert v["verdict"] == "unread" and "180s" in v["detail"]
    assert signature_verdict({"status": "Valid", "publisher": "O=X"}, [], None)["verdict"] == "unread"

def test_a_missing_part_is_expected_with_its_basis():
    parts = find_parts(DEFENDER, snap(), [])
    p = next(p for p in parts if p["kind"] == "process" and p["name"] == "MsMpEng.exe")
    assert p["state"] == "expected" and "named in the definition" in p["basis"]

def test_an_unreadable_source_makes_its_parts_unread_not_expected():          # Review Focus 1
    parts = find_parts(DEFENDER, snap(errors={"minifilters": "FilterFindFirst: access denied"}), [])
    mf = [p for p in parts if p["kind"] == "minifilter"]
    assert mf and all(p["state"] == "unread" and "access denied" in p["unread_reason"] for p in mf)
    assert summary(parts)["unread"] >= 1 and all(p["state"] != "expected" for p in mf)

def test_every_instance_and_every_record_is_its_own_part():                    # Review Focus 2
    two = [dict(MSMPENG), dict(MSMPENG, pid=5000)]
    records = [{"sha256": "a" * 64, "path": r"C:\Windows\System32\drivers\wd\WdFilter.sys", "name": "WdFilter.sys", "loaded": {"service": "WdFilter"}},
               {"sha256": "b" * 64, "path": r"C:\Windows\System32\drivers\WdFilter.sys", "name": "WdFilter.sys", "loaded": None}]
    parts = find_parts(DEFENDER, snap(processes=two), records)
    assert sorted(p["pid"] for p in parts if p["name"] == "MsMpEng.exe") == [4340, 5000]
    assert {p["sha256"] for p in parts if p["kind"] == "driver" and p["name"] == "WdFilter.sys"} >= {"a" * 64, "b" * 64}

def test_a_path_named_by_the_user_is_a_part_with_that_basis():
    d = validate({"name": "Acme EDR", "paths": [r"C:\Program Files\Acme\agent.exe"]})
    p = find_parts(d, snap(), [])[0]
    assert p["kind"] == "path" and p["basis"].startswith("named by the user")

def test_hooks_tell_no_measurement_from_none_naming_this_agent():
    assert hooks(DEFENDER, [])["state"] == "no-measurement"
    m = [{"id": "s1", "at": "t", "process": "notepad.exe", "pid": 1,
          "deviations": [{"name": "NtOpenProcess", "target_owner": "acmehook.dll", "pattern": "jmp", "state": "hooked"}]}]
    assert hooks(DEFENDER, m)["state"] == "none-names-this-agent"
    acme = validate({"name": "Acme", "processes": ["a.exe"], "modules": ["acme*.dll"]})
    assert hooks(acme, m)["state"] == "found" and hooks(acme, m)["hits"][0]["syscall"] == "NtOpenProcess"
    assert hooks(DEFENDER, None)["state"] == "unread"

@pytest.mark.parametrize("body", [
    {}, {"name": ""}, {"name": "x"}, {"name": "x", "drivers": [r"..\evil.sys"]},
    {"name": "x", "paths": [r"\\host\share\a.exe"]}, {"name": "x", "paths": ["relative.exe"]},
    {"name": "x\u0007", "processes": ["a.exe"]}, {"name": "x", "processes": [f"p{i}.exe" for i in range(33)]},
    {"name": "x", "processes": ["a*.exe"]}, {"name": "x", "id": "Bad Id", "processes": ["a.exe"]}])
def test_a_definition_is_refused_with_a_reason(body):                          # Review Focus 4
    with pytest.raises(DefinitionError) as exc:
        validate(body)
    assert str(exc.value)

def test_agent_id_is_a_slug():
    assert agent_id("CrowdStrike Falcon!") == "crowdstrike-falcon"

def test_closed_sections_name_their_reasons():
    c = closed_sections({"secure_boot": True})
    assert "plan E" in c["inside"][0] and "plan D" in c["kernel"][0]
    assert any("Secure Boot is on" in r for r in c["inside"]) and any("Secure Boot is on" in r for r in c["kernel"])
    assert any("could not be read" in r for r in closed_sections(None)["inside"])
```

- [ ] **Step 2: Tests laufen lassen, Fehlschlag prüfen**

Run: `.venv/bin/python -m pytest tests/test_edr_agents.py -q --timeout=25 --timeout-method=thread`
Expected: FAIL (`ModuleNotFoundError: edr_agents`)

- [ ] **Step 3: `webui/edr_agents.py` schreiben, plus die fünf Deploy-Stellen und die Baumzeile**

Die Baumzeile lautet:
`edr_agents.py              # EDR HUNTING tab: an agent as a product - its parts found by name, checked by signature`.

Der Modul-Header nennt die Messung aus dem Design: Microsoft signiert ganz Windows, und Fremd-Treiber tragen die Attestation. Er erklärt damit, warum die Signatur prüft und nicht sammelt.

- [ ] **Step 4: Tests laufen lassen**

Run: `.venv/bin/python -m pytest tests/test_edr_agents.py tests/test_docs.py -q --timeout=25 --timeout-method=thread`
Expected: PASS. `test_the_file_tree_names_every_web_ui_module` ist grün, `test_every_deploy_path_uploads_the_web_ui_modules` noch inert, weil `app.py` das Modul noch nicht importiert.

- [ ] **Step 5: Commit**

```bash
git add webui/edr_agents.py tests/test_edr_agents.py scripts/deploy-utm.py Makefile make.ps1 docs/troubleshooting.md
git commit -m "feat(edr): an agent as a product - parts found by name, checked by signature, each naming its basis"
```

---

### Task 2: Die Momentaufnahme — `webui/edr_system.py`

**Files:**
- Create: `webui/edr_system.py`, `tests/test_edr_system.py`
- Modify: die fünf Deploy-Stellen und `docs/troubleshooting.md` wie in Task 1

**Interfaces:**
- Produces:
  - `class EdrSystemError(OSError)`.
  - `SERVICE_STATES = {1: "stopped", 2: "start-pending", 3: "stop-pending", 4: "running", 5: "continue-pending", 6: "pause-pending", 7: "paused"}`.
  - `decode_filter_info(buf: bytes) -> dict | None` — ein `FILTER_AGGREGATE_STANDARD_INFORMATION`, wie `FilterFindFirst/Next` es mit der Klasse `FilterAggregateStandardInformation` (1) schreibt:
    - Layout: `NextEntryOffset` u32, `Flags` u32.
    - Ist `Flags & 1` (Minifilter): `Flags` u32, `FrameID` u32, `NumberOfInstances` u32, `FilterNameLength` u16, `FilterNameBufferOffset` u16, `FilterAltitudeLength` u16, `FilterAltitudeBufferOffset` u16.
    - Ist `Flags & 2` (Legacy): `Flags` u32, `FilterNameLength`, `FilterNameBufferOffset`, `FilterAltitudeLength`, `FilterAltitudeBufferOffset`.
    - Die Offsets zählen vom Anfang der Struktur, die Längen in Bytes, die Namen sind UTF-16LE.
    - Ergebnis: `{"name", "altitude", "frame", "instances", "legacy": bool}`.
    - Bei abgeschnittenem Puffer oder Offsets außerhalb gibt es `None`, nie eine Ausnahme.
  - `class Win32EdrApi` mit drei Methoden. Jede wirft `EdrSystemError`, außer auf Windows:
    - `processes() -> list[{"pid", "image", "started", "protection"}]`:
      - Die Liste kommt aus `CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS)`.
      - Je PID folgt `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)`, `QueryFullProcessImageNameW`, `GetProcessTimes` (Epoch-Sekunden wie `net_system._Kernel32Processes.started`) und `NtQueryInformationProcess(h, 61, byref(c_ubyte), 1, None)`.
      - Bei einer PID, die sich nicht öffnen lässt, ist `image` der Toolhelp-Name (`szExeFile`), und `protection`/`started` sind `None`.
    - `services() -> list[{"name", "type", "image_path", "state"}]`:
      - Die Liste kommt aus `winreg` unter `HKLM\SYSTEM\CurrentControlSet\Services`, alle Unterschlüssel mit `Type`.
      - `state` kommt aus `OpenSCManagerW`/`OpenServiceW(SERVICE_QUERY_STATUS)`/`QueryServiceStatusEx` und wird über `SERVICE_STATES` benannt. Ist er nicht lesbar, ist er `None`.
      - Nicht lesbare Schlüssel werden übersprungen und gezählt (`self.skipped["services"]`), wie in `_Win32DriverReader`.
    - `minifilters() -> list[dict]` — `fltlib.FilterFindFirst`/`FilterFindNext` mit einem Puffer von 4096 Bytes, Ende bei `ERROR_NO_MORE_ITEMS` (`0x80070103`), jedes Element über `decode_filter_info`.
  - `snapshot(api=None, clock=None) -> {"processes": {"rows", "error"}, "services": {"rows", "error"}, "minifilters": {"rows", "error"}, "read_at": str}`:
    - Jede Quelle steht in einem eigenen `try`. `error` ist `str(exc)` oder `None`.
    - `read_at` ist ISO-8601 UTC.
    - `api=None` baut `Win32EdrApi()`. Wirft schon der Konstruktor, tragen alle drei Quellen dessen Grund.

- [ ] **Step 1: Failing tests schreiben**

```python
import struct, edr_system

def filter_info(name, altitude, frame=0, instances=6):
    n, a = name.encode("utf-16-le"), altitude.encode("utf-16-le")
    head = struct.pack("<IIIIIHHHH", 0, 1, 0, frame, instances, len(n), 28, len(a), 28 + len(n))
    return head + n + a

def test_a_minifilter_entry_decodes():
    assert edr_system.decode_filter_info(filter_info("WdFilter", "328010")) == {
        "name": "WdFilter", "altitude": "328010", "frame": 0, "instances": 6, "legacy": False}

@pytest.mark.parametrize("buf", [b"", b"\0" * 7, filter_info("WdFilter", "328010")[:30]])
def test_a_cut_entry_is_none_not_an_exception(buf):
    assert edr_system.decode_filter_info(buf) is None

class Api:
    def processes(self): return [{"pid": 4, "image": "System", "started": None, "protection": 0x72}]
    def services(self): raise edr_system.EdrSystemError("RegOpenKeyEx: access denied")
    def minifilters(self): return [{"name": "WdFilter", "altitude": "328010", "frame": 0, "instances": 6, "legacy": False}]

def test_one_failing_source_does_not_take_the_others():                       # Review Focus 1
    s = edr_system.snapshot(Api())
    assert s["processes"]["rows"] and s["minifilters"]["rows"]
    assert s["services"] == {"rows": [], "error": "RegOpenKeyEx: access denied"}

def test_off_windows_every_source_says_why(monkeypatch):
    monkeypatch.setattr(edr_system.os, "name", "posix")
    s = edr_system.snapshot()
    assert all(s[k]["rows"] == [] and s[k]["error"] for k in ("processes", "services", "minifilters"))
```

- [ ] **Step 2: Tests laufen lassen, Fehlschlag prüfen** — `pytest tests/test_edr_system.py` → FAIL.
- [ ] **Step 3: `webui/edr_system.py` schreiben.** Die ctypes-Deklarationen gibt es nur unter `os.name == "nt"`, im Stil von `net_system.py:1751-1760`. Die Baumzeile lautet: `edr_system.py              # EDR HUNTING tab: processes with their protection level, services and minifilters, read without a driver`.
- [ ] **Step 4: Tests laufen lassen** — `pytest tests/test_edr_system.py tests/test_docs.py` → PASS.
- [ ] **Step 5: Commit**

```bash
git add webui/edr_system.py tests/test_edr_system.py scripts/deploy-utm.py Makefile make.ps1 docs/troubleshooting.md
git commit -m "feat(edr): read processes with their protection level, services and minifilters without a driver"
```

---

### Task 3: Speicher und Routen in `app.py`

**Files:**
- Modify: `webui/app.py` (Imports `edr_agents`, `edr_system`; ein Abschnitt `# --- EDR HUNTING ---` hinter dem DRIVERS-Abschnitt), `tests/conftest.py` (Fixture `tdc`), `docs/api.md`
- Create: `tests/test_edr_api.py`

**Interfaces:**
- Consumes: alles aus Task 1 und 2. Dazu aus `app.py`:
  - `_driver_stored()` (`:18463`);
  - `_driver_resolve_path(value, system_root)` (`:17741`);
  - `_driver_system_root()`;
  - `_driver_verify_batch(paths)` (`:17952`);
  - `_load_scan_history()` (`:504`);
  - das Posture-Objekt, das `/api/posture` ausliefert. Die Funktion hinter `@app.route("/api/posture")` (`:18551`) wird aufgerufen, nicht nachgebaut.
- Produces:
  - `EDR_RESULTS_DIR = webui/edr_results`, `EDR_AGENTS_FILE = EDR_RESULTS_DIR/agents.json`.
  - `_edr_system_api = None`: ein Test setzt hier seinen eigenen Reader ein; `None` heißt `edr_system.snapshot()` mit dem echten.
  - `_edr_signature_cache: dict`, Schlüssel `(path.lower(), size, mtime_ns)`.
  - `_edr_agents_load() -> list[dict]`:
    - Eine fehlende Datei ergibt `[]`.
    - Eine unlesbare oder kaputte Datei wirft `ValueError` mit Grund. Die Routen antworten dann `500` mit diesem Grund und überschreiben die Datei **nie**.
  - `_edr_agents_save(agents)`: atomar (`tempfile.mkstemp` im Verzeichnis + `os.replace`).
  - `_edr_snapshot()`: die Momentaufnahme, bei der jeder Dienst ein `path` bekommt, nämlich `_driver_resolve_path(image_path, root)` oder `None`. Bei User-Diensten wird das Bild aus einem `ImagePath` mit Argumenten ausgeschnitten: der Teil in Anführungszeichen oder bis `.exe`.
  - `_edr_file_state(path) -> (size, mtime_ns) | None` — `os.stat` einer Datei, `None`, wenn sie fehlt; die Naht, an der ein Test den Dateizustand vorgibt.
  - `_edr_signatures(paths) -> (dict, reason)`:
    - Was im Cache fehlt, geht in **einem** `_driver_verify_batch`-Aufruf.
    - Eine Datei, für die `_edr_file_state` `None` liefert, fehlt im Ergebnis. Ihr Teil bekommt dann über `with_signatures` `unread` mit dem Grund des Batch.
  - `_edr_measurements() -> list[dict] | None` — Einträge der Scan-Historie mit `tool == "Syscalls"`, als `{id, at, process, pid, deviations}`; eine Ausnahme beim Lesen ergibt `None`.
  - `_edr_dossier(definition) -> dict`:
    - `{"agent": definition, "parts", "summary", "hooks", "closed", "read_at", "sources": {name: error}, "signature_error"}`.
    - Es gilt die Reihenfolge `find_parts` → `_edr_signatures` über die Pfade der Teile → `with_signatures` → `summary`.
  - Routen:
    - `GET /api/edr/agents` → `{"agents": [{"id", "name", "builtin", "summary"}], "read_at", "sources"}`. Die Momentaufnahme wird einmal für alle Agents gelesen.
    - `GET /api/edr/agents/<id>` → `{"dossier": …}`; `404` bei unbekannter ID; `400` bei einer ID, die `^[a-z0-9-]{1,40}$` nicht erfüllt.
    - `POST /api/edr/agents` (JSON):
      - `validate(body)` → `400 {"error": reason}` bei `DefinitionError`;
      - `id in RESERVED` → `409 {"error": "the built-in agent cannot be replaced"}`;
      - mehr als `MAX_AGENTS` → `400`;
      - sonst ersetzen oder anhängen, speichern, `200 {"agent": definition}`.
    - `DELETE /api/edr/agents/<id>` → `409` beim eingebauten, `404` bei unbekannter ID, sonst `200 {"deleted": id}`.

- [ ] **Step 1: `conftest.py` ergänzen und failing tests schreiben**

In `tdc` stehen drei Zeilen:
- `monkeypatch.setattr(m, "EDR_AGENTS_FILE", str(tmp_path / "edr_results" / "agents.json"))`;
- `monkeypatch.setattr(m, "_edr_signature_cache", {})`;
- `monkeypatch.setattr(m, "_edr_system_api", None)`.

```python
class Box:  # the reader of a test: Defender as the real box has it (design, "Gemessen")
    def processes(self): return [{"pid": 4340, "image": r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe", "started": 1.0, "protection": 0x31}]
    def services(self): return [{"name": "WdFilter", "type": 2, "image_path": r"system32\drivers\wd\WdFilter.sys", "state": "running"},
                                {"name": "WinDefend", "type": 16, "image_path": r'"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe"', "state": "running"}]
    def minifilters(self): return [{"name": "WdFilter", "altitude": "328010", "frame": 0, "instances": 6, "legacy": False}]

@pytest.fixture
def box(tdc, monkeypatch):
    monkeypatch.setattr(tdc, "_edr_system_api", Box())
    monkeypatch.setattr(tdc, "_driver_verify_batch", lambda paths: ({}, "Get-AuthenticodeSignature needs Windows"))
    return tdc

def test_defender_is_listed_without_any_definition_stored(box, client):
    agents = client.get("/api/edr/agents").get_json()["agents"]
    assert agents[0]["id"] == "defender" and agents[0]["builtin"]
    assert agents[0]["summary"]["protection"]["word"] == "PPL Antimalware"

def test_the_dossier_names_basis_and_unchecked_signatures_are_unread(box, client):
    d = client.get("/api/edr/agents/defender").get_json()["dossier"]
    mf = next(p for p in d["parts"] if p["kind"] == "minifilter")
    assert mf["state"] == "loaded" and mf["altitude"] == "328010"
    assert all(p["signature"]["verdict"] in ("unread", "n/a") for p in d["parts"])
    assert d["closed"]["inside"] and d["hooks"]["state"] == "no-measurement"

def test_an_agent_is_created_listed_replaced_and_deleted(box, client):
    assert client.post("/api/edr/agents", json={"name": "Acme EDR", "processes": ["acme.exe"]}).status_code == 200
    assert [a["id"] for a in client.get("/api/edr/agents").get_json()["agents"]] == ["defender", "acme-edr"]
    assert client.post("/api/edr/agents", json={"id": "acme-edr", "name": "Acme EDR", "drivers": ["acme.sys"]}).status_code == 200
    assert client.delete("/api/edr/agents/acme-edr").get_json() == {"deleted": "acme-edr"}
    assert client.delete("/api/edr/agents/acme-edr").status_code == 404

def test_the_builtin_agent_cannot_be_replaced_or_deleted(box, client, tdc):    # Review Focus 5
    client.post("/api/edr/agents", json={"name": "Keep", "processes": ["k.exe"]})
    before = open(tdc.EDR_AGENTS_FILE, "rb").read()
    assert client.post("/api/edr/agents", json={"id": "defender", "name": "x", "processes": ["a.exe"]}).status_code == 409
    assert client.delete("/api/edr/agents/defender").status_code == 409
    assert open(tdc.EDR_AGENTS_FILE, "rb").read() == before

def test_a_bad_definition_is_400_with_its_reason(box, client):
    r = client.post("/api/edr/agents", json={"name": "x", "paths": [r"\\host\share\a.exe"]})
    assert r.status_code == 400 and r.get_json()["error"]

def test_a_broken_agents_file_is_500_and_is_not_overwritten(box, client, tdc):
    os.makedirs(os.path.dirname(tdc.EDR_AGENTS_FILE), exist_ok=True)
    open(tdc.EDR_AGENTS_FILE, "w").write("{not json")
    assert client.post("/api/edr/agents", json={"name": "A", "processes": ["a.exe"]}).status_code == 500
    assert open(tdc.EDR_AGENTS_FILE).read() == "{not json"

def test_a_signature_is_asked_once_per_file_state(box, client, monkeypatch, tmp_path):
    asked = []
    def batch(paths):
        asked.append(list(paths))
        return ({p.lower(): {"status": "Valid", "publisher": "CN=Microsoft Windows, O=Microsoft Corporation"} for p in paths}, None)
    monkeypatch.setattr(box, "_driver_verify_batch", batch)
    monkeypatch.setattr(box, "_edr_file_state", lambda p: (10, 1))
    client.get("/api/edr/agents/defender"); client.get("/api/edr/agents/defender")
    assert len(asked) == 1

def test_hooks_come_from_the_stored_syscall_measurements(box, client, monkeypatch):
    monkeypatch.setattr(box, "_load_scan_history", lambda: [{"id": "s1", "timestamp": "t", "tool": "Syscalls",
        "result": {"pid": 9, "process": r"C:\x\notepad.exe", "counts": {}, "deviations": [
            {"name": "NtOpenProcess", "target_owner": "mpclient.dll", "pattern": "jmp", "state": "hooked"}]}}])
    h = client.get("/api/edr/agents/defender").get_json()["dossier"]["hooks"]
    assert h["state"] == "found" and h["hits"][0]["process"] == "notepad.exe"

@pytest.mark.parametrize("bad", ["Defender", "a" * 41, "x_y"])
def test_a_bad_id_is_400_and_an_unknown_one_404(box, client, bad):
    assert client.get(f"/api/edr/agents/{bad}").status_code == 400
    assert client.get("/api/edr/agents/nope").status_code == 404
```

- [ ] **Step 2: Tests laufen lassen, Fehlschlag prüfen** — `pytest tests/test_edr_api.py` → FAIL (404 an den Routen).
- [ ] **Step 3: Abschnitt in `app.py` schreiben, vier Zeilen in `docs/api.md`.** Die Zeilen kommen unter eine neue Überschrift `### EDR hunting`, direkt hinter dem Drivers-Block. Ihre Zwecke stehen in der Routen-Tabelle des Designs.
- [ ] **Step 4: Tests laufen lassen** — `pytest tests/test_edr_api.py tests/test_docs.py tests/test_drivers_api.py` → PASS, einschließlich `test_api_page_documents_every_route_and_nothing_else` und `test_every_deploy_path_uploads_the_web_ui_modules`.
- [ ] **Step 5: Commit**

```bash
git add webui/app.py tests/conftest.py tests/test_edr_api.py docs/api.md
git commit -m "feat(edr): the agents routes - Defender built in, own agents stored, every part with its basis"
```

---

### Task 4: Der Tab `EDR HUNTING`

**Files:**
- Modify:
  - `webui/templates/index.html`: der Button `<button class="tab" data-tab="edr">EDR HUNTING</button>` direkt hinter `drivers`, `#tab-edr`, und im `#help-usage` ein `<h4>EDR HUNTING</h4>` direkt hinter `<h4>DRIVERS</h4>`;
  - `webui/static/js/app.js`: in `switchTab` die Zeile `if (tabName === 'edr') edrTabShown();` hinter der DRIVERS-Zeile (`:500`), und ein neuer Block `EDR HUNTING` am Dateiende mit eigenem `// ====`-Banner;
  - `webui/static/css/style.css`, `webui/static/css/theme-cyberpunk.css`;
  - `README.md`: eine Zeile `| **EDR HUNTING** | … |` direkt hinter der DRIVERS-Zeile.
- Create: `tests/test_edr_ui.py`

**Interfaces:**
- Consumes: die Routen aus Task 3; `/api/posture`; `/api/sysmon?pid=<pid>&max=50`; aus dem DRIVERS-Block `driversPostureHtml(posture, error)` und `driverOpenDetail(sha256)`; `switchTab`; `openProcessDetail(pid)` (`app.js:8739`).
- Produces:
  - `edrState = {agents, selected, dossier, dossierError, posture, postureError, behaviour, behaviourPid, editing, error, notice}`;
  - Funktionen mit dem Präfix `edr` (Regex `^(?:async )?function (edr\w*)\(`), darunter:
    - `edrTabShown()`, `edrRefresh()`, `edrOpen(id)`;
    - `edrPartsHtml(dossier)`, `edrBehaviourHtml(dossier)`, `edrHooksHtml(hooks)`, `edrClosedHtml(closed)`, `edrDefinitionHtml(agent)`;
    - `edrSave()`, `edrDelete(id)`, `edrShowBehaviour(pid)`, `edrOpenDriver(sha256)` (ruft `switchTab('drivers')` und `driverOpenDetail`).
  - Konstanten `EDR_VERDICT_WORDS`, `EDR_STATE_WORDS`, `EDR_HOOK_WORDS`.
  - Die Element-IDs: `edr-posture`, `edr-notice`, `edr-rows`, `edr-parts`, `edr-behaviour`, `edr-hooks`, `edr-inside`, `edr-kernel`, `edr-definition`, `edr-refresh`, `edr-new`.

Markup von `#tab-edr`, in der Sprache von `#tab-drivers`:
- Im `content-header` steht `<span class="workbench-eyebrow">Kernel Workbench</span>`, dann `<h2 data-info="…">EDR hunting</h2>` und die Knöpfe REFRESH und NEW AGENT. Den Vorspann in DRIVERS setzt Task 6.
- `#edr-posture` steht unter dem Kopf.
- Die Arbeitsfläche hat links `#edr-rows` und rechts fünf `<section class="drivers-panel">` mit `<h3>`: PARTS, BEHAVIOUR, HOOKS, INSIDE, KERNEL.
- Darunter steht DEFINITION, faltbar.
- Die CSS-Klassen `drivers-panel*` werden wiederverwendet. Neu sind nur `edr-*` und `workbench-eyebrow`.

Die Wörter:

| Ding | Wörter |
|---|---|
| `EDR_STATE_WORDS` | `running` → "running", `loaded` → "loaded", `present` → "present, not running", `expected` → "expected, not found", `unread` → "not read" |
| `EDR_VERDICT_WORDS` | `match` → "signed by {matched}", `attested` → "Microsoft attestation only", `mismatch` → "signed by someone else", `unsigned` → "unsigned", `invalid` → "signature invalid", `unread` → "signature not checked", `n/a` → "–" |
| `EDR_HOOK_WORDS` | `no-measurement` → "No syscall measurement is stored. A SCAN in SYSCALLS of a process this agent watches is what would show its hooks.", `none-names-this-agent` → "{count} stored measurements, none with a hook into a module of this agent.", `unread` → "The scan history could not be read: {detail}" |

- Ein `mismatch` steht in PARTS zuoberst und hat eine warnende Farbe (`--severity-high`, nicht rot).
- `expected` ist gedämpft, `unread` hat `--severity-medium`.
- `attested` und `match` haben **keine** Erfolgsfarbe.
- BEHAVIOUR ohne gewählte PID sagt *"Choose a running process in PARTS to see what Sysmon recorded of it."* Ohne laufenden Prozess sagt es *"No process of this agent is running, so there is nothing of it for Sysmon to have recorded."*
- INSIDE und KERNEL zeigen ihre Gründe als Liste, ohne Knopf.

- [ ] **Step 1: Failing tests schreiben** (nach dem Muster von `tests/test_drivers_ui.py`: `_block()` über das Banner `// EDR HUNTING`, geschlossene Listen, `PRELUDE` mit `els`, `fetch`-Attrappe)

```python
def test_the_tab_sits_right_after_drivers_and_is_called_edr_hunting():
    tabs = re.findall(r'data-tab="([^"]+)">([^<]+)</button>', INDEX_HTML)
    i = [t for t, _ in tabs].index("drivers")
    assert tabs[i + 1] == ("edr", "EDR HUNTING")

def test_the_lists_of_the_tests_cover_the_whole_block(): ...   # wie test_drivers_ui.py:266-277, über EDR_FUNCTIONS/EDR_CONSTS/ELEMENT_IDS

def test_the_tab_carries_the_kernel_workbench_eyebrow():
    assert 'class="workbench-eyebrow">Kernel Workbench<' in _tab_markup("edr")

def test_the_banner_is_the_drivers_banner():
    # edrRefresh schreibt driversPostureHtml(posture) nach #edr-posture, nichts Eigenes
    html = run_refresh(posture={"secure_boot": True, "hvci": False, "blocklist": True,
                                "testsigning": False, "kernel_debug": False, "makemeppl": False})
    assert html["edr-posture"] == node_eval("driversPostureHtml", POSTURE)

def test_a_mismatch_is_the_loudest_line_of_the_dossier():                     # Review Focus 3
    parts = edr_parts_html(DOSSIER_WITH_MISMATCH_LAST)
    assert parts.index("signed by someone else") < parts.index("signed by Microsoft Corporation")

def test_expected_and_unread_are_two_words():
    html = edr_parts_html(DOSSIER_EXPECTED_AND_UNREAD)
    assert "expected, not found" in html and "not read" in html and "access denied" in html

def test_an_unchecked_signature_never_reads_as_signed():
    assert "signature not checked" in edr_parts_html(DOSSIER_UNREAD_SIGNATURES)
    assert "signed by" not in edr_parts_html(DOSSIER_UNREAD_SIGNATURES)

def test_text_from_the_box_reaches_the_page_escaped():                       # Review Focus 4
    html = edr_parts_html(dossier_with(name="<img src=x onerror=alert(1)>.exe", basis="<b>", subject="O=<script>"))
    assert "<img" not in html and "<script>" not in html and "&lt;img" in html

def test_inside_and_kernel_offer_no_button():
    html = edr_closed_html({"inside": ["…plan E…"], "kernel": ["…plan D…"]})
    assert "<button" not in html and "plan E" in html and "plan D" in html

def test_a_driver_part_links_to_its_drivers_record():
    assert "edrOpenDriver(" in edr_parts_html(dossier_with(kind="driver", sha256="a" * 64))
    assert "not in the driver inventory yet" in edr_parts_html(dossier_with(kind="driver", sha256=None))

def test_the_builtin_definition_is_read_only_and_an_own_one_editable():
    assert "<input" not in edr_definition_html(DEFENDER) and "edrSave(" not in edr_definition_html(DEFENDER)
    assert "edrSave(" in edr_definition_html(OWN) and "edrDelete(" in edr_definition_html(OWN)

def test_no_success_colour_for_match_attested_or_unread(): ...  # wie test_drivers_ui.py: unknown nie grün

def test_the_readme_and_the_help_name_the_tab():                 # zusätzlich zu test_docs.py
    assert "| **EDR HUNTING** |" in README and "<h4>EDR HUNTING</h4>" in INDEX_HTML
```

Die Tests mit `...` tragen ihre Zusicherung im Kommentar. Der Implementierer schreibt sie nach dem genannten Vorbild aus. Die Fixtures `DOSSIER_*` sind Dossiers in der Form von Task 3.

- [ ] **Step 2: Tests laufen lassen, Fehlschlag prüfen** — `pytest tests/test_edr_ui.py tests/test_docs.py` → FAIL.
- [ ] **Step 3: Markup, Block, CSS in beiden Sheets, README-Zeile, Hilfe-`<h4>`. Dazu `?v=`: `style.css` 112, `theme-cyberpunk.css` 44, `app.js` 190, nachgezogen in `test_the_assets_moved_on`.** Task 6 hebt die Stände über C1.

Die README-Zeile beschreibt in einem Satz:
- Agents als Produkte, Defender eingebaut, eigene benennbar;
- PARTS mit Grundlage, Zustand und Signatururteil;
- die Schutzstufe;
- BEHAVIOUR über Sysmon;
- HOOKS aus den gespeicherten Syscall-Messungen;
- INSIDE und KERNEL geschlossen mit Grund;
- „Nothing here loads, unloads or ends anything".

- [ ] **Step 4: Tests laufen lassen** — `node --check webui/static/js/app.js && .venv/bin/python -m pytest tests/test_edr_ui.py tests/test_drivers_ui.py tests/test_docs.py tests/test_frontend.py tests/test_theme.py -q --timeout=25 --timeout-method=thread` → PASS.
- [ ] **Step 5: Commit**

```bash
git add webui/templates/index.html webui/static/js/app.js webui/static/css/style.css webui/static/css/theme-cyberpunk.css README.md tests/test_edr_ui.py tests/test_drivers_ui.py
git commit -m "feat(edr): the EDR HUNTING tab - agents, parts with their basis, behaviour, hooks, the closed views named"
```

---

### Task 5: Doku

**Files:**
- Create: `docs/edr-hunting.md`
- Modify: `docs/README.md` (Lesepfad und Tabelle, hinter `drivers.md`), `docs/drivers.md` (ein Absatz „Kernel Workbench" mit Link), `README.md` (ein Satz im Drivers-Abschnitt, falls es einen gibt)

Inhalt von `docs/edr-hunting.md`, nach dem Muster von `docs/drivers.md`:
- Titel `# EDR hunting`, darunter ein Prosasatz.
- Was ein Agent ist.
- Defender eingebaut, mit der Tabelle seiner Definition.
- Einen eigenen Agent anlegen: die sieben Felder, die Grenzen (32/32, Basisnamen, Laufwerkspfade).
- Die Zustände und die Signatururteile als Tabellen aus dem Design, mit der Messung, warum die Signatur nicht sammelt.
- Die Schutzstufe.
- BEHAVIOUR und HOOKS, mit der Grenze: nur gespeicherte Messungen, nur `modules`.
- Was INSIDE und KERNEL brauchen (Plan D/E, Secure Boot).
- Die vier Routen mit Beispielantwort.
- Als letzte Zeile `**Next:**` mit Link zurück auf `drivers.md`.

- [ ] **Step 1: Seite und Links schreiben**
- [ ] **Step 2:** `.venv/bin/python -m pytest tests/test_docs.py -q --timeout=25 --timeout-method=thread` → PASS (`test_every_docs_page_is_reachable_and_shaped`).
- [ ] **Step 3: Volle Suite** — das Testkommando aus *Global Constraints* → grün bis auf die zwei bekannten Fälle.
- [ ] **Step 4: Commit**

```bash
git add docs/edr-hunting.md docs/README.md docs/drivers.md README.md
git commit -m "docs(edr): the EDR HUNTING page - what an agent is, what its parts rest on, what stays closed"
```

---

### Task 6: Auf C1 rebasen, Klammer in beiden Tabs, Prüfung an der echten Box

**Gate:** Diese Task startet erst, wenn `feature/driver-posture` in `main` ist.

**Files:**
- Modify:
  - `webui/templates/index.html`: der Vorspann im Kopf von `#tab-drivers` und `?v=`;
  - `tests/test_drivers_ui.py`: der Vorspann und die Ratchet-Minima;
  - `tests/test_edr_ui.py`: der Banner-Test gegen das `stance` von C1.

- [ ] **Step 1:** `git rebase main` und die Konflikte auflösen.
  - Die erwarteten Konflikte liegen nur bei `?v=`, an `switchTab` und in der Tab-Reihe.
  - Danach liegt `?v=` je Asset um eins über dem Stand von C1, und `test_the_assets_moved_on` zieht mit.
- [ ] **Step 2: Failing test** `test_both_tabs_carry_the_same_eyebrow_and_the_same_banner`.
  - `#tab-drivers` und `#tab-edr` enthalten beide `class="workbench-eyebrow">Kernel Workbench<`.
  - Für die echte Box, also `{"secure_boot": True, "hvci": False, "blocklist": True, "testsigning": False, "kernel_debug": False, "makemeppl": False}`, schreiben beide Tabs dasselbe HTML mit `data-stance="capable"`. **Nicht** `workbench`.
- [ ] **Step 3:** Den Vorspann in `#tab-drivers` setzen und die volle Suite laufen lassen → grün bis auf die bekannten Fälle.
- [ ] **Step 4: Deploy und Sicht an der echten Box (`192.168.64.4`).**
  - `python3 scripts/deploy-utm.py deploy`; danach den Web-UI-Dienst neu starten, damit das Inventar-Schloss eines alten Laufs frei ist.
  - Im Browser bei 1280 px und bei 1024 px prüfen:
    - Die Leiste trägt `EDR HUNTING` ohne Umbruch und ohne verdeckten Eintrag. Wenn nicht, wird es dem Nutzer mit Screenshot gemeldet. Gekürzt wird nichts ohne seine Entscheidung.
    - Defender zeigt `MsMpEng.exe` als `PPL Antimalware`, `WdFilter` als Minifilter `328010`, und `WdBoot` als „present, not running".
    - Die Signaturen stehen auf „signed by Microsoft Corporation".
    - Das Banner ist in beiden Tabs gleich und nicht rot.
  - Die Befunde dieser Sicht gehen in den Abschlussbericht, mit Screenshot.
- [ ] **Step 5: Commit**

```bash
git commit -am "feat(drivers): the Kernel Workbench eyebrow over DRIVERS and EDR HUNTING, one banner for both"
```
