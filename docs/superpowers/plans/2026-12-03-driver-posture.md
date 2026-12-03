# Haltung der Box — Implementierungsplan (Plan C1 von 6)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Die Box sagt ehrlich, in welcher Haltung sie steht. Das Banner wird
nur rot, wenn ein Sample den Unterschied sehen kann, `/api/submit` verweigert
genau dann ohne Quittung, und jede Submission trägt ihre Haltung. Dazu kommen
das Skript, das die Haltung wechselt, der Host-Schritt dafür, und ein
Inventarlauf, der nie mehr den Tab sperrt.

**Architecture:** Die Einteilung der sechs Schalter lebt in genau einem reinen
Modul, `webui/driver_posture.py`, das `/api/posture`, der Submit-Gate und die
Submission benutzen. Die JS-Tabelle `DRIVER_POSTURE` spiegelt sie, und ein
Test hält beide gleich. Der Inventar-Thread bekommt eine kooperative
Gesamtfrist und publiziert seine Phase. Der Haltungswechsel ist ein
PowerShell-Skript im Gast und ein `make`-Ziel auf dem Host, nie ein Klick.

**Tech Stack:** Python 3.12, Flask, Vanilla JS, PowerShell 5.1, Make/`make.ps1`, pytest, node.

**Spec:** `docs/superpowers/specs/2026-11-30-driver-workbench-design.md`:
- §2 *Haltung der Box*, mit dem Snapshot-Absatz nur als Doku-Schritt;
- §10 (`/api/posture`), §11 (`tdc_posture`), §12 (`set-workbench-mode.ps1`, `make workbench-prep`) und §13 (der Workbench-Abschnitt);
- *Anti-Ziele* und *Rahmenbedingungen*;
- **„Messungen vom ersten echten Lauf"** Punkte 1–3; sie korrigieren §2.

Die Grundlagenerhebung mit allen Zeilennummern bei `48c2be6` liegt in
`.superpowers/sdd/plan-c-groundwork.md`. **Lies sie zuerst**; sie ersetzt die
Codesuche, und die Zeilennummern im Design sind veraltet (Erhebung §0).

## Nicht in diesem Plan

Treiber laden und entladen, der Effekt-Diff, `bugcheck_suspected`,
`MemoryFinding`s mit `actor`, `analyst_action` und `byovd_driver_dropped`
gehören zu **Plan C2**. Dort entsteht auch die Snapshot-*Bestätigung*, die der
Laden-Route vorangeht; hier steht der Snapshot-Schritt nur in der Doku. kd ist
Plan D, PPL Plan E.

## Entscheidungen, die dieser Plan festschreibt

1. **Zwei Gruppen von Schaltern (vom Nutzer entschieden).**

   | Gruppe | Schalter und Werkbank-Wert | Bedeutung |
   |---|---|---|
   | `visible` — ein Sample sieht den Unterschied | `testsigning: True`, `kernel_debug: True`, `makemeppl: True` | Wasserzeichen und CI-Posture, `KdDebuggerEnabled` für jeden Prozess lesbar, ein Werkzeugtreiber in der Modulliste |
   | `capable` — die Box *kann* Werkbank | `secure_boot: False`, `hvci: False`, `blocklist: False` | erlaubt das Laden, ändert nichts, was ein Sample sieht |

   `makemeppl` gehört zu `visible`: ein geladener Treiber steht in der
   Modulliste, die jedes Sample lesen kann.
2. **Vier Haltungen, in dieser Reihenfolge entschieden:**
   - `workbench`: mindestens ein `visible`-Schalter steht auf seinem Werkbank-Wert.
   - `unread`: sonst, wenn ein `visible`-Schalter nicht gelesen ist (`None`).
   - `capable`: sonst, wenn ein `capable`-Schalter auf seinem Werkbank-Wert steht.
   - `detonation`: alles andere.

   Ein ungelesener `capable`-Schalter wird nur aufgezählt, er färbt nichts.
   **Nur `workbench` ist rot.** `capable` hat eine eigene, nicht warnende
   Farbe, und `unread` behält `--severity-medium`.
3. **`/api/submit` verweigert nur bei `workbench`, und nur ohne Quittung (vom Nutzer entschieden).**
   - Die Quittung ist das Multipart-Formularfeld `acknowledge_posture`; als ja gelten `1`, `true`, `yes`, `on`, Groß-/Kleinschreibung egal.
   - Die Prüfung läuft vor `_submit_network_mode`, bevor eine Datei gespeichert wird. Eine Verweigerung hinterlässt also keine Spur, wie die bestehenden.
   - `unread` verweigert nicht, steht aber benannt in der Submission. Sonst wäre jede Submission auf einer Box mit unlesbarem Schalter unmöglich.
4. **Antwort der Verweigerung:** `409 {"error": <Satz>, "posture_refused": true,
   "stance": "workbench", "visible": [<Schalter>], "posture": <das /api/posture-Objekt>}`.
   Der Schlüssel `posture_refused` trennt sie vom bestehenden `409 {"busy": true}`.
5. **Jede Submission trägt `posture`** in der kompakten Form
   `{"stance", "visible", "capable", "unread", "read_at", "switches": {name: bool|None}}`
   und `posture_acknowledged: bool`. Das gilt für online und isoliert. Wer ein
   Ergebnis öffnet, sieht in `/api/detonation/results` den Schlüssel
   `submission_posture` der Submission, die `_store_submission_verdict`
   auch findet.
6. **`/api/posture` rechnet die Haltung selbst** und liefert zusätzlich
   `stance`, `visible`, `capable`, `unread`. Gespeicherte Records ohne diese
   Schlüssel ordnet das JS über seine eigene Tabelle ein. Ein Test hält die
   JS-Tabelle und `driver_posture.SWITCHES` gleich.
7. **Inventar-Frist:**
   - `DRIVER_INVENTORY_DEADLINE = 900` s für den ganzen Thread, kooperativ geprüft vor jeder Phase und vor jeder Datei. Ein abgelaufener Lauf publiziert `failed` mit Phase und Fortschritt und gibt das Schloss frei.
   - Der Lauf publiziert `phase` (`enumerate` | `read` | `verify` | `build` | `store` | `done`) und `progress` `{"done": int, "total": int}`, damit der nächste echte Lauf zeigt, wo er steht.
   - Der Signatur-Batch ersetzt `subprocess.run` durch `Popen` + `communicate(timeout)` + `kill` + `communicate(timeout=10)`. Damit ist das unbegrenzte Windows-`communicate()` nach `kill` weg (Erhebung §2.4).
8. **Secure Boot auf der UTM-Box.** Gemessen sind zwei Dinge. Der laufende
   QEMU-Prozess der echten VM lädt `edk2-aarch64-secure-code.fd`, und ihr
   `config.plist` (UTM 4.7.5) hat `ConfigurationVersion 4`, `UEFIBoot true`
   und `TPMDevice true`. **Nicht gemessen, sondern UTMs bekanntes Verhalten:**
   UTM wählt die Secure-Boot-Firmware, weil das TPM an ist. Deshalb prüft Task 8
   das nach dem Umschalten, statt es zu behaupten.
   - `make workbench-prep` ändert auf macOS **nichts**. Es liest das Bundle, sagt, was es gefunden hat, und druckt die Schritte von Hand: Snapshot, BitLocker im Gast prüfen, VM aus, TPM aus.
   - Ein TPM-Wechsel kann eine BitLocker-Wiederherstellung auslösen; das gehört in die Ausgabe und in die Doku.
   - Auf Hyper-V tut das Ziel, was das Design sagt: `Stop-VM`, `Set-VMFirmware -EnableSecureBoot Off`, `Start-VM`.
9. **Neues MCP-Werkzeug `tdc_posture()`** (Design §11), und
   `tdc_submit_file(..., acknowledge_posture: bool = False)`. Ein `409` mit
   `posture_refused` wird zu einem Text, der die Schalter nennt, nicht zu einer
   Ausnahme. Der Zähler steigt **52 → 53**.

## Global Constraints

- **Doktrin:** ein Urteil benennt, worauf es beruht, und behauptet nie, was es nicht geprüft hat. Ein ungelesener Schalter ist nie „aus".
- **Anti-Ziel des Designs:** die Box detoniert nicht still in der Werkbank-Haltung. **Anti-Ziel aus Messungen §3:** ein Banner, das auf einer Box im Normalzustand rot ist, erzieht zum Weghören.
- **Kein Klick wechselt die Haltung.** Nur `scripts/set-workbench-mode.ps1` im Gast und `make workbench-prep` auf dem Host. Keine Route und kein MCP-Werkzeug schreiben bcdedit, die Registry oder die Firmware.
- **Win32 nur per ctypes** im Web-UI. Das PowerShell-Skript darf `bcdedit` aufrufen, parst seine (lokalisierte) Ausgabe aber nie; `-Status` druckt sie roh.
- **Reine Logik in `webui/*.py`**, importierbar ohne Flask und Windows. Jedes neue `webui/*.py` steht an **fünf** Deploy-Stellen:
  - `scripts/deploy-utm.py` `WEBUI_FILES`;
  - `Makefile` `deploy:` und `deploy-app:`;
  - `make.ps1` `'deploy'` und `'deploy-app'`;
  - dazu im Baum von `docs/troubleshooting.md`.
- **Ein Skript, das nicht `install-*.ps1` heißt**, erreicht die VM nur, wenn es an den drei Deploy-Pfaden mit Namen steht (Erhebung §8.2), wie `tdc-unisolate.ps1`.
- **Doku:**
  - Routen bekommen ihre Zeile in `docs/api.md`, die Prosa in `docs/api-drivers.md`.
  - Die `/api/submit`-Zeile muss weiter alles enthalten, was `tests/test_docs.py:242-252` verlangt.
  - Neue `make`-Ziele kommen in die Tabelle von `docs/installation.md` und in **beide** `.PHONY` / `ValidateSet`.
- **Assets:** `?v=` bumpen, wenn sich JS oder CSS ändert, und die Minima in `tests/test_drivers_ui.py` `test_the_assets_moved_on` mitziehen. Stand jetzt: `style.css` 111, `theme-cyberpunk.css` 43, `app.js` 189. `theme-layout.css?v=14` bleibt.
- **Statusfarben** stehen in **beiden** Stylesheets. Keine Erfolgsfarbe für `unread`. Nur das Banner im Zustand `workbench` darf rot sein (`test_only_the_posture_banner_may_be_red`).
- **Testkommando:** `.venv/bin/python -m pytest -q --timeout=25 --timeout-method=thread`.
  - `tests/test_rizin.py` hängt in Worktrees; lass es aus (`--ignore=tests/test_rizin.py`).
  - Bekannt und nicht deiner: `tests/test_firewall_api.py::test_a_way_out_that_will_not_close_is_retried_recorded_and_shown`.
- `node --check webui/static/js/app.js` muss durchlaufen.

## Review Focus

1. **Eine Box im Normalzustand** (Secure Boot an, HVCI aus, Blocklist an, Rest aus), wie die echte UTM-Box, steht auf `capable` und nicht auf `workbench`. Submit geht ohne Quittung durch, nichts ist rot. → Task 2, Task 3.
2. **Ein ungelesener Schalter** (off-Windows, ein Registry-Fehler): `kernel_debug: None` gibt `unread`. Die Submission geht durch und trägt `unread: ["kernel_debug"]`. Nichts liest sich als „aus". → Task 2, Task 4.
3. **Ein Inventarlauf, der hängt**, zum Beispiel ein Reader, der nie zurückkommt, und ein Batch über der Frist:
   - Nach der Frist steht `run.state == "failed"` mit `phase` und `progress`, und das Schloss ist frei.
   - Ein neues POST bekommt kein 409.
   - → Task 1.
4. **Die Online-Busy-409 und die Haltungs-409 kommen zusammen:** Die Haltung wird zuerst geprüft. Der Browser fragt nur bei `posture_refused` nach einer Quittung und schickt nach einem Ja genau einmal erneut, nie in einer Schleife. → Task 4, Task 5.
5. **`set-workbench-mode.ps1` ohne Schalter** (oder mit `-Status`) verändert nichts. `-On` bei aktivem Secure Boot verweigert mit Exit 1, bevor irgendein `bcdedit /set` läuft. → Task 7.

---

## Dateien

| Datei | Verantwortung |
|---|---|
| `webui/driver_posture.py` (neu) | Die Schaltertabelle, `stance()`, `compact()`, die Sätze |
| `webui/app.py` | Inventar-Frist und Phasen, gebundener Batch, `/api/posture` mit Haltung, Submit-Gate, Posture an Submissions und Ergebnissen |
| `webui/driver_inventory.py`, `webui/driver_record.py` | optionaler `check`-Rückruf in `collect` und `build` |
| `webui/static/js/app.js`, `webui/templates/index.html`, `webui/static/css/style.css`, `theme-cyberpunk.css` | Banner und Dossier neu eingeteilt, Warnung im Submit-Tab, Quittungsdialog, Posture im Ergebnis |
| `mcp/server.py` | `tdc_posture`, `acknowledge_posture` an `tdc_submit_file` |
| `scripts/set-workbench-mode.ps1` (neu) | `-On` / `-Off` / `-Status` |
| `scripts/workbench-prep-utm.py` (neu), `Makefile`, `make.ps1` | `make workbench-prep` |
| `docs/drivers.md`, `docs/api-drivers.md`, `docs/api.md`, `docs/installation.md`, `docs/configuration.md`, `docs/troubleshooting.md`, `README.md` | Doku |
| `tests/test_driver_posture.py`, `tests/test_workbench_scripts.py` (neu); `test_drivers_api.py`, `test_drivers_ui.py`, `test_net_ui.py` (Submit-Hilfen), `test_mcp.py`, `test_docs.py` | Tests |

---

### Task 1: Ein Inventarlauf mit Frist und Phase

**Files:**
- Modify: `webui/app.py` (`_driver_inventory_job` `:18826-18867`, `api_drivers_inventory` `:18961-19026`, `_driver_verify_batch` `:17952-17992`, `_DRIVER_RUN_FIELDS` `:17337-17339`, Konstanten bei `:17311-17315`)
- Modify: `webui/driver_inventory.py` (`collect`), `webui/driver_record.py` (`build`)
- Test: `tests/test_drivers_api.py`, `tests/test_driver_inventory.py`, `tests/test_driver_record.py`

**Interfaces:**
- Produces:
  - `DRIVER_INVENTORY_DEADLINE = 900`;
  - `driver_inventory.collect(reader, *, dropped=(), uploaded=(), check: Callable[[], None] | None = None)` und `driver_record.build(..., check: Callable[[], None] | None = None)`, beide rufen `check()` vor jeder Zeile;
  - `class _DriverDeadline(Exception)` in `app.py`;
  - die Run-Felder `phase` (`"enumerate"|"read"|"verify"|"build"|"store"|"done"` oder `None`) und `progress` (`{"done": int, "total": int}` oder `None`), aufgenommen in `_DRIVER_RUN_FIELDS`.

- [ ] **Step 1: Failing tests schreiben**

```python
def test_a_run_past_its_deadline_fails_names_its_phase_and_frees_the_lock(tdc, client, monkeypatch):
    monkeypatch.setattr(tdc, "DRIVER_INVENTORY_DEADLINE", 0.2)
    install(tdc, monkeypatch, SlowMachine(per_file=0.1, files=20))      # 2 s of reading
    client.post("/api/drivers/inventory")
    run = wait_for_run(client, lambda r: r["state"] != "running")
    assert run["state"] == "failed" and run["phase"] == "read" and run["progress"]["total"] == 20
    assert "deadline" in run["detail"]
    assert client.post("/api/drivers/inventory").status_code != 409

def test_a_running_inventory_publishes_its_phase_and_progress(tdc, client, monkeypatch):
    ...  # SlowMachine angehalten in "build": run.phase == "build", 0 <= progress.done <= progress.total

def test_a_batch_that_outlives_its_timeout_is_killed_and_read_with_a_bound(monkeypatch):
    # Popen-Fake: communicate(timeout) wirft TimeoutExpired, nach kill() antwortet communicate(timeout=10) sofort.
    # Ein communicate() ohne timeout lässt den Test scheitern (pytest.fail).
    assert tdc._driver_verify_batch([r"C:\a.sys"])["status"] == "timeout"

def test_collect_and_build_call_check_before_every_row():
    seen = []
    driver_inventory.collect(FakeReader(files=[r"C:\a.sys", r"C:\b.sys"]), check=lambda: seen.append(1))
    assert len(seen) >= 2
```

`SlowMachine` ist eine Unterklasse des bestehenden `FakeMachine`
(`tests/test_drivers_api.py:192-235`). `wait_for_run` pollt `GET /api/drivers`
mit einer Frist von 10 s.

- [ ] **Step 2: Tests laufen lassen, Fehlschlag prüfen**

Run: `.venv/bin/python -m pytest tests/test_drivers_api.py tests/test_driver_inventory.py tests/test_driver_record.py -q --timeout=25 --timeout-method=thread`

- [ ] **Step 3: Frist, Phasen, `check` und den gebundenen Batch implementieren**

Die Frist gilt ab Start des Threads. `check` wirft `_DriverDeadline`. Das
bestehende `except BaseException` publiziert `failed` mit `phase`, `progress`,
`detail = "the run passed its deadline of 900 s in phase <phase> after <done> of <total>"`.
Das `finally` gibt das Schloss frei. Phase und Fortschritt publiziert
`_driver_run_publish` bei jedem Phasenwechsel und höchstens alle 25 Dateien.
Der Test von `_DRIVER_RUN_FIELDS` (`tests/test_drivers_ui.py:851-854`) wird
um die zwei Felder ergänzt.

- [ ] **Step 4: Tests laufen lassen, Erfolg prüfen**
- [ ] **Step 5: Commit**

```bash
git commit -m "fix(drivers): an inventory run has a deadline, says its phase and never keeps the tab locked"
```

---

### Task 2: Die Einteilung der Haltung

**Files:**
- Create: `webui/driver_posture.py`
- Modify: `webui/app.py` (`_posture_answer` `:17458-17463`, `api_posture` `:18903-18913`)
- Modify: die fünf Deploy-Stellen, `docs/troubleshooting.md` (Baum)
- Test: `tests/test_driver_posture.py`, `tests/test_drivers_api.py`

**Interfaces:**
- Produces:
  ```python
  SWITCHES: dict[str, dict]   # name -> {"group": "visible"|"capable", "workbench": bool, "label": str, "means": str}
  STANCES = ("workbench", "unread", "capable", "detonation")
  def stance(posture: Mapping) -> dict
      # {"stance", "visible": [names on their workbench value], "capable": [...], "unread": [names that are None]}
  def compact(posture: Mapping) -> dict
      # stance(posture) | {"read_at": posture.get("read_at"), "switches": {name: posture.get(name) for name in SWITCHES}}
  def refusal(posture: Mapping) -> str        # the 409 sentence, naming every visible switch and what it does to a sample
  ```
  `/api/posture` antwortet wie bisher **plus** `stance`, `visible`, `capable`, `unread`.

`SWITCHES` übernimmt Gruppe und Werkbank-Wert wörtlich aus Entscheidung 1.
`means`, wörtlich:

| Schalter | `means` |
|---|---|
| testsigning | "test signing is on: Windows draws a watermark and a sample can read the code-integrity options" |
| kernel_debug | "kernel debugging is on: every process can read KdDebuggerEnabled" |
| makemeppl | "MakeMePPL is loaded: a sample that lists the kernel modules sees a tool driver" |
| secure_boot | "Secure Boot is off: unsigned boot components and test-signed drivers can load" |
| hvci | "HVCI is off: drivers that memory integrity would refuse can load" |
| blocklist | "the vulnerable-driver blocklist is off: drivers Microsoft denies can load" |

- [ ] **Step 1: Failing tests schreiben**

```python
NORMAL = {"secure_boot": True, "hvci": False, "blocklist": True, "testsigning": False,
          "kernel_debug": False, "makemeppl": False}

def test_the_real_box_in_its_normal_state_is_capable_not_workbench():     # Review Focus 1
    assert stance(NORMAL) == {"stance": "capable", "visible": [], "capable": ["hvci"], "unread": []}

@pytest.mark.parametrize("name", ["testsigning", "kernel_debug", "makemeppl"])
def test_a_switch_a_sample_sees_makes_it_workbench(name):
    assert stance(dict(NORMAL, **{name: True}))["stance"] == "workbench"

def test_an_unread_visible_switch_is_unread_and_never_off():               # Review Focus 2
    s = stance(dict(NORMAL, kernel_debug=None))
    assert s["stance"] == "unread" and s["unread"] == ["kernel_debug"]

def test_an_unread_capable_switch_is_listed_but_colours_nothing():
    assert stance(dict(NORMAL, hvci=None, secure_boot=True))["stance"] == "detonation"

def test_workbench_wins_over_unread():
    assert stance(dict(NORMAL, testsigning=True, kernel_debug=None))["stance"] == "workbench"

def test_every_switch_is_in_exactly_one_group_and_the_route_has_them_all(tdc):
    assert set(SWITCHES) == set(tdc.POSTURE_FIELDS)

def test_the_refusal_names_what_each_switch_does_to_a_sample():
    text = refusal(dict(NORMAL, testsigning=True, kernel_debug=True))
    assert "watermark" in text and "KdDebuggerEnabled" in text

def test_posture_route_carries_the_stance(tdc, client, monkeypatch):
    ...  # _read_posture gefälscht -> NORMAL; Antwort hat stance == "capable" und alle sechs Felder
```

- [ ] **Step 2: Tests laufen lassen, Fehlschlag prüfen**
- [ ] **Step 3: `driver_posture.py` schreiben, `/api/posture` erweitern, Deploy-Stellen und Baum eintragen**

Baum-Zeile: `│   ├── driver_posture.py          # DRIVERS tab: the six posture switches in their two groups, and which stance the box stands in`

- [ ] **Step 4: Tests laufen lassen (dazu `tests/test_docs.py`)**
- [ ] **Step 5: Commit**

```bash
git commit -m "feat(drivers): the posture says which switches a sample can see and which only allow workbench work"
```

---

### Task 3: Banner und Dossier nach der neuen Einteilung

**Files:**
- Modify: `webui/static/js/app.js` (`DRIVER_POSTURE` `:32977-32984`, `driverPostureChips` `:33105-33118`, `driverPostureStance` `:33123-33127`, `DRIVER_POSTURE_SAID` `:33129-33135`, `driversPostureHtml` `:33137-33156`, `driversRecordPostureHtml` `:33492-33510`, `driversPassHtml` `:33657-33679`)
- Modify: `webui/static/css/style.css` (`:14486-14549`), `webui/static/css/theme-cyberpunk.css`, `webui/templates/index.html` (`?v=`)
- Test: `tests/test_drivers_ui.py` (`WORKBENCH` `:519-520`, `test_the_banner_is_red_only_when_the_box_stands_in_the_workbench_posture` `:523-544`, `test_makemeppl_in_the_posture_means_loaded_and_not_registered` `:547-558`)

**Interfaces:**
- Consumes:
  - `driver_posture.SWITCHES`. Der Test liest sie und vergleicht sie mit der JS-Tabelle.
  - `/api/posture.stance`, wenn vorhanden; sonst rechnet das JS selbst.
- Produces:
  - `DRIVER_POSTURE` mit `{key, label, words, workbench, group}`;
  - `driverPostureStance(posture)` liefert einen der vier Werte aus `driver_posture.STANCES` mit derselben Reihenfolge der Entscheidung;
  - `data-stance="capable"` am Banner.

Sätze, wörtlich:
- `workbench`: *"This box stands in the workbench posture: {visible}. A sample detonated now sees this and behaves differently, and its result carries the posture."*
- `capable`: *"This box can do workbench work: {capable}. A sample sees none of this; nothing is switched that it could read."*
- `unread`: *"Whether a sample would see a difference is not known: {unread} could not be read, and a switch nothing read is not \"off\"."*
- `detonation`: bleibt wie bisher.

`{…}` ist die Liste der `means`-Texte aus Task 2, mit „; " verbunden. Das
Dossier („Taken in the workbench posture: …") nennt nur `visible`-Schalter;
`capable` lautet dort „Taken on a box that could do workbench work: …".

- [ ] **Step 1: Failing tests schreiben und die drei Plan-A-Tests umschreiben**

```python
def test_the_js_table_and_the_python_table_agree():
    assert js_posture_table() == {k: (v["group"], v["workbench"]) for k, v in driver_posture.SWITCHES.items()}

@pytest.mark.parametrize("name", ["testsigning", "kernel_debug", "makemeppl"])
def test_only_a_switch_a_sample_sees_turns_the_banner_red(name):
    html = banner(dict(DETONATION, **{name: True}))
    assert 'data-stance="workbench"' in html and "behaves differently" in html

@pytest.mark.parametrize("name,value", [("secure_boot", False), ("hvci", False), ("blocklist", False)])
def test_a_switch_that_only_allows_is_capable_and_not_red(name, value):
    html = banner(dict(DETONATION, **{name: value}))
    assert 'data-stance="capable"' in html and "behaves differently" not in html

def test_the_real_box_is_not_red():                                       # Review Focus 1
    assert 'data-stance="capable"' in banner(NORMAL)

def test_the_capable_colour_is_in_both_sheets_and_is_neither_red_nor_success():
    ...
```

- [ ] **Step 2: Tests laufen lassen, Fehlschlag prüfen**
- [ ] **Step 3: Tabelle, Haltung, Sätze, CSS (`--drivers-posture-capable` in beiden Sheets), `?v=` (`style.css` 112, `theme-cyberpunk.css` 44, `app.js` 190), Ratchet**
- [ ] **Step 4: `node --check webui/static/js/app.js && .venv/bin/python -m pytest tests/test_drivers_ui.py tests/test_frontend.py -q --timeout=25 --timeout-method=thread`**
- [ ] **Step 5: Commit**

```bash
git commit -m "fix(drivers): the posture banner turns red only for what a sample can see"
```

---

### Task 4: `/api/submit` verweigert in der Werkbank-Haltung, und jede Submission trägt ihre Haltung

**Files:**
- Modify: `webui/app.py` (`api_submit` `:4266-4290`, `_submit_isolated` `:4178-4203`, `_submit_run` `:4293-4458`, `_record_submission` `:891-962`, `api_detonation_results` `:4514-…`)
- Modify: `docs/api.md` (Zeile `/api/submit` `:29`), `webui/templates/index.html` (Hilfe-Zeile `:1949`)
- Test: `tests/test_drivers_api.py` (neuer Abschnitt „Submit and the posture"), `tests/test_docs.py` (Submit-Zeilen-Test `:242-252`)

**Interfaces:**
- Consumes: `driver_posture.stance`, `compact`, `refusal`; `_posture()`.
- Produces:
  - `_submit_posture_refused(form) -> Response | None`, aufgerufen in `api_submit` **vor** `_submit_network_mode`;
  - die Submission-Felder `posture` (Form `compact`) und `posture_acknowledged`;
  - `submission_posture` in der Antwort von `/api/detonation/results`, `None`, wenn keine Submission gefunden wird.

- [ ] **Step 1: Failing tests schreiben**

```python
def test_submit_in_the_workbench_posture_without_acknowledgement_is_409(tdc, client, monkeypatch):
    monkeypatch.setattr(tdc, "_posture", lambda: dict(NORMAL, testsigning=True))
    r = submit(client, b"MZ...")
    assert r.status_code == 409
    d = r.get_json()
    assert d["posture_refused"] is True and d["visible"] == ["testsigning"] and "watermark" in d["error"]
    assert tdc._load_submissions() == [] and no_file_was_kept(tdc)

@pytest.mark.parametrize("value", ["1", "true", "YES", "on"])
def test_an_acknowledged_submission_goes_through_and_says_so(tdc, client, monkeypatch, value):
    ...  # posture_acknowledged True, posture.stance == "workbench"

def test_the_normal_box_needs_no_acknowledgement(tdc, client, monkeypatch):      # Review Focus 1
    ...  # NORMAL -> kein 409; submission.posture.stance == "capable"

def test_an_unread_switch_does_not_refuse_but_is_named(tdc, client, monkeypatch): # Review Focus 2
    ...  # kernel_debug None -> kein 409; submission.posture.unread == ["kernel_debug"]

def test_the_posture_is_checked_before_the_network_mode(tdc, client, monkeypatch): # Review Focus 4
    ...  # Werkbank + netmode=isolated: die Antwort ist posture_refused, nicht 400 oder busy

def test_an_isolated_submission_carries_its_posture(tdc, client, monkeypatch):
    ...

def test_the_results_name_the_posture_of_their_submission(tdc, client, monkeypatch):
    ...  # /api/detonation/results?sha256=…&pid=… -> submission_posture.stance
```

Die Submit-Zeile in `docs/api.md` und in der Hilfe nennt `acknowledge_posture`
und `posture_refused`. `test_the_submit_row_names_the_network_mode_in_the_reference_and_in_the_help`
bekommt beide als weitere Teile.

- [ ] **Step 2: Tests laufen lassen, Fehlschlag prüfen**
- [ ] **Step 3: Gate, Felder und Ergebnis-Schlüssel implementieren; Zeilen in Doku und Hilfe**
- [ ] **Step 4: Tests laufen lassen (dazu `tests/test_net_ui.py`, `tests/test_firewall_api.py`, `tests/test_syscalls.py -k submit`, `tests/test_docs.py`)**
- [ ] **Step 5: Commit**

```bash
git commit -m "feat(submit): refuse a detonation in the workbench posture unless it is acknowledged, and keep the posture on every submission"
```

---

### Task 5: Der Submit-Tab warnt und fragt genau einmal

**Files:**
- Modify: `webui/templates/index.html` (`#tab-submit` `:1660-1694`, neues `#submit-posture` über `.submit-form`, `?v=`)
- Modify: `webui/static/js/app.js` (`submitSample` `:9517-9570`, Tab-Anzeige in `switchTab`, Ergebnisansicht der Detonation)
- Modify: `webui/static/css/style.css`, `theme-cyberpunk.css` (falls eine Klasse dazukommt)
- Test: `tests/test_net_ui.py` (Submit-Hilfen `:1347-1352`) oder eine neue `tests/test_submit_posture_ui.py` nach dem node-Muster von `tests/test_drivers_ui.py`

**Interfaces:**
- Consumes: `GET /api/posture` (`stance`, `visible`), die `409`-Antwort aus Task 4, `submission_posture`.
- Produces:
  - `submitPostureHtml(posture)` und `submitLoadPosture()`, aufgerufen beim Öffnen des Tabs;
  - in `submitSample`: bei `409` mit `posture_refused` ein `confirm()` mit dem `error`-Text; nach Ja genau **ein** erneuter Versuch mit `acknowledge_posture=1`; nach Nein ein sichtbarer Hinweis;
  - eine Zeile „Detonated in the workbench posture: …" in der Ergebnisansicht, wenn `submission_posture.stance == "workbench"`.

- [ ] **Step 1: Failing tests schreiben**

```python
def test_the_submit_tab_warns_in_the_workbench_posture_and_is_quiet_otherwise(): ...
def test_a_refused_submission_asks_once_and_resends_with_the_acknowledgement():     # Review Focus 4
    log = run_submit(answers=[409_posture, 202], confirm=True)
    assert [c["acknowledge_posture"] for c in log.posts] == [None, "1"]
def test_a_second_refusal_after_the_acknowledgement_does_not_loop():
    log = run_submit(answers=[409_posture, 409_posture], confirm=True)
    assert len(log.posts) == 2
def test_declining_says_nothing_was_detonated(): ...
def test_the_busy_409_is_not_mistaken_for_the_posture(): ...
def test_the_result_names_the_workbench_posture_it_was_detonated_in(): ...
def test_hostile_text_in_the_refusal_is_escaped(): ...
```

- [ ] **Step 2: Tests laufen lassen, Fehlschlag prüfen**
- [ ] **Step 3: Markup, JS, `?v=` (`app.js` 191, CSS wenn berührt), Ratchet**
- [ ] **Step 4: `node --check` und Tests**
- [ ] **Step 5: Commit**

```bash
git commit -m "feat(submit): the Submit tab warns in the workbench posture and asks once before it detonates"
```

---

### Task 6: MCP — `tdc_posture` und die Quittung

**Files:**
- Modify: `mcp/server.py` (`tdc_submit_file` `:540-562`, neues `tdc_posture`)
- Modify: `docs/api.md` (MCP-Liste, Zähler „(53 tools"), `webui/templates/index.html` (Zähler `:1929`)
- Test: `tests/test_mcp.py`

**Interfaces:**
- Produces:
  - `tdc_posture() -> str`: Haltung, die sechs Schalter mit Gruppe und `means`, ungelesene mit Grund;
  - `tdc_submit_file(file_path: str, target: str = "both", acknowledge_posture: bool = False) -> str`.

- [ ] **Step 1: Failing tests schreiben**

```python
def test_tdc_posture_names_the_stance_and_every_switch(fake_api): ...
def test_tdc_posture_on_the_normal_box_says_capable_and_that_a_sample_sees_nothing(fake_api): ...
def test_a_refused_submission_is_text_naming_the_switches_not_an_exception(fake_api_409_posture):
    out = tdc_submit_file("C:/s.exe")
    assert "workbench" in out and "testsigning" in out and "acknowledge_posture=True" in out
def test_the_acknowledgement_is_sent_as_a_form_field(fake_api): ...
def test_there_is_still_no_mcp_tool_that_changes_the_posture():
    assert not {"tdc_set_posture", "tdc_workbench"} & mcp_tool_names()
```

- [ ] **Step 2: Tests laufen lassen, Fehlschlag prüfen**
- [ ] **Step 3: Werkzeuge, Doku-Liste, Zähler 52 → 53**
- [ ] **Step 4: `.venv/bin/python -m pytest tests/test_mcp.py tests/test_docs.py -q --timeout=25 --timeout-method=thread`**
- [ ] **Step 5: Commit**

```bash
git commit -m "feat(mcp): tdc_posture, and a submission an agent must acknowledge in the workbench posture"
```

---

### Task 7: `scripts/set-workbench-mode.ps1`

**Files:**
- Create: `scripts/set-workbench-mode.ps1`
- Modify: `scripts/deploy-utm.py` (`SCRIPT_FILES` `:135-140`), `Makefile` (`deploy:` `:392-394`), `make.ps1` (`'deploy'` `:491`)
- Test: `tests/test_workbench_scripts.py`, `tests/test_tool_update_scripts.py` (`test_scripts_reach_the_vm` `:88-104`, Namensliste erweitern)

**Interfaces:**
- Produces: `set-workbench-mode.ps1 [-On | -Off | -Status] [-Reboot]`. Ohne Schalter verhält es sich wie `-Status`.

Was es tut:
- **`-Status`**:
  - liest `UEFISecureBootEnabled` und `VulnerableDriverBlocklistEnable` aus der Registry, wie `/api/posture`;
  - liest HVCI über `Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard`;
  - druckt `bcdedit /enum {current}` **roh** und gefiltert auf die Zeilen `testsigning` und `debug`. Es parst nichts, weil die Ausgabe lokalisiert ist.
- **`-On`**:
  - bricht mit **Exit 1** ab, **bevor** etwas geschrieben wird, wenn Secure Boot an ist. Die Meldung nennt `make workbench-prep` auf dem Host.
  - Sonst sagt es vorher jede Änderung an und setzt dann `bcdedit /set testsigning on`, `bcdedit /debug on`, `bcdedit /dbgsettings local` und `VulnerableDriverBlocklistEnable = 0`.
  - Es druckt, dass ein Neustart nötig ist. Neu gestartet wird nur mit `-Reboot`.
- **`-Off`**: macht die vier Änderungen rückgängig (`testsigning off`, `/debug off`, Blocklist `1`), ebenfalls ohne Neustart außer mit `-Reboot`.
- Kein Haus-Marker `tdc-release.txt`, denn es ist kein Installer. ARM64 wird, wenn überhaupt, nur aus der Registry bestimmt.

- [ ] **Step 1: Failing tests schreiben**

```python
def test_without_on_or_off_nothing_is_written():                         # Review Focus 5
    # Jede schreibende Zeile (bcdedit /set, bcdedit /debug, bcdedit /dbgsettings,
    # Set-ItemProperty, New-ItemProperty, Restart-Computer) steht in einem -On- oder -Off-Zweig.
    assert writes_outside_branches(read("scripts/set-workbench-mode.ps1")) == []

def test_on_refuses_before_any_write_when_secure_boot_is_on():
    # Textprüfung: der Secure-Boot-Abbruch mit exit 1 steht vor der ersten schreibenden Zeile des -On-Zweigs
    ...

def test_the_script_never_parses_bcdedit_output(): ...     # kein -match/-like/Select-String auf bcdedit-Ausgabe
def test_the_script_reaches_the_vm_by_name(): ...          # deploy-utm, Makefile deploy, make.ps1 deploy
def test_the_script_parses():  ...                         # pwsh-Parser; skip ohne pwsh, wie tests/test_driver_scripts.py:428-436

@pytest.mark.skipif(not shutil.which("pwsh"), reason="pwsh is not installed")
def test_status_runs_with_stubbed_commands_and_calls_no_writer(tmp_path): ...
```

- [ ] **Step 2: Tests laufen lassen, Fehlschlag prüfen**
- [ ] **Step 3: Skript schreiben, an den drei Deploy-Pfaden nennen**
- [ ] **Step 4: Tests laufen lassen (dazu `tests/test_tool_update_scripts.py`, `tests/test_docs.py`)**
- [ ] **Step 5: Commit**

```bash
git commit -m "feat(scripts): set-workbench-mode.ps1 switches the posture, and refuses while Secure Boot is on"
```

---

### Task 8: `make workbench-prep` auf dem Host

**Files:**
- Create: `scripts/workbench-prep-utm.py`
- Modify: `Makefile` (`.PHONY: workbench-prep`, Ziel mit `##`-Hilfe), `make.ps1` (`ValidateSet` `:21-28`, Fall `'workbench-prep' {`), `docs/installation.md` (Tabelle `:54-76`)
- Test: `tests/test_workbench_scripts.py`

**Interfaces:**
- Produces: `scripts/workbench-prep-utm.py [--bundle PATH] [--vm-name NAME]`, read-only.
  - Es sucht das Bundle `<name>.utm/config.plist` unter `~/Library/Containers/com.utmapp.UTM/Data/Documents/` (Standardname `Transportable Detonation Chamber`, Variable `UTM_VM` im Makefile).
  - Es liest mit `plistlib` die Schlüssel `Backend`, `QEMU/UEFIBoot`, `QEMU/TPMDevice`, `System/Architecture`.
  - Es druckt den Befund und die Schritte von Hand.
  - Exit 0, wenn es nichts zu tun gibt (TPM aus); 2, wenn ein Schritt von Hand nötig ist; 1, wenn kein Bundle gefunden wurde, mit dem gesuchten Pfad.
- `make workbench-prep`:
  - auf Darwin `python3 scripts/workbench-prep-utm.py`;
  - sonst (Hyper-V) `Stop-VM -Name DetonationChamber`, `Set-VMFirmware -VMName DetonationChamber -EnableSecureBoot Off`, `Start-VM`, danach der Hinweis auf `set-workbench-mode.ps1 -On` im Gast.
  - `make.ps1` tut dasselbe für Hyper-V.

Ausgabe von Hand, wörtlich in dieser Reihenfolge:
1. einen Snapshot anlegen: VM aus, dann `qemu-img snapshot -c tdc-before-workbench "<qcow2>"`, den Pfad aus dem Bundle;
2. im Gast `manage-bde -status C:` prüfen, denn ist BitLocker an, kann das Abschalten des TPM eine Wiederherstellung verlangen;
3. in UTM die VM ausschalten → Bearbeiten → QEMU → „TPM 2.0 Device" aus;
4. starten, dann im Gast `C:\tdc\scripts\set-workbench-mode.ps1 -Status` – es muss Secure Boot aus melden; tut es das nicht, war das TPM nicht der Grund, und `-On` verweigert weiter;
5. `set-workbench-mode.ps1 -On`, dann neu starten.

- [ ] **Step 1: Failing tests schreiben**

```python
def test_a_bundle_with_a_tpm_needs_a_step_by_hand(tmp_path):
    out, code = run_prep(write_plist(tmp_path, TPMDevice=True))
    assert code == 2 and "TPM" in out and "manage-bde" in out and "qemu-img snapshot" in out

def test_a_bundle_without_a_tpm_has_nothing_to_do(tmp_path): ...       # exit 0
def test_no_bundle_names_where_it_looked(tmp_path): ...                 # exit 1, Pfad im Text
def test_the_prep_never_writes_the_bundle(tmp_path): ...                # mtime und Inhalt unverändert
def test_workbench_prep_is_a_target_of_both_makes_and_in_the_table(): ...
```

- [ ] **Step 2: Tests laufen lassen, Fehlschlag prüfen**
- [ ] **Step 3: Skript, Ziele, Tabellenzeile**
- [ ] **Step 4: Tests laufen lassen (dazu `tests/test_docs.py`)**
- [ ] **Step 5: Commit**

```bash
git commit -m "feat(make): workbench-prep - Secure Boot off on Hyper-V, and on UTM what to do by hand and why"
```

---

### Task 9: Doku der Haltung

**Files:**
- Modify:
  - `docs/drivers.md`: Abschnitt *The posture of the box* `:204-223`, plus ein neuer Abschnitt *Switching to the workbench posture*;
  - `docs/api-drivers.md`: `GET /api/posture` `:102`, *What is not here* `:430-437`;
  - `docs/configuration.md`: *Security Notes*, Snapshot `:153`;
  - `docs/setup.md`: ARM64-Tabelle `:107`;
  - `README.md`: DRIVERS-Zeile `:288`, *Security Notes* `:392-401`.
- Test: `tests/test_docs.py` (bestehende Tests müssen grün bleiben)

- [ ] **Step 1: Schreiben**

Die Doku sagt:
- **Die zwei Gruppen:** die Tabelle aus Entscheidung 1, mit `means` und den vier Haltungen.
- **Submit:** dass `/api/submit` in `workbench` ohne Quittung verweigert, und was MCP-Clients senden.
- **Werkzeuge:** dass `set-workbench-mode.ps1` und `make workbench-prep` die einzigen Wege sind.
- **UTM:** der TPM- und Secure-Boot-Zusammenhang, mit BitLocker-Warnung und dem `qemu-img snapshot`-Schritt.
- **Hyper-V:** der Ablauf mit `Set-VMFirmware`.
- **Was noch fehlt:** Laden und Effekt-Diff kommen mit Plan C2. Die Sätze „Switching the box into that posture is not part of this release" und „Nothing here loads…" werden präzisiert: Wechseln geht jetzt, Laden noch nicht.

Die README bleibt unter 500 Zeilen und bei ihren Abschnitten; ein Satz in
*Security Notes* verlinkt den neuen Doku-Abschnitt.

- [ ] **Step 2: Die ganze Suite**

Run: `node --check webui/static/js/app.js && .venv/bin/python -m pytest -q --timeout=25 --timeout-method=thread --ignore=tests/test_rizin.py`
Expected: grün bis auf den bekannten `test_firewall_api`-Fall

- [ ] **Step 3: Commit**

```bash
git commit -m "docs(drivers): the posture in two groups, the submit acknowledgement, and how to switch a box"
```
