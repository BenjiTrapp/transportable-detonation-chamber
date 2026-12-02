# Statische Treiber-Analyse und Rizin-Funde — Implementierungsplan (Plan B von 5)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Jeder Treiber-Record bekommt echte statische Funde — sofort beim
Inventar aus Importtabelle und Strings, auf Anforderung aus dem Code über
Rizin — jeder mit Adresse, im Dossier mit `Open in Rizin`, im RIZIN-Tab als
Panel `FINDINGS`.

**Architecture:** Zwei Pässe in zwei reinen Modulen. `webui/driver_static.py`
liest mit `pefile` Importe, Strings und die Signaturkette und läuft im Inventar
für jede Datei mit (billig). `webui/driver_code.py` wertet die JSON-Antworten
einer Rizin-Sitzung aus (`DriverEntry`, `MajorFunction`, IOCTL-Handler,
IOCTL-Codes) und läuft pro Treiber über eine eigene Route mit einer **eigenen**
Rizin-Instanz. Das Ergebnis des Code-Passes liegt in einem eigenen Store unter
dem SHA-256 und wird beim Lesen mit dem Record zusammengeführt, nie in ihn
hineingeschrieben.

**Tech Stack:** Python 3.12, Flask, `pefile`, `cryptography`, Rizin 0.9 (über
`rizin_sessions`), Vanilla JS, pytest, node.

**Spec:** `docs/superpowers/specs/2026-11-30-driver-workbench-design.md`
(Abschnitte 4 und 5, dazu *Nicht-Ziele*, *Anti-Ziele*, *Rahmenbedingungen*,
*Dem Builder überlassen*, *Architektur ist ein Parameter*; aus Abschnitt 9 die
Kopie-statt-Original-Regel, aus 10 die Route `analyze`, aus 11
`tdc_driver_analyze`). Die Grundlagenerhebung mit allen Zeilennummern:
`.superpowers/sdd/plan-b-groundwork.md` — **zuerst lesen**, sie ersetzt die
Codesuche. Die Zeilennummern des Designs sind veraltet (Erhebung §0).

## Nicht in diesem Plan

Haltungswechsel, Laden, Effekt-Diff (Plan C), kd (Plan D), PPL (Plan E).
Dynamische Befunde sind `MemoryFinding`s und gehören Plan C. Keine Upload-UI im
DRIVERS-Tab: ein mitgebrachtes `.sys` kommt über den bestehenden RIZIN-Upload
nach `RIZIN_UPLOAD_DIR` und wird per Pfad analysiert (Route und MCP). Der
DRIVERS-Screenshot aus Design §13 bleibt offen — er braucht eine Box mit echten
Treibern; das steht in der Übergabe, nicht still weg.

## Entscheidungen, die dieser Plan festschreibt

Die acht offenen Fragen der Erhebung (§7), entschieden. Jede Aufgabe setzt sie
voraus.

1. **pefile oder Rizin, pro Fund-Typ:**

   | Fund-Typ | Pass | Grundlage | `address` |
   |---|---|---|---|
   | `memory_primitive` | Import | Importname; `ZwMapViewOfSection` nur zusammen mit dem String `\Device\PhysicalMemory` | IAT-Eintrag; beim `ZwMapViewOfSection`-Fall der String |
   | `process_primitive` | Import | Importname | IAT-Eintrag |
   | `model_primitive` | Import | Importname | IAT-Eintrag |
   | `permissive_device` | Import | SDDL-String im Image, sonst `IoCreateDevice` ohne SDDL-String | String bzw. IAT-Eintrag von `IoCreateDevice` |
   | `no_access_check` | Import | Primitive importiert, keine der Prüfungen importiert | IAT-Eintrag der ersten Primitive |
   | `driver_entry` | Code | `entry0`, einmal einem Tail-`jmp` gefolgt; die `MajorFunction`-Stores darin | die Funktion `DriverEntry` |
   | `ioctl_dispatch` | Code | Store nach `MajorFunction[IRP_MJ_DEVICE_CONTROL]` | der Handler |
   | `ioctl_code` | Code | Immediates, die der Handler vergleicht | die vergleichende Instruktion |

   **`signature` ist kein Flag** (vom Nutzer entschieden): die Zertifikatstabelle
   liegt außerhalb jeder Sektion, Rizin kann nicht dorthin springen, und ein
   Fund ohne Adresse ist laut Anti-Ziel eine Behauptung. Die Signaturfakten
   (Kette, Gültigkeitsfenster, Hash-Algorithmen, Zeitstempel, Widerruf „nicht
   geprüft") erweitern `record["signature"]` und erscheinen in IDENTITY.

   **`ioctl_code` nur im Handler** (vom Nutzer entschieden): kein roher
   Byte-Scan über das ganze Image. Der „Byte"-Anteil ist die
   `CTL_CODE`-Dekodierung. Ohne gefundenen Handler gibt es keinen IOCTL-Fund,
   sondern eine benannte Grenze.

2. **`flag_count` bleibt auf der Zeile ein `int`.** Die zwei Felder, die
   `app.js:32532-32536` verlangt, heißen **`static`** (was gemessen wurde:
   `"none"` | `"imports"` | `"code"`) und **`flag_severity`**
   (`{"high": int, "medium": int, "low": int}`). Der Name `flag_count` für ein
   Dict bleibt `/api/file/pe` vorbehalten. Die Zelle zeigt `–` genau bei
   `static == "none"`, sonst die Zahl, **auch 0**.
3. **Import-Pass im Inventar, Code-Pass auf Anforderung.** Der Import-Pass
   hängt in `driver_record._record` (die Bytes sind dort schon gelesen) und
   kostet einen `pefile`-Parse des Import-Verzeichnisses plus `bytes.find` je
   Datei. Der Code-Pass ist `POST /api/drivers/analyze`, ein Treiber pro
   Aufruf, eine Analyse zur Zeit.
4. **Der Code-Pass schreibt nie in den Record.** Er liegt unter
   `drvcode_<sha256>` in `_driver_code` (eigener `_ResultStore`) mit eigenem
   `analyzed_at` und eigener `posture`; `_driver_store` bleibt unverändert
   „ersetzen, nie mergen". Beim Lesen fügt `_driver_with_code(record)` beides
   zusammen. Statische Fakten hängen an den Bytes, nicht an der Haltung — ein
   späteres Inventar derselben Bytes behält den Code-Pass, eine geänderte Datei
   (anderer SHA-256) erbt nichts.
5. **Der Katalog trägt keine `Imports`** (0 von 2430, Commit `f179b79`). Nichts
   in diesem Plan liest `CatalogEntry.imports`.
6. **Heimat der Funde:** STATIC zeigt sie vollständig (Beleg, Adresse,
   `Open in Rizin`, Code-Pass-Knopf), FINDINGS listet sie zusätzlich eine Zeile
   je Fund, laut zuerst — Design §1 („alle Funde des gewählten Objekts"). Der
   JSON-Dump in `driversFindingsHtml` (`app.js:32802-32807`) verschwindet.
7. **Kopie und Preset:** `_driver_rizin_copy(path, sha256)` legt
   `<sha256[:16]>_<stem>.sys` in `RIZIN_UPLOAD_DIR` ab, nach dem Muster von
   `_rizin_export` (`app.py:6716-6805`: `mkstemp` + `os.replace`, Hash der Kopie
   gegen den Record geprüft). Die Kopie besitzt niemand: jedes
   `Open in Rizin` und jeder Code-Pass legt sie neu an, wenn sie fehlt oder
   nicht passt, also schadet `_rizin_prune_uploads` nicht. Das
   `DriverEntry`-Preset macht der RIZIN-Tab im Browser: kennt
   `/api/drivers/<sha256>` einen `driver_entry`-Fund, springt er nach dem
   Öffnen dorthin. Rizin lernt nichts dazu.
8. **Severity:** die `severity` einer Zeile bleibt die BYOVD-Leiter
   (`driver_record._severity`) und allein bestimmt die Listenordnung. Ein
   `high`-Flag sortiert nichts um. In LOGS trägt jedes Fund-Ereignis die
   Severity **seines** Flags; das erste Ereignis eines Records bleibt
   `driver_found`, weil `_driver_severity` (`app.py:17890-17900`) es per Index
   0 liest.

Dazu eine Tatsache, die das Design übersieht: **`IoCreateDeviceSecure` kommt
aus `wdmsec.lib` und wird statisch gelinkt** — es steht in keiner
Importtabelle, ein sicher angelegtes Gerät importiert also ebenfalls
`IoCreateDevice`. Die Import-Hälfte „`IoCreateDevice` statt
`IoCreateDeviceSecure`" aus Design §4 ist so nicht prüfbar und würde jeden
sauberen Treiber anklagen. Der Plan stützt `permissive_device` deshalb auf den
SDDL-String (den `wdmsec` im Image braucht) und nennt den Rest
`needs_corroboration`.

## Global Constraints

- **Die Doktrin:** ein Urteil benennt, worauf es beruht (`evidence.why`,
  `evidence.basis`), und behauptet nie, was es nicht geprüft hat. Was nicht
  geprüft wurde, steht als Satz in `limits` des Passes.
- **Kein Fund ohne Adresse.** Jedes Flag hat `address` als `hex(va)`
  kleingeschrieben (`"0x140001010"`), mit
  `ImageBase <= va < ImageBase + SizeOfImage`. Kein VA → kein Flag, dafür eine
  Zeile in `limits`.
- **Die Flag-Form** ist die von `/api/file/pe` (`app.py:12750-12778`), erweitert:
  ```
  {type, severity: "high"|"medium"|"low", detail: str, address: "0x…",
   evidence: {why: str, basis: "import"|"string"|"code", …},
   needs_corroboration: True   # nur wo wahr, sonst fehlt der Schlüssel
  }
  ```
  `category` entfällt. Statische Flags erreichen **nicht** das Verdict, nichts in
  `memory_evidence.py` liest sie. Kein viertes Fund-Vokabular.
- **Ein Pass-Zustand** hat überall dieselbe Form:
  `{"state": "done"|"skipped"|"failed"|"not_run", "detail": str|None,
  "limits": [str], "analyzed_at": str|None, "posture": dict|None}` —
  `record["static"] = {"imports": Pass, "code": Pass}`.
- **Rizin-Disziplin:** der Code-Pass nutzt nur Kommandos, die
  `rizin_sessions.check_console_command` zulässt (`session.json` prüft das
  nicht selbst — Erhebung §2.1), ein Test hält jedes ausgegebene Kommando
  dagegen. Kein Kommando wird freigeschaltet, `rizin_sessions.py` bleibt
  unverändert.
- **Nie die geteilte Rizin-Instanz.** `_get_rizin()` hält höchstens drei
  Sitzungen und evictet die älteste (`rizin_sessions.py:4355-4361`); dieselbe
  Datei in einem zweiten „Tab" *verschiebt* die Sitzung des Nutzers
  (`SessionMoved`). Der Code-Pass hat seine eigene
  `RizinSessions(max_sessions=1, projects_dir=DRIVER_RIZIN_PROJECTS)` und
  schließt seine Sitzung immer.
- **`_readable_roots()` bleibt unangetastet.** Rizin öffnet nur die Kopie in
  `RIZIN_UPLOAD_DIR`; ein Pfad an `analyze` geht durch `_readable_path`.
- **Architektur ist ein Parameter:** der Import-Pass ist architekturfrei. Der
  Code-Pass kennt x64 und ARM64 (`MajorFunction` bei `0x70`, 8 Byte je
  Eintrag, `DriverObject` in `rcx` bzw. `x0`). Für x86 und jede andere
  Architektur ist das Ergebnis `state: "done"` mit der Grenze
  `"no MajorFunction pattern for <arch> in this release; driver_entry is the entry point only"`,
  nie „nicht unterstützt".
- Reine Logik in `webui/driver_*.py`, importierbar ohne Flask und ohne Windows.
  Win32 nur per ctypes (dieser Plan braucht keins).
- **Jedes neue `webui/*.py` an fünf Stellen:** `scripts/deploy-utm.py`
  (`WEBUI_FILES`), `Makefile` `deploy:` **und** `deploy-app:` (neben
  `driver_record.py`, `:379` und `:458`), `make.ps1` `'deploy'` **und**
  `'deploy-app'` (`:463` und `:557`). Die zwei `deploy-app`-Stellen prüft kein
  Test. Dazu eine Zeile im `## File Structure`-Baum von
  `docs/troubleshooting.md` (bei `:493-496`), die
  `test_the_file_tree_names_every_web_ui_module` erzwingt.
- Neue Routen bekommen ihre Zeile in **`docs/api.md`** (bei den Drivers-Zeilen
  `:160-163`), die Prosa in `docs/api-drivers.md`. Nicht die README.
- MCP-Zähler: `docs/api.md` „(N tools" und
  `index.html` `<code>mcp/server.py</code>, N tools` gehen von **51 auf 52**.
- Asset-`?v=` bumpen, wenn `app.js` oder CSS sich ändert, und die Minima in
  `tests/test_drivers_ui.py:257-265` (`test_the_assets_moved_on`) mitziehen;
  `theme-layout.css?v=14` bleibt 14.
- Jede neue Funktion und Konstante im DRIVERS-Block von `app.js` kommt in die
  geschlossenen Listen von `tests/test_drivers_ui.py:49-63`; im RIZIN-Block in
  `RIZIN_FUNCTIONS`/`RIZIN_CONSTS` von `tests/test_rizin_ui.py:99-172`.
- Testkommando lokal:
  `.venv/bin/python -m pytest -q --timeout=25 --timeout-method=thread` (ohne die
  Flags hängt die Suite). Im Haupt-Checkout zuerst
  `python3.12 -m venv .venv` und
  `.venv/bin/pip install -r requirements-dev.txt -r webui/requirements.txt -r mcp/requirements.txt`.
  Bekannt und nicht von hier: `tests/test_firewall_api.py::test_a_way_out_that_will_not_close_is_retried_recorded_and_shown`
  scheitert in einem venv; ein `tests/test_rizin.py`-Timeout kann an `pwsh`
  liegen.
- `node --check webui/static/js/app.js` muss durchlaufen.

## Review Focus

Fünf Eingaben, die das Design voraussetzt, ohne sie zu nennen. Jede hat ihren
Test in der Aufgabe, die den Code besitzt:

1. **Ein Treiber, der `MmGetSystemRoutineAddress` importiert**, kann jede
   Prüfung zur Laufzeit holen: kein `no_access_check`, stattdessen die Grenze
   „resolves kernel routines at run time; the import table is not the whole
   list". Sonst klagt die Werkbank genau die Treiber falsch an, die am
   genauesten hinschauen. → Task 1.
2. **Ein sauber angelegtes Gerät** (`IoCreateDevice` importiert, SDDL
   `D:P(A;;GA;;;SY)(A;;GA;;;BA)` im Image) ergibt **kein**
   `permissive_device`. → Task 1.
3. **Ein gespeicherter Record von vor Plan B** (`flags: []`, kein `static`)
   liest sich als `static: "none"` und zeigt `–`, nie `0`. → Task 3.
4. **Inventar nach einem Code-Pass, und eine geänderte Datei:** dieselben Bytes
   behalten Code-Funde und beide Zeitstempel; eine Datei, deren Bytes nicht
   mehr zum Record passen, verweigert `analyze` mit 409 statt fremde Funde
   anzuhängen. → Task 5.
5. **KMDF-Treiber oder ein `DriverEntry` ohne erkennbaren Store:** kein
   `ioctl_dispatch`, kein `ioctl_code`, und die Grenze sagt, warum — ein leerer
   Code-Pass darf nicht als „bietet keine IOCTLs" lesbar sein. → Task 4.

---

## Dateien

| Datei | Verantwortung |
|---|---|
| `webui/driver_static.py` (neu) | Import-Pass, String-Scan, Signaturfakten, die Flag-Form |
| `webui/driver_code.py` (neu) | Code-Pass über Rizin-Antworten, `CTL_CODE`-Dekodierung |
| `webui/driver_record.py` | `_record` ruft den Import-Pass und die Signaturfakten; `static`; Fund-Ereignisse für LOGS |
| `webui/app.py` | Zeilenfelder, Code-Store, Join, die zwei Routen, eigene Rizin-Instanz, Kopie |
| `webui/templates/index.html`, `webui/static/js/app.js`, `webui/static/css/style.css`, `theme-cyberpunk.css` | STATIC, FINDINGS, Zeilenzelle, IDENTITY-Signatur, RIZIN-Dock `FINDINGS` |
| `mcp/server.py` | `tdc_driver_analyze`, Funde in `tdc_driver_report` und `tdc_drivers_list` |
| `tests/conftest.py` | `make_pe` um `entry` und `executable`; `tdc` um den Code-Store |
| `tests/samples/drivers/make_driver_samples.py`, `capture_rizin_answers.py` (neu), `code_*.sys` und `code_*.answers.json` (neu) | Fixtures, die echten Rizin-Antworten eingefroren |
| `tests/test_driver_static.py`, `tests/test_driver_code.py` (neu); `test_driver_record.py`, `test_drivers_api.py`, `test_drivers_ui.py`, `test_rizin_ui.py`, `test_mcp.py` | Tests |
| `docs/api.md`, `docs/api-drivers.md`, `docs/drivers.md`, `docs/setup.md`, `docs/troubleshooting.md`, `README.md` | Doku |

---

### Task 1: Der Import-Pass

**Files:**
- Create: `webui/driver_static.py`
- Test: `tests/test_driver_static.py`
- Modify: `scripts/deploy-utm.py`, `Makefile` (zwei Stellen), `make.ps1` (zwei Stellen), `docs/troubleshooting.md` (Baum)

**Interfaces:**
- Consumes: nichts aus diesem Plan; `pefile`
- Produces:
  ```python
  MEMORY_PRIMITIVES: dict[str, str]   # api -> severity
  PROCESS_PRIMITIVES: dict[str, str]
  MODEL_PRIMITIVES: dict[str, str]
  ACCESS_CHECKS: tuple[str, ...]
  RUNTIME_RESOLVERS: tuple[str, ...]

  def make_flag(type: str, severity: str, detail: str, address: int, *, why: str,
                basis: str, needs_corroboration: bool = False, **evidence) -> dict
  def flag_severity(flags: list[dict]) -> dict        # {"high","medium","low"} -> int, alle drei immer da
  def sorted_flags(flags: list[dict]) -> list[dict]   # high, medium, low, dann nach address
  def import_pass(data: bytes) -> dict
  ```
  `import_pass` liefert einen Pass-Zustand (Global Constraints) plus
  `"flags": [...]`; `analyzed_at`/`posture` setzt der Aufrufer.

Die Listen, wörtlich:

| Tabelle | Einträge (Severity) |
|---|---|
| `MEMORY_PRIMITIVES` | `MmMapIoSpace` high, `MmMapIoSpaceEx` high, `MmCopyVirtualMemory` high, `MmGetPhysicalAddress` medium, `MmMapLockedPagesSpecifyCache` low |
| `PROCESS_PRIMITIVES` | `PsLookupProcessByProcessId`, `ObOpenObjectByPointer`, `KeStackAttachProcess`, `ZwOpenProcess`, `ZwTerminateProcess` — alle medium |
| `MODEL_PRIMITIVES` | `ZwOpenKey`, `ZwSetValueKey`, `ZwCreateFile`, `ObRegisterCallbacks`, `PsSetCreateProcessNotifyRoutineEx`, `CmRegisterCallback` — alle low |
| `ACCESS_CHECKS` | `SeAccessCheck`, `SeSinglePrivilegeCheck`, `SePrivilegeCheck`, `SeTokenIsAdmin`, `IoIsSystemThread` |
| `RUNTIME_RESOLVERS` | `MmGetSystemRoutineAddress`, `FltGetRoutineAddress` |

`ZwMapViewOfSection` steht in keiner Tabelle: es wird nur zum
`memory_primitive` (high, `basis: "string"`, `address` = der String), wenn
`\Device\PhysicalMemory` (UTF-16LE oder ASCII) in einer Sektion liegt;
`evidence.api` nennt die Funktion, `evidence.string` den String.

`permissive_device`:
- Ein SDDL-String (`D:` gefolgt von `(`-ACEs, UTF-16LE oder ASCII, in einer
  Sektion), der einem Allow-ACE für `WD` (oder `S-1-1-0`) eines von `GA`, `GW`,
  `FA`, `FW` oder eine Hex-Maske mit Schreibbits gibt → high,
  `basis: "string"`, `evidence.sddl`.
- Ein SDDL-String, der `WD` nur Lesen gibt → low.
- `IoCreateDevice` importiert und **kein** SDDL-String im Image → medium,
  `needs_corroboration`, `address` = IAT-Eintrag, `detail` sagt: das Gerät
  bekommt die Standard-DACL, es sei denn, INF oder Klasse setzen eine — was eine
  Datei nicht zeigt.
- Ein SDDL-String, der `WD` nichts gibt → kein Flag.

`no_access_check`: mindestens eine Primitive aus den drei Tabellen importiert,
keine aus `ACCESS_CHECKS`, keine aus `RUNTIME_RESOLVERS` → medium,
`needs_corroboration`, `address` = IAT-Eintrag der ersten Primitive (nach
Tabellenreihenfolge), `evidence.checks_looked_for = list(ACCESS_CHECKS)`, und
`detail` sagt, dass der Dispatch-Pfad selbst nicht gelesen wurde.

- [ ] **Step 1: Failing tests schreiben**

Fixtures per `make_pe(subsystem=1, imports=…, sections=((".rdata", blob),))`
im Test gebaut, kein Binary committet. `iat(pe_bytes, api)` ist ein Testhelfer,
der die VA über `pefile` nachschlägt — der Test rechnet nicht mit, was die
Implementierung rechnet.

```python
def test_a_memory_primitive_is_flagged_at_its_iat_slot():
    data = driver(imports=("MmMapIoSpace", "IoCreateDevice"))
    f = only(import_pass(data)["flags"], "memory_primitive")
    assert f["severity"] == "high" and f["address"] == hex(iat(data, "MmMapIoSpace"))
    assert f["evidence"]["basis"] == "import" and f["evidence"]["why"]

def test_every_flag_has_an_address_inside_the_image():          # Anti-Ziel
    data = driver(imports=ALL_LISTED_APIS, strings=[PHYS_MEM, SDDL_EVERYONE])
    for f in import_pass(data)["flags"]:
        assert inside_image(data, int(f["address"], 16)), f

def test_zw_map_view_of_section_alone_is_no_finding():
    assert not import_pass(driver(imports=("ZwMapViewOfSection",)))["flags"]

def test_zw_map_view_of_section_with_physical_memory_points_at_the_string():
    data = driver(imports=("ZwMapViewOfSection",), strings=["\\Device\\PhysicalMemory"])
    f = only(import_pass(data)["flags"], "memory_primitive")
    assert f["address"] == hex(string_va(data, "\\Device\\PhysicalMemory")) and f["evidence"]["basis"] == "string"

def test_an_sddl_giving_everyone_all_is_a_high_permissive_device():
    data = driver(imports=("IoCreateDevice",), strings=["D:P(A;;GA;;;SY)(A;;GA;;;WD)"])
    f = only(import_pass(data)["flags"], "permissive_device")
    assert f["severity"] == "high" and "needs_corroboration" not in f

def test_a_restrictive_sddl_is_no_permissive_device():           # Review Focus 2
    data = driver(imports=("IoCreateDevice",), strings=["D:P(A;;GA;;;SY)(A;;GA;;;BA)"])
    assert not [f for f in import_pass(data)["flags"] if f["type"] == "permissive_device"]

def test_io_create_device_without_any_sddl_needs_corroboration():
    f = only(import_pass(driver(imports=("IoCreateDevice",)))["flags"], "permissive_device")
    assert f["severity"] == "medium" and f["needs_corroboration"] is True and "INF" in f["detail"]

def test_no_access_check_names_what_it_looked_for():
    f = only(import_pass(driver(imports=("MmMapIoSpace",)))["flags"], "no_access_check")
    assert f["needs_corroboration"] is True and f["evidence"]["checks_looked_for"] == list(ACCESS_CHECKS)

def test_an_imported_check_means_no_no_access_check():
    assert not has(import_pass(driver(imports=("MmMapIoSpace", "SeSinglePrivilegeCheck"))), "no_access_check")

def test_a_runtime_resolver_withholds_the_negative_finding_and_says_why():   # Review Focus 1
    out = import_pass(driver(imports=("MmMapIoSpace", "MmGetSystemRoutineAddress")))
    assert not has(out, "no_access_check")
    assert any("MmGetSystemRoutineAddress" in line for line in out["limits"])

def test_a_string_outside_every_section_is_no_finding_but_a_limit():
    data = driver(imports=("ZwMapViewOfSection",), overlay="\\Device\\PhysicalMemory")
    out = import_pass(data)
    assert not out["flags"] and out["limits"]

def test_not_a_pe_is_skipped_with_a_reason():
    out = import_pass(b"MZ")
    assert out["state"] == "skipped" and out["detail"] and out["flags"] == []

def test_a_user_mode_pe_is_skipped():
    assert import_pass(read_bytes("renamed.sys"))["state"] == "skipped"

def test_tiny_sys_is_read_and_flags_its_io_create_device():
    out = import_pass(read_bytes("tiny.sys"))
    assert out["state"] == "done" and [f["type"] for f in out["flags"]] == ["permissive_device"]

def test_flag_severity_always_has_all_three_keys():
    assert flag_severity([]) == {"high": 0, "medium": 0, "low": 0}

def test_sorted_flags_puts_the_loudest_first():
    assert [f["severity"] for f in sorted_flags([low, high, medium])] == ["high", "medium", "low"]
```

`make_pe` platziert `sections` hinter `.idata`; ein `overlay` hängt Bytes hinter
die letzte Sektion (Testhelfer, kein `make_pe`-Parameter).

- [ ] **Step 2: Tests laufen lassen, Fehlschlag prüfen**

Run: `.venv/bin/python -m pytest tests/test_driver_static.py -q --timeout=25 --timeout-method=thread`
Expected: FAIL, `ModuleNotFoundError: driver_static`

- [ ] **Step 3: `driver_static.py` mit `make_flag`, `flag_severity`, `sorted_flags`, `import_pass` und den fünf Tabellen schreiben**

`pefile.PE(data=data, fast_load=True)`, dann
`parse_data_directories(directories=[IMAGE_DIRECTORY_ENTRY_IMPORT])`; die
IAT-VA ist `imp.address`. Übersprungen wird, was `driver_inventory.identify`
als `kind: "unknown"` liest — der Grund ist dessen `detail`. Strings über
`bytes.find`/`re` auf `section.get_data()`, VA = `ImageBase + section.VirtualAddress + offset`.
Der Modul-Docstring nennt `wdmsec.lib` als Grund für die
`permissive_device`-Regel und die Grenzen der Importtabelle.

- [ ] **Step 4: Tests laufen lassen, Erfolg prüfen**

Run: wie Step 2 → PASS

- [ ] **Step 5: Das Modul an fünf Stellen eintragen und in den Baum von `docs/troubleshooting.md`**

Baum-Zeile: `│   ├── driver_static.py           # DRIVERS tab: a driver's imports and strings read into findings, and its signature chain`

Run: `.venv/bin/python -m pytest tests/test_docs.py -q --timeout=25 --timeout-method=thread` → PASS

- [ ] **Step 6: Commit**

```bash
git add webui/driver_static.py tests/test_driver_static.py scripts/deploy-utm.py Makefile make.ps1 docs/troubleshooting.md
git commit -m "feat(drivers): read a driver's imports and strings into findings with addresses"
```

---

### Task 2: Signaturfakten

**Files:**
- Modify: `webui/driver_static.py`
- Test: `tests/test_driver_static.py`

**Interfaces:**
- Consumes: `cryptography.hazmat.primitives.serialization.pkcs7.load_der_pkcs7_certificates`
- Produces:
  ```python
  def signature_facts(data: bytes, *, signed_at: str | None, now: str) -> dict
  ```
  liefert, immer mit allen Schlüsseln:
  `{"certificates": [{"role": "signer"|"timestamp"|"chain", "subject": str, "issuer": str,
  "not_before": str, "not_after": str, "hash_algorithm": str}],
  "valid_at_signing": bool|None, "expired_now": bool|None, "sha1_only": bool|None,
  "revocation": "not_checked", "facts_detail": str|None}`.
  `role`: `timestamp` bei EKU `1.3.6.1.5.5.7.3.8`, `chain` bei
  BasicConstraints `ca=True`, sonst `signer`. Zeiten ISO-8601 UTC.
  `valid_at_signing` ist `None` ohne `signed_at` — der Verifier liefert es nur
  unter Windows, und eine Vermutung wäre eine Behauptung.

- [ ] **Step 1: Failing tests schreiben**

Fixture: ein PKCS#7 aus `signer.pem` (liegt schon in `tests/samples/drivers/`)
plus ein im Test erzeugtes, selbstsigniertes SHA-1-Blatt mit festem Fenster,
eingehängt als `WIN_CERTIFICATE` (Revision `0x0200`, Typ `0x0002`) hinter das
Image eines `make_pe`-Treibers, Directory 4 gesetzt.

```python
def test_an_unsigned_driver_has_no_certificates_and_says_so():
    f = signature_facts(read_bytes("tiny.sys"), signed_at=None, now=NOW)
    assert f["certificates"] == [] and f["facts_detail"] and f["revocation"] == "not_checked"

def test_the_leaf_is_the_signer_and_the_ca_is_chain():
    f = signature_facts(signed_driver(), signed_at=None, now=NOW)
    assert sorted(c["role"] for c in f["certificates"]) == ["chain", "signer"]

def test_an_expired_leaf_valid_at_signing_is_the_loldriver_profile():
    f = signature_facts(signed_driver(not_after="2015-01-01"), signed_at="2013-04-01T00:00:00Z", now=NOW)
    assert f["valid_at_signing"] is True and f["expired_now"] is True and f["sha1_only"] is True

def test_without_signed_at_validity_at_signing_is_not_claimed():
    assert signature_facts(signed_driver(), signed_at=None, now=NOW)["valid_at_signing"] is None

def test_revocation_is_never_claimed_checked():
    assert signature_facts(signed_driver(), signed_at=None, now=NOW)["revocation"] == "not_checked"

def test_a_garbled_certificate_table_is_a_detail_not_an_exception():
    f = signature_facts(signed_driver(garble=True), signed_at=None, now=NOW)
    assert f["certificates"] == [] and f["facts_detail"]
```

- [ ] **Step 2: Tests laufen lassen, Fehlschlag prüfen**
- [ ] **Step 3: `signature_facts` implementieren**

Directory 4 ist ein **Dateioffset**, kein RVA. Die acht Byte
`WIN_CERTIFICATE`-Kopf vor dem DER abschneiden.

- [ ] **Step 4: Tests laufen lassen, Erfolg prüfen**
- [ ] **Step 5: Commit**

```bash
git commit -am "feat(drivers): read a driver's certificate chain, validity window and hash algorithms"
```

---

### Task 3: Der Import-Pass im Record, in der Zeile und in LOGS

**Files:**
- Modify: `webui/driver_record.py` (`_record` `:165-185`, `log_events` `:135-162`, Modul-Docstring `:79-80`)
- Modify: `webui/app.py` (`_driver_row` `:17903-17921`)
- Test: `tests/test_driver_record.py`, `tests/test_drivers_api.py`

**Interfaces:**
- Consumes: `driver_static.import_pass`, `signature_facts`, `flag_severity`, `sorted_flags`
- Produces:
  - Record: `flags` = `sorted_flags(import_pass(data)["flags"])`;
    `static = {"imports": Pass, "code": NOT_RUN}` mit `analyzed_at`/`posture`
    des Records im Import-Pass; `signature` um die Schlüssel aus
    `signature_facts` erweitert (`signed_at` aus dem Verifier).
  - `driver_record.flag_events(record: dict, flags: list[dict], time: str) -> list[dict]`
    — ein Ereignis je Flag, `fields` = die des Records plus
    `finding=<flag type>`, `severity=<flag severity>`, `address`, `api` (wo
    vorhanden). `log_events(record)` = die bisherigen Ereignisse **zuerst**,
    dann `flag_events(record, record["flags"], record["analyzed_at"])`.
  - `driver_record.NOT_RUN: dict` — der Pass-Zustand `not_run`.
  - Zeile: `flag_count: int`, `flag_severity: dict`, `static: "none"|"imports"|"code"`.
    `static` ist `"code"`, wenn `record["static"]["code"]["state"] == "done"`,
    `"imports"`, wenn der Import-Pass `done` ist, sonst `"none"`.

- [ ] **Step 1: Failing tests schreiben**

```python
def test_the_record_carries_the_import_findings():
    rec = build([found_tiny], ...)[0]
    assert [f["type"] for f in rec["flags"]] == ["permissive_device"]
    assert rec["static"]["imports"]["state"] == "done" and rec["static"]["code"]["state"] == "not_run"

def test_a_missing_file_has_no_import_pass():
    assert build([found_missing], ...)[0]["static"]["imports"]["state"] == "not_run"

def test_the_signature_carries_its_facts():
    assert build([found_tiny], ...)[0]["signature"]["revocation"] == "not_checked"

def test_the_first_log_event_is_still_the_find():                       # Entscheidung 8
    assert log_events(record_with_high_flag)[0]["fields"]["finding"] == "driver_found"

def test_every_flag_is_a_searchable_event_with_its_own_severity():
    ev = [e for e in log_events(record_with_high_flag) if e["fields"]["finding"] == "memory_primitive"]
    assert ev and ev[0]["fields"]["severity"] == "high" and ev[0]["fields"]["address"].startswith("0x")
```

In `tests/test_drivers_api.py`:

```python
def test_a_row_says_what_was_measured(tdc, client, inventory_with_tiny):
    row = client.get("/api/drivers").get_json()["drivers"][0]
    assert row["static"] == "imports" and row["flag_count"] == 1
    assert row["flag_severity"] == {"high": 0, "medium": 1, "low": 0}

def test_a_record_from_before_plan_b_reads_as_unmeasured(tdc, client):  # Review Focus 3
    _store_raw(tdc, {**OLD_RECORD, "flags": []})          # kein "static"-Schlüssel
    row = client.get("/api/drivers").get_json()["drivers"][0]
    assert row["static"] == "none" and row["flag_count"] == 0

def test_a_high_flag_does_not_reorder_the_list(tdc, client):             # Entscheidung 8
    rows = rows_for([byovd_record_without_flags, unknown_record_with_high_flag])
    assert [r["name"] for r in rows] == ["byovd.sys", "plain.sys"]
```

Bestehende Asserts auf `flag_count == 0` mit `tiny.sys`
(`tests/test_drivers_api.py:417`, `:1229`) werden zu `1`; der
`_normalize_scan`-Fall `:1251,1258` bleibt `analyzed`.

- [ ] **Step 2: Tests laufen lassen, Fehlschlag prüfen**
- [ ] **Step 3: `_record`, `flag_events`, `log_events`, `NOT_RUN` und `_driver_row` umsetzen; den Docstring-Absatz „`flags` is empty" ersetzen**
- [ ] **Step 4: Tests laufen lassen, Erfolg prüfen**

Run: `.venv/bin/python -m pytest tests/test_driver_record.py tests/test_drivers_api.py tests/test_logs_api.py -q --timeout=25 --timeout-method=thread` → PASS

- [ ] **Step 5: Commit**

```bash
git commit -am "feat(drivers): every inventoried driver carries its import findings, counted and searchable"
```

---

### Task 4: Der Code-Pass über Rizin-Antworten

**Files:**
- Create: `webui/driver_code.py`
- Create: `tests/samples/drivers/capture_rizin_answers.py`, `code_x64.sys`, `code_x64_gs.sys`, `code_arm64.sys`, `code_kmdf.sys` und je `<name>.answers.json`
- Modify: `tests/conftest.py` (`make_pe`), `tests/samples/drivers/make_driver_samples.py`
- Test: `tests/test_driver_code.py`
- Modify: die fünf Deploy-Stellen und den Baum in `docs/troubleshooting.md`

**Interfaces:**
- Consumes: `driver_static.make_flag`, `sorted_flags`
- Produces:
  ```python
  IRP_MJ: tuple[str, ...]          # die 28 Namen, Index 0x0E = "IRP_MJ_DEVICE_CONTROL"
  def decode_ioctl(code: int) -> dict
  def commands(entry: int) -> list[str]     # was analyze zuerst fragt; für den Allowlist-Test
  def analyze(ask: Callable[[str], object], *, arch: str | None, kind: str,
              image_base: int, size_of_image: int, entry: int) -> dict
  ```
  `decode_ioctl(0x222004)` →
  `{"code": "0x222004", "device_type": 0x22, "function": 0x801, "method": "METHOD_BUFFERED", "access": "FILE_ANY_ACCESS"}`;
  `method` ∈ `METHOD_BUFFERED|METHOD_IN_DIRECT|METHOD_OUT_DIRECT|METHOD_NEITHER`,
  `access` ∈ `FILE_ANY_ACCESS|FILE_READ_ACCESS|FILE_WRITE_ACCESS|FILE_READ_ACCESS | FILE_WRITE_ACCESS`.
  `analyze` liefert einen Pass-Zustand plus `"flags"` und `"commands"` (jedes
  ausgegebene Kommando, in Reihenfolge). `ask(cmd)` gibt das geparste JSON von
  `session.json(cmd)` zurück; in Tests ein Dict-Lookup über die eingefrorenen
  Antworten.

**Was `analyze` liest** — die Form ist an Rizin 0.9.1 gemessen
(`pdj` auf handassemblierten Bytes):

| Instruktion | `type` | was zählt |
|---|---|---|
| `lea rax, [rip+X]` / `adr x8, X` | `lea` | `ptr` ist die absolute Zieladresse |
| `mov qword [rcx+0xe0], rax` | `mov` | `esil` = `rax,0xe0,rcx,+,=[8]` |
| `str x8, [x0, 0xe0]` | `store` | `esil` = `x8,224,x0,+,DUP,tmp,=,=[8]` |
| `cmp ecx, 0x222004` / `sub eax, 0x222000` | `cmp` / `sub` | `val` ist das Immediate |
| `movz w9, 0x2004` ; `movk w9, 0x22, lsl 16` | `mov` | `val` beim `movz`; `movk` nur im `esil` (`…,w9,&,2228224,|,w9,=`) |

Nichts wird aus dem `disasm`-Text geparst. Ein Store nach
`[<DriverObject> + off]` mit `0x70 <= off < 0x70 + 28*8`, `(off-0x70) % 8 == 0`
ist `MajorFunction[(off-0x70)//8]`; `DriverObject` ist `rcx`/`x0` am Eintritt
und jedes Register, in das es per Registerkopie (`rcx,rbx,=`) wandert. Der
gespeicherte Wert ist der zuletzt per `lea` in das Quellregister geladene
`ptr`.

Ablauf: `iej`, `aflj`, `pdfj @ <entry>`. Endet `entry0` ohne eigenen Store mit
einem `jmp` auf eine Funktion im Image (das `GsDriverEntry`-Muster), wird
**einmal** gefolgt (`evidence.basis_detail = "followed the entry point's tail jump"`).
Ist ein `IRP_MJ_DEVICE_CONTROL`-Handler gefunden: `pdfj @ <handler>` (fehlt dort
eine Funktion: `af @ <handler>`, dann `pdfj`), dazu **eine** Ebene direkter
`call`s aus dem Handler, höchstens acht. Jedes Immediate aus `cmp`/`sub` (und
aus `movz`/`movk`-Paaren, die verglichen werden) mit `DeviceType != 0` ist ein
`ioctl_code`; eine `sub`-Kette auf demselben Register summiert (`sub eax,
0x222000; je; sub eax, 4` → `0x222000`, `0x222004`), `add` mit einem negativen
Immediate zählt als `sub`.

Severities: `driver_entry` low, `ioctl_dispatch` low, `ioctl_code`
`METHOD_NEITHER` **und** `FILE_ANY_ACCESS` high, eines davon medium, sonst low.
`driver_entry.evidence.major_functions = [{"index", "name", "handler", "store_at"}]`,
`ioctl_code.evidence` = `decode_ioctl(...)` plus `function` (die Adresse der
Funktion, in der es stand).

Benannte Grenzen (wörtlich in `limits`, wo sie zutreffen):
- `kind == "kmdf"`: `"KMDF: the framework dispatches; EvtIoDeviceControl is registered through WdfIoQueueCreate and is not followed"`
- `kind == "minifilter"`: `"minifilter: the callbacks are in the FLT_REGISTRATION and are not followed"`
- kein Store gefunden: `"DriverEntry stores no MajorFunction entry this pass recognises; a loop or a helper may fill the table"`
- Handler gefunden, keine Codes: `"the handler compares no constant this pass reads as an IOCTL code; a jump table is not read"`
- andere Architektur: die Zeile aus den Global Constraints.

- [ ] **Step 1: `make_pe` um `entry: int = 0` und `executable: bool = False` erweitern**

`entry` ist `AddressOfEntryPoint` (heute fest 0), `executable` setzt die
Sektion auf `0x60000020` statt `0x40000040`. Die Defaults lassen jedes
bestehende Image byte-gleich. Test in `tests/test_driver_inventory.py`:

```python
def test_make_pe_defaults_still_write_the_committed_samples():
    for name, how in make_driver_samples.SAMPLES.items():
        assert make_pe(**how) == read_bytes(name)
```

- [ ] **Step 2: Die vier Code-Fixtures bauen und die Rizin-Antworten einfrieren**

`make_driver_samples.py` bekommt die vier Einträge, die Bytes als Hex im
Quelltext mit dem Assembler-Text als Kommentar (erzeugt mit `rz-asm`, nicht
von Hand gerechnet):
- `code_x64.sys` — x64, `ntoskrnl.exe`: `DriverEntry` an `entry` speichert
  `MajorFunction[IRP_MJ_CREATE]` und `[IRP_MJ_DEVICE_CONTROL]`; der Handler
  vergleicht `0x222004` (`METHOD_BUFFERED`) und `0x22200F`
  (`METHOD_NEITHER`, `FILE_ANY_ACCESS`) und hat eine `sub`-Kette.
- `code_x64_gs.sys` — wie oben, aber `entry0` ruft ein Cookie-Init und springt
  per `jmp` in `DriverEntry`.
- `code_arm64.sys` — `0xAA64`, `adr`/`str` und ein `movz`/`movk`-Code.
- `code_kmdf.sys` — `wdfldr.sys`-Import, `DriverEntry` ohne Store.

`capture_rizin_answers.py` öffnet jede Datei mit dem echten `rizin` über
`rizin_sessions.RizinSessions`, wartet auf die Analyse, stellt
`driver_code.analyze` ein `ask` hin, das jede Antwort mitschreibt, und legt
`<name>.answers.json` (`{command: answer}`) daneben. Der Docstring nennt die
Rizin-Version, mit der die Antworten entstanden.

Run: `.venv/bin/python tests/samples/drivers/make_driver_samples.py && .venv/bin/python tests/samples/drivers/capture_rizin_answers.py`
Expected: vier `.sys`, vier `.answers.json`

- [ ] **Step 3: Failing tests schreiben**

```python
def test_decode_ioctl_splits_a_ctl_code():
    assert decode_ioctl(0x22200F) == {"code": "0x22200f", "device_type": 0x22, "function": 0x803,
                                      "method": "METHOD_NEITHER", "access": "FILE_ANY_ACCESS"}

def test_every_command_the_pass_issues_is_allowlisted():
    for name in FIXTURES:
        for cmd in run(name)["commands"]:
            assert rizin_sessions.check_console_command(cmd) is None, cmd

def test_x64_driver_entry_and_its_major_functions():
    f = only(run("code_x64.sys")["flags"], "driver_entry")
    assert {m["name"] for m in f["evidence"]["major_functions"]} == {"IRP_MJ_CREATE", "IRP_MJ_DEVICE_CONTROL"}

def test_the_ioctl_dispatch_points_at_the_handler():
    f = only(run("code_x64.sys")["flags"], "ioctl_dispatch")
    assert f["address"] == hex(HANDLER_X64) and f["evidence"]["store_at"]

def test_method_neither_with_any_access_is_high():
    codes = {f["evidence"]["code"]: f["severity"] for f in run("code_x64.sys")["flags"] if f["type"] == "ioctl_code"}
    assert codes == {"0x222004": "low", "0x22200f": "high"} | SUB_CHAIN_CODES

def test_the_gs_driver_entry_tail_jump_is_followed_once():
    f = only(run("code_x64_gs.sys")["flags"], "driver_entry")
    assert f["address"] == hex(DRIVER_ENTRY_GS) and "tail jump" in f["evidence"]["basis_detail"]

def test_arm64_reads_the_same_shapes():
    out = run("code_arm64.sys")
    assert has(out, "ioctl_dispatch") and "0x222004" in codes_of(out)

def test_kmdf_has_no_dispatch_and_says_why():                    # Review Focus 5
    out = run("code_kmdf.sys")
    assert has(out, "driver_entry") and not has(out, "ioctl_dispatch") and not has(out, "ioctl_code")
    assert any(line.startswith("KMDF:") for line in out["limits"])

def test_an_unknown_architecture_is_a_limit_not_a_refusal():
    out = driver_code.analyze(ask_from("code_x64.sys"), arch="x86", kind="wdm", **image("code_x64.sys"))
    assert out["state"] == "done" and any("x86" in line for line in out["limits"])

def test_every_code_flag_has_an_address_inside_the_image():      # Anti-Ziel
    for name in FIXTURES:
        for f in run(name)["flags"]:
            assert inside_image(read_bytes(name), int(f["address"], 16)), (name, f)

def test_a_command_rizin_cannot_answer_is_a_limit():
    out = driver_code.analyze(ask_missing("pdfj"), arch="x64", kind="wdm", **image("code_x64.sys"))
    assert out["state"] == "done" and out["limits"]

@pytest.mark.skipif(not shutil.which("rizin"), reason="rizin is not installed here")
def test_the_frozen_answers_are_still_what_rizin_says():
    assert live_answers("code_x64.sys") == frozen_answers("code_x64.sys")
```

`run(name)` speist `analyze` aus `<name>.answers.json`; ein Kommando, das
dort fehlt, wirft wie eine Rizin-Fehlantwort.

- [ ] **Step 4: Tests laufen lassen, Fehlschlag prüfen**

Run: `.venv/bin/python -m pytest tests/test_driver_code.py -q --timeout=25 --timeout-method=thread`
Expected: FAIL, `ModuleNotFoundError: driver_code`

- [ ] **Step 5: `driver_code.py` implementieren**

Eine Antwort, die kein JSON der erwarteten Form ist, oder eine Ausnahme aus
`ask`, wird eine Grenze mit dem Kommando darin, nie ein Abbruch des Passes.

- [ ] **Step 6: Tests laufen lassen, Erfolg prüfen**
- [ ] **Step 7: Das Modul an fünf Stellen eintragen und in den Baum**

Baum-Zeile: `│   ├── driver_code.py             # DRIVERS tab: DriverEntry, the IOCTL handler and its codes, read from a rizin session's answers`

- [ ] **Step 8: Commit**

```bash
git add webui/driver_code.py tests/test_driver_code.py tests/conftest.py tests/samples/drivers scripts/deploy-utm.py Makefile make.ps1 docs/troubleshooting.md
git commit -m "feat(drivers): read DriverEntry, the IOCTL handler and its codes from rizin's answers"
```

---

### Task 5: Die Routen — Code-Pass, Kopie, Join

**Files:**
- Modify: `webui/app.py` (Drivers-Abschnitt ab `:16850`; Stores bei `:7315-7316`)
- Modify: `tests/conftest.py` (`tdc`, `:44-96`)
- Modify: `docs/api.md` (zwei Zeilen bei `:160-163`)
- Test: `tests/test_drivers_api.py`

**Interfaces:**
- Consumes: `driver_code.analyze`, `driver_record.build`, `flag_events`, `NOT_RUN`,
  `driver_static.sorted_flags`, `flag_severity`, `rizin_sessions.RizinSessions`
- Produces:
  ```python
  DRIVER_CODE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "driver_code")
  DRIVER_RIZIN_PROJECTS = os.path.join(DRIVER_CODE_DIR, "rizin-projects")
  _driver_code = _ResultStore(DRIVER_CODE_DIR, limit=600)
  _DRIVER_CODE_KEY = "drvcode"
  DRIVER_ANALYZE_TIMEOUT = 300
  def _driver_rizin() -> rizin_sessions.RizinSessions      # lazy, max_sessions=1, eigener Reaper
  def _driver_rizin_copy(path: str, sha256: str) -> str    # Pfad der Kopie in RIZIN_UPLOAD_DIR
  def _driver_with_code(record: dict) -> dict              # Join, schreibt nichts
  ```
  `POST /api/drivers/analyze`, Body `{"sha256": hex}` **oder** `{"path": str}`:
  - `sha256`: der gespeicherte Record (404 sonst); gelesen wird der erste Pfad,
    dessen Bytes diesen SHA-256 haben, durch denselben Pfadwächter wie das
    Inventar (`_driver_openable`); keiner → `409 {"error": "…changed or is gone"}`.
  - `path`: durch `_readable_path` (403 außerhalb), dann
    `driver_record.build([Found(path, "uploaded", …)], …)` und
    `_driver_store` — ein Record mit `source: "uploaded"`.
  - Dann Kopie, eigene Sitzung, Warten bis `analysis["state"] != "running"`,
    `driver_code.analyze(lambda c: session.json(c, wait=30.0), …)`, Sitzung
    schließen (`finally`). `analysis["state"] == "stopped"` → der `note` kommt
    in `limits`; `"failed"` → kein Store, Antwort 502.
  - Gespeichert wird `{sha256, analyzed_at, posture, level, **pass}` unter
    `drvcode_<sha256>`; die Code-Flags gehen per `flag_events` nach LOGS.
  - Antwort `200 {"ok": true, "driver": _driver_with_code(record), "row": _driver_row(...)}`.
  - Läuft schon eine Analyse: `409 {"busy": true, "sha256": <laufende>}`.
    Über `DRIVER_ANALYZE_TIMEOUT`: `504 {"running": true}`, der Thread
    speichert trotzdem. Rizin fehlt (`RIZIN_EXE` existiert nicht) → `503` mit
    dem Pfad. `RizinTimeout`/`RizinDied`/`RizinTooLarge` → `502` mit dem
    Namen. Ein Fehlschlag überschreibt nie ein gespeichertes `done`.
  `POST /api/drivers/<sha256>/rizin-copy` → `{"path": <Kopie>}`; 400/404 wie
  `/api/drivers/<sha256>`, 409 wie oben.
  `_driver_with_code`: `flags = sorted_flags(record.flags + code.flags)`,
  `static.code` = der gespeicherte Pass (sonst `NOT_RUN`). `/api/drivers`,
  `/api/drivers/<sha256>` und die Inventar-Antwort lesen **nur** über ihn.

- [ ] **Step 1: Failing tests schreiben**

Ein `FakeDriverRizin` (im Test) ersetzt `_driver_rizin()`: `open(path, tab)`
merkt sich den Pfad in `paths` und gibt eine Sitzung zurück, deren `json` aus
`code_x64.answers.json` antwortet und deren `analysis` `done` meldet; er zählt
`opened`/`closed`. Stellschrauben: `fail_on(cmd)` (das Kommando wirft
`RizinDied`), `analysis_state(state)` (was `analysis["state"]` meldet),
`hold_open()`/`release()` (die Analyse meldet `running`, bis `release` kommt).

```python
def test_analyze_adds_the_code_findings_to_the_record(tdc, client, fake_rizin_for):
    sha = inventory_with("code_x64.sys")
    d = client.post("/api/drivers/analyze", json={"sha256": sha}).get_json()
    assert {"driver_entry", "ioctl_dispatch", "ioctl_code"} <= {f["type"] for f in d["driver"]["flags"]}
    assert d["row"]["static"] == "code"

def test_analyze_never_uses_the_shared_rizin_manager(tdc, client, fake_rizin_for, monkeypatch):
    monkeypatch.setattr(app_module, "_get_rizin", lambda: pytest.fail("the user's sessions were touched"))
    client.post("/api/drivers/analyze", json={"sha256": inventory_with("code_x64.sys")})

def test_the_session_is_closed_even_when_the_pass_fails(tdc, client, fake_rizin_for):
    fake_rizin_for.fail_on("pdfj")
    client.post("/api/drivers/analyze", json={"sha256": inventory_with("code_x64.sys")})
    assert fake_rizin_for.closed == fake_rizin_for.opened == 1

def test_rizin_opens_a_copy_in_the_upload_dir_not_the_original(tdc, client, fake_rizin_for):
    client.post("/api/drivers/analyze", json={"sha256": inventory_with("code_x64.sys")})
    assert os.path.dirname(fake_rizin_for.paths[0]) == app_module.RIZIN_UPLOAD_DIR

def test_an_inventory_after_a_code_pass_keeps_both(tdc, client, fake_rizin_for):   # Review Focus 4
    sha = inventory_with("code_x64.sys")
    client.post("/api/drivers/analyze", json={"sha256": sha})
    client.post("/api/drivers/inventory")
    before = client.get(f"/api/drivers/{sha}").get_json()["static"]["code"]["analyzed_at"]
    client.post("/api/drivers/inventory")
    d = client.get(f"/api/drivers/{sha}").get_json()
    assert d["static"]["code"]["state"] == "done" and d["static"]["code"]["analyzed_at"] == before
    assert d["analyzed_at"] and has(d, "ioctl_dispatch")

def test_a_file_that_changed_since_the_record_is_refused(tdc, client, fake_rizin_for):   # Review Focus 4
    sha = inventory_with("code_x64.sys")
    overwrite_on_disk("code_x64.sys", b"MZ changed")
    assert client.post("/api/drivers/analyze", json={"sha256": sha}).status_code == 409

def test_a_path_outside_the_readable_roots_is_403(tdc, client):
    assert client.post("/api/drivers/analyze", json={"path": r"C:\Windows\System32\drivers\x.sys"}).status_code == 403

def test_a_path_inside_the_upload_dir_becomes_an_uploaded_record(tdc, client, fake_rizin_for):
    d = client.post("/api/drivers/analyze", json={"path": uploaded("code_x64.sys")}).get_json()
    assert d["driver"]["source"] == "uploaded"

def test_a_second_analysis_while_one_runs_is_busy(tdc, client, fake_rizin_for):
    sha = inventory_with("code_x64.sys")
    fake_rizin_for.hold_open()                       # die erste Sitzung meldet "running", bis release()
    first = start_in_thread(lambda: client.post("/api/drivers/analyze", json={"sha256": sha}))
    second = client.post("/api/drivers/analyze", json={"sha256": sha})
    fake_rizin_for.release(); first.join()
    assert second.status_code == 409 and second.get_json() == {"busy": True, "sha256": sha}

def test_without_rizin_the_answer_is_503_and_nothing_is_stored(tdc, client, monkeypatch):
    monkeypatch.setattr(rizin_sessions, "RIZIN_EXE", "/nonexistent/rizin")
    sha = inventory_with("code_x64.sys")
    assert client.post("/api/drivers/analyze", json={"sha256": sha}).status_code == 503
    assert client.get(f"/api/drivers/{sha}").get_json()["static"]["code"]["state"] == "not_run"

def test_a_failure_does_not_overwrite_a_done_pass(tdc, client, fake_rizin_for):
    sha = inventory_with("code_x64.sys")
    client.post("/api/drivers/analyze", json={"sha256": sha})
    fake_rizin_for.analysis_state("failed")
    assert client.post("/api/drivers/analyze", json={"sha256": sha}).status_code == 502
    assert client.get(f"/api/drivers/{sha}").get_json()["static"]["code"]["state"] == "done"

def test_the_code_findings_are_searchable(tdc, client, fake_rizin_for):
    client.post("/api/drivers/analyze", json={"sha256": inventory_with("code_x64.sys")})
    assert client.get("/api/logs/search?q=finding%3Dioctl_code").get_json()["count"] >= 2

def test_rizin_copy_answers_a_path_that_hashes_to_the_record(tdc, client):
    sha = inventory_with("code_x64.sys")
    path = client.post(f"/api/drivers/{sha}/rizin-copy").get_json()["path"]
    assert sha256_of(path) == sha
```

- [ ] **Step 2: Tests laufen lassen, Fehlschlag prüfen**
- [ ] **Step 3: Stores, `_driver_rizin`, `_driver_rizin_copy`, `_driver_with_code`, die zwei Routen implementieren; `tdc` patcht `DRIVER_CODE_DIR`, `_driver_code` und setzt `_driver_rizin`-Instanz zurück**

Der Thread mit Timeout folgt `_driver_inventory_job`/`api_drivers_inventory`
(`app.py:18027-18068`, `:18161`). Ein Lock schützt „eine Analyse zur Zeit".

- [ ] **Step 4: Zwei Zeilen in `docs/api.md`**

`| POST | /api/drivers/analyze | … |` und `| POST | /api/drivers/<sha256>/rizin-copy | … |`
im Stil der Nachbarzeilen.

- [ ] **Step 5: Tests laufen lassen, Erfolg prüfen**

Run: `.venv/bin/python -m pytest tests/test_drivers_api.py tests/test_docs.py -q --timeout=25 --timeout-method=thread` → PASS

- [ ] **Step 6: Commit**

```bash
git commit -am "feat(drivers): analyze a driver's code in a rizin session of its own, on a copy"
```

---

### Task 6: Der DRIVERS-Tab — STATIC, FINDINGS, Zeile, IDENTITY

**Files:**
- Modify: `webui/templates/index.html` (`#drivers-static` `:1548-1555`, `?v=`)
- Modify: `webui/static/js/app.js` (DRIVERS-Block `:32192`–Ende)
- Modify: `webui/static/css/style.css`, `webui/static/css/theme-cyberpunk.css`
- Test: `tests/test_drivers_ui.py`

**Interfaces:**
- Consumes: Zeile `static`/`flag_count`/`flag_severity`; Record `flags`,
  `static`, `signature`; `POST /api/drivers/analyze`,
  `POST /api/drivers/<sha256>/rizin-copy`; `openInRizin(path)`,
  `rizinSeek(target, source)` (`app.js:23233`, `:23526`)
- Produces (alle im DRIVERS-Block, alle in die Listen des Tests):
  `driversStaticHtml(record)`, `driversFlagHtml(flag, sha256)`,
  `driversFlagEvidenceHtml(flag)`, `driversPassHtml(label, pass)`,
  `driversAnalyzeCode(sha256)`, `driversOpenRizin(sha256, address)`;
  Element `drivers-static-body`.

Regeln, die die Tests festhalten:
- `#drivers-static` verliert `data-plan="B"` und `.drivers-panel-later`; der
  Platzhaltersatz geht.
- STATIC zeigt beide Pässe mit Zustand, `analyzed_at` und `limits` (jede
  Grenze als eigener Satz), dann die Funde laut zuerst. Jeder Fund: Severity
  als Wort, `type`, `detail`, Adresse, `needs corroboration` als Wort, ein
  Knopf `Open in Rizin`, aufklappbar der Beleg (`why` zuerst).
- Der Knopf `Analyse code` steht da, solange `static.code.state != "done"`;
  bei `done` heißt er `Analyse again`. 504 → „still running, the result is
  stored when it ends"; 409 busy → wer gerade läuft; 503/502 → der Text der
  Antwort. Nie ein stiller Fehlschlag.
- `driversOpenRizin`: `rizin-copy`, dann `await openInRizin(path, {preset: false})`,
  dann `rizinSeek(address, 'drivers')` — das Muster von `syscallOpenRizin`. Das
  zweite Argument wertet erst Task 7 aus; bis dahin wird es ignoriert.
- FINDINGS: eine Zeile je Flag (Severity, `type`, `detail`, Adresse) statt des
  JSON-Dumps; ohne Flags und mit `static == "none"` der Satz „not analysed",
  mit gemessenen null Funden „no static findings in what was read" plus die
  Grenzen — zwei verschiedene Sätze.
- Zeilenzelle: `–` nur bei `static == "none"`, sonst die Zahl inklusive `0`;
  `title` nennt, was gemessen wurde („imports and strings" bzw. „imports,
  strings and code").
- IDENTITY: die Signaturfakten — Kette mit Rolle und Fenster, `sha1_only`,
  `valid_at_signing`, `expired_now`, und `revocation: not checked` als Wort.
  `None` erscheint als „not known", nie als „no".
- Keine Flag-Severity färbt mit einer Erfolgsfarbe; die Severity-Klassen
  `drivers-flag-{high,medium,low}` stehen in **beiden** Stylesheets.

- [ ] **Step 1: Failing tests schreiben und die zwei Plan-A-Tests umschreiben**

`test_the_dossier_has_the_four_sections_with_the_later_ones_disabled`
(`:193-206`) prüft `data-plan` nur noch für dynamic/kernel und für static
dessen Abwesenheit. `test_the_findings_column_shows_no_measured_zero_before_plan_b`
(`:767-785`) wird zu:

```python
def test_the_findings_column_tells_unmeasured_from_zero():          # Review Focus 3
    assert cell(row(static="none", flag_count=0)) == "–"
    assert cell(row(static="imports", flag_count=0)) == "0"
    assert "imports" in title(row(static="imports", flag_count=0))

def test_every_flag_has_an_open_in_rizin_with_its_address():
    html = static_html(record_with(flag(address="0x140001010")))
    assert "driversOpenRizin(" in html and "0x140001010" in html

def test_open_in_rizin_copies_opens_and_seeks(node_with_fetch_log):
    log = run_block("driversOpenRizin('" + SHA + "', '0x140001010')")
    assert log == ["POST /api/drivers/" + SHA + "/rizin-copy", "openInRizin", "rizinSeek 0x140001010 drivers"]

def test_findings_no_longer_dumps_json():
    assert "{&quot;" not in findings_html(record_with(flag())) and "JSON.stringify" not in block_of("driversFindingsHtml")

def test_unanalysed_and_measured_nothing_are_two_sentences():
    assert findings_html(record(static_none)) != findings_html(record(static_imports_no_flags))

def test_a_504_says_the_analysis_goes_on():
    assert "still running" in after_analyze(status=504)

def test_hostile_text_in_a_flag_is_escaped():
    assert HOSTILE not in static_html(record_with(flag(detail=HOSTILE)))

def test_revocation_reads_not_checked_and_none_reads_not_known():
    html = identity_html(record(signature_facts(valid_at_signing=None)))
    assert "not checked" in html and "not known" in html

def test_flag_severities_have_classes_in_both_sheets_and_no_success_colour():
    for s in ("high", "medium", "low"):
        assert f"drivers-flag-{s}" in read("style.css") and f"drivers-flag-{s}" in read("theme-cyberpunk.css")
```

`HELPERS` bekommt `openInRizin` und `rizinSeek`; `ELEMENT_IDS`
`drivers-static-body`; die Fixture-Zeilen (`tests/test_drivers_ui.py:146`)
bekommen `static` und `flag_severity`; die Minima in `test_the_assets_moved_on` steigen auf
die neuen `?v=`.

- [ ] **Step 2: Tests laufen lassen, Fehlschlag prüfen**
- [ ] **Step 3: Markup, Block-Funktionen, CSS, `?v=`-Bump (`style.css` 106, `theme-cyberpunk.css` 43, `app.js` 186)**
- [ ] **Step 4: Syntax und Tests**

Run: `node --check webui/static/js/app.js && .venv/bin/python -m pytest tests/test_drivers_ui.py tests/test_frontend.py tests/test_docs.py -q --timeout=25 --timeout-method=thread` → PASS

- [ ] **Step 5: Commit**

```bash
git commit -am "feat(drivers): the STATIC panel - every finding with its evidence, its address and Open in Rizin"
```

---

### Task 7: Der RIZIN-Tab — Dock `FINDINGS` und das `DriverEntry`-Preset

**Files:**
- Modify: `webui/templates/index.html` (Dock `#rizin-dock` `:1257-…`: ein Tab `FINDINGS` neben `IMPORTS`, ein Pane `data-rizin-pane="findings"`; `?v=`)
- Modify: `webui/static/js/app.js` (RIZIN-Block; `rizinOpen` `:23190-23237`)
- Test: `tests/test_rizin_ui.py`

**Interfaces:**
- Consumes: `GET /api/drivers/<sha256>` (404 = kein Treiber), die `file.sha256`
  aus der `describe()`-Antwort von `/api/rizin/open`, `rizinSeek`
- Produces: `rizinLoadDriverFindings(sha256, preset)`,
  `rizinDriverFindingsHtml(record)`, `rizinOnDriverFindingClick(event)`;
  Feld `rizinState.driver` (der geladene Record oder `null`);
  `openInRizin(path, options)` und `rizinOpen(path, options)` nehmen ein
  optionales `options`, `{preset: false}` unterdrückt das Preset (Task 6 ruft
  es so)

Regeln:
- Nach einem erfolgreichen OPEN fragt der Tab `/api/drivers/<sha256>`. 404 →
  der Dock-Tab `FINDINGS` ist versteckt, nichts sonst ändert sich.
- 200 → das Pane listet die Flags (Severity, `type`, Adresse, `detail`), ein
  Klick springt mit `rizinSeek(address, 'findings')`. Ohne Code-Pass sagt eine
  Zeile, dass DriverEntry und IOCTLs erst nach `Analyse code` im DRIVERS-Tab
  da sind.
- **Preset:** nur beim ersten OPEN einer Datei in diesem Tab (nicht bei
  Reopen, nicht nach einem Sprung aus DRIVERS, der selbst seekt) und nur, wenn
  ein `driver_entry`-Flag da ist: `rizinSeek(driver_entry.address, 'driver')`.
- Das Pane ist Anzeige; es ruft keine Rizin-Route außer `seek`.

- [ ] **Step 1: Failing tests schreiben**

```python
def test_a_file_without_a_driver_record_hides_the_findings_tab():
    page = after_open(drivers_status=404)
    assert page.hidden("rizin-dock-findings") and not page.seeks

def test_a_driver_lists_its_findings_and_a_click_seeks():
    page = after_open(drivers_record=REC_WITH_CODE, click_finding=0)
    assert REC_WITH_CODE["flags"][0]["address"] in page.seeks

def test_the_preset_jumps_to_driver_entry_once():
    assert after_open(drivers_record=REC_WITH_CODE).seeks.count(DRIVER_ENTRY) == 1
    assert DRIVER_ENTRY not in after_reopen(drivers_record=REC_WITH_CODE).seeks

def test_no_driver_entry_flag_no_preset():
    assert after_open(drivers_record=REC_IMPORTS_ONLY).seeks == []

def test_a_jump_from_drivers_is_not_overridden_by_the_preset():
    page = after_open(drivers_record=REC_WITH_CODE, options={"preset": False}, then_seek=FLAG_ADDR)
    assert page.seeks == [FLAG_ADDR]

def test_hostile_text_in_a_rizin_finding_is_escaped():
    assert HOSTILE not in rizin_findings_html(record_with(flag(detail=HOSTILE)))
```

Die neuen Namen in `RIZIN_FUNCTIONS`; `RIZIN_DOCK` (Konstante) bekommt den
Pane-Namen, falls er dort aufgezählt ist.

- [ ] **Step 2: Tests laufen lassen, Fehlschlag prüfen**
- [ ] **Step 3: Pane, Funktionen, Hook in `rizinOpen`, `?v=`-Bump (`app.js` 187, CSS falls berührt)**
- [ ] **Step 4: Syntax und Tests**

Run: `node --check webui/static/js/app.js && .venv/bin/python -m pytest tests/test_rizin_ui.py tests/test_drivers_ui.py tests/test_frontend.py -q --timeout=25 --timeout-method=thread` → PASS

- [ ] **Step 5: Commit**

```bash
git commit -am "feat(rizin): a driver's findings in the dock, and the jump to DriverEntry on open"
```

---

### Task 8: MCP und Doku

**Files:**
- Modify: `mcp/server.py` (`tdc_drivers_list` `:2026-2027`, `tdc_driver_report` `:2121-2124`, neues Werkzeug)
- Modify: `docs/api.md` (MCP-Liste und Zähler, Drivers-Zeile `:259`), `webui/templates/index.html` (`:1916`, Zähler)
- Modify: `docs/api-drivers.md` (`:144`, `:165`, `:188` und ein Abschnitt zu `analyze`/`rizin-copy`), `docs/drivers.md` (`:238-239` und ein Abschnitt „Static findings"), `docs/setup.md` (`:106`), `README.md` (`:282`)
- Test: `tests/test_mcp.py`

**Interfaces:**
- Produces: `tdc_driver_analyze(sha256: str) -> str`

- [ ] **Step 1: Failing tests schreiben**

```python
def test_tdc_driver_analyze_posts_and_lists_the_loudest_first(fake_api):
    out = tdc_driver_analyze("aa" * 32)
    assert fake_api.posted == [("/api/drivers/analyze", {"sha256": "aa" * 32})]
    assert out.index("high") < out.index("low") and "0x" in out

def test_tdc_driver_analyze_says_a_504_is_still_running(fake_api_504):
    assert "still running" in tdc_driver_analyze("aa" * 32)

def test_tdc_driver_report_lists_findings_with_addresses_and_limits(fake_api):
    out = tdc_driver_report("aa" * 32)
    assert "memory_primitive" in out and "0x140" in out and "needs corroboration" in out

def test_tdc_driver_report_tells_unanalysed_from_nothing_found(fake_api):
    assert "not analysed" in report_for(static_none) and "no static findings" in report_for(static_imports_empty)

def test_tdc_drivers_list_marks_zero_only_when_measured(fake_api):
    assert "0 static findings" in list_for(static_imports_empty) and "static findings" not in list_for(static_none)
```

`tests/test_mcp.py:412` (Fixture-Zeile mit `flag_count: 0`) bekommt `static`.
Die Werkzeugliste in `docs/api.md` und beide Zähler prüft
`test_api_page_lists_every_mcp_tool`.

- [ ] **Step 2: Tests laufen lassen, Fehlschlag prüfen**
- [ ] **Step 3: Werkzeug, Formatierung, und die Doku**

In der Doku stehen: die zwei Pässe und was jeder liest, die Tabelle aus
Entscheidung 1, `static`/`flag_severity` statt „always 0", die
`wdmsec.lib`-Tatsache, die eigene Rizin-Instanz und die Kopie, die Grenzen
wörtlich, und auf ARM64 (`docs/setup.md:106`): beide Pässe laufen nativ,
der Code-Pass liest x64 und ARM64. Keine Zeile behauptet mehr „`flags` are
empty".

- [ ] **Step 4: Die ganze Suite**

Run: `node --check webui/static/js/app.js && .venv/bin/python -m pytest -q --timeout=25 --timeout-method=thread`
Expected: PASS bis auf den bekannten `test_firewall_api`-Fall

- [ ] **Step 5: Commit**

```bash
git commit -am "docs(drivers): static findings in the docs, the API pages and the MCP tools"
```
