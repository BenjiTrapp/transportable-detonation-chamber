# Die geschlossenen Kernel-Ansichten — Implementierungsplan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** KERNEL und INSIDE gehen auf, soweit die Maschine es zulässt, und nennen
sonst einen belegten Grund. Eine lokale kd-Sitzung antwortet auf die
EDR-Kernel-Fragen (Callbacks, Dispatch-Tabelle, Minifilter, Schutzzustand), der
PPL-Vertrag hält den Platz für ein Artefakt, das es für ARM64 nicht gibt, und ein
Skript legt die emulierte x64-Werkbank an, in der MakeMePPL im Original laufen
könnte.

**Architecture:** Die kd-Sitzung ist ein eigenes Modul `webui/kd_session.py` nach
der **Form** von `rizin_sessions.py` (ein Prozess im Job-Objekt, ein Tor,
Timeouts pro Kommandoklasse, Antwortdeckel, Reaper, `max_sessions=1`), mit einer
fail-closed Positivliste in derselben Datei. Ob lokales kd auf dieser
Architektur überhaupt läuft, entscheidet **ein Skript auf der Box**, nicht der
Server: `/api/kd/status` liest dessen Marker und erfindet kein Urteil. Der
PPL-Teil ist reine Zustandslogik plus ein Reader hinter der vorhandenen
`ProcessReader`-Naht. Die x64-VM ist ein Host-Skript und eine Doku-Seite.

**Tech Stack:** Python 3.12, Flask, Vanilla JS, PowerShell 5.1, QEMU, Make/`make.ps1`, pytest, node.

**Spec:** `docs/superpowers/specs/2026-12-04-kernel-views-design.md`, bindend.
Daneben gelten `docs/superpowers/specs/2026-11-30-driver-workbench-design.md`
(§7, §8, §12, *Anti-Ziele*) und `docs/superpowers/specs/2026-12-03-edr-hunting-design.md`.

**Branch:** `feature/edr-hunting` (Fortsetzung; die KERNEL- und INSIDE-Flächen
existieren nur dort). Stand bei Beginn: `dc469e7`.

## Drei Teile, in dieser Reihenfolge

| Teil | Tasks | Liefert für sich |
|---|---|---|
| **A — kd-Sitzung** | 1–7 | KERNEL in DRIVERS und EDR HUNTING, oder ein benannter Grund |
| **D — PPL-Vertrag** | 8–10 | INSIDE nennt genau, was fehlt; der Erhebungsweg ist gebaut und getestet |
| **C — x64-Werkbank** | 11 | ein Skript und eine Seite, die den Weg zu Upstream-MakeMePPL beschreiben |

## Global Constraints

- **Doktrin:** ein Urteil benennt, worauf es beruht, und behauptet nie, was es nicht geprüft hat.
  - `unprobed` (niemand hat gemessen), `refused` (die Haltung verweigert), `unavailable` (kein `kd.exe`), `works` — vier Zustände, nie zusammengelegt.
  - Eine Abfrage, die Symbole braucht, wird ohne Symbole **nicht ausgeführt**, sondern als nicht verfügbar ausgewiesen.
  - Kein leeres Ergebnis, wo die Frage nicht gestellt werden konnte.
- **Nur lesen.** Keine Zeile schreibt in den Kernel. Die kd-Allowlist ist eine **Positivliste**, fail-closed; `e*`, `w*`, `bp`/`ba`/`bu`, `g`/`p`/`t`, `.crash`/`.dump`/`.reboot`/`.restart`/`.kill`/`.attach`, `.shell`, `!!` und `.load`/`.loadby` außer einer festen Liste werden verweigert.
- **Kein Haltungswechsel durch diesen Plan.** Keine Route und kein Skript hier setzt `bcdedit`, Test-Signing oder Firmware. `set-workbench-mode.ps1` gehört Plan C1 und wird **nicht** dupliziert — die Probe liest die Haltung und nennt das Skript, falls es fehlt.
- **Kein MCP-Werkzeug** in diesem Plan (`tdc_*`-Menge und der Zähler in `docs/api.md` bleiben unberührt; C1 hebt ihn gerade von 52 auf 53).
- **Kein viertes Fund-Vokabular.** kd-Antworten sind Antworten, keine `flags` und keine `MemoryFinding`s.
- **Win32 nur per ctypes/winreg** im Web-UI; `kd.exe` ist das einzige Fremdbinary, und es wird nie mit `shell=True` gestartet.
- **Reine Logik in `webui/*.py`**, importierbar ohne Flask und Windows. Jedes neue `webui/*.py` steht an **fünf** Deploy-Stellen (`scripts/deploy-utm.py` `FILES`; `Makefile` `deploy:` **und** `deploy-app:`; `make.ps1` `'deploy'` **und** `'deploy-app'`) und im Baum von `docs/troubleshooting.md`.
- **Ein Skript, das nicht `install-*.ps1` heißt**, erreicht die VM nur, wenn es an den drei Deploy-Pfaden mit Namen steht (`Vagrantfile`, `Vagrantfile.utm`, `scripts/setup-macos-utm.sh`), wie `tdc-unisolate.ps1`. Neue `install-*.ps1` werden vom Glob mitgenommen, brauchen aber ihre Zeile in der Provisioner-Reihenfolge der **drei** Pfade, jeweils vor `install-webui.ps1`.
- **Doku:** Routen bekommen ihre Zeile in `docs/api.md`; die Prosa eine neue Seite `docs/kernel-views.md`, verlinkt aus `docs/README.md` (Lesepfad **und** Tabelle), beginnend mit `# `, mit einem Prosasatz unter dem Titel und genau einer `**Next:**`-Zeile als letzter Zeile. Die Kette ist heute `drivers.md → edr-hunting.md → updates.md`; die neue Seite kommt zwischen `edr-hunting.md` und `updates.md`. `tests/test_docs.py` und `tests/test_wiki.py` pinnen die Seitenlisten — mitziehen.
- **Assets:** `?v=` bumpen, wenn JS oder CSS sich ändert, und die Minima in `tests/test_drivers_ui.py::test_the_assets_moved_on` **und** dem gleichnamigen Test in `tests/test_edr_ui.py` mitziehen. Stand: `style.css` 113, `theme-cyberpunk.css` 44, `app.js` 192, `theme-layout.css` bleibt 14.
- **Statusfarben in beiden Stylesheets.** Kein Erfolgsgrün für `unprobed`/`stale`. Rot bleibt dem Haltungsbanner (`test_only_the_posture_banner_may_be_red`).
- **Geschlossene Listen:** jede neue Funktion und Konstante im EDR- oder DRIVERS-Block von `app.js` kommt in die Listen von `tests/test_edr_ui.py` bzw. `tests/test_drivers_ui.py`; ein neues Element-Id ebenso.
- **Testkommando:** `.venv/bin/python -m pytest -q --timeout=25 --timeout-method=thread --ignore=tests/test_rizin.py`. Bekannt und nicht unser: `tests/test_firewall_api.py::test_a_way_out_that_will_not_close_is_retried_recorded_and_shown` und `tests/test_site.py::test_the_ten_features_become_cards_with_their_picture`.
- `node --check webui/static/js/app.js` muss durchlaufen.

## Review Focus

1. **Eine Box, auf der nichts gemessen wurde** (kein `probe.json`): `/api/kd/status` sagt `unprobed`, KERNEL zeigt den Grund und den Skriptpfad, `/api/kd/open` antwortet `409` und startet **keinen** Prozess. Nichts liest sich als „läuft nicht". → Task 4, Task 6.
2. **Ein feindliches Kommando aus dem Browser**: Kommandoketten mit `;`, `\n`, `\0`, Steuerzeichen, Unicode-Varianten, `.shell`, `!!`, `.load` fremder Erweiterungen, ein Schreibkommando mit führenden Leerzeichen, ein als Abfrage getarntes `g`. Jedes wird mit einem Satz verweigert, ohne dass kd es sieht. → Task 2.
3. **Symbole fehlen oder passen nicht zum Build**: die vier symbolabhängigen Abfragen werden nicht ausgeführt; `status` sagt `symbols: stale` mit erwarteter und vorhandener Signatur. Eine Antwort, die trotzdem käme, wird nicht als Ergebnis gezeigt. → Task 3, Task 5, Task 6.
4. **kd stirbt, hängt oder antwortet zu viel**: ein Timeout beendet die Sitzung mit Grund, ein Antwortdeckel lässt sie leben, ein zweites `open` bekommt `409` statt einer zweiten Sitzung, und der Prozess ist nach dem Ende der Web-UI weg (Job-Objekt). → Task 2, Task 4.
5. **Das PPL-Artefakt fehlt** (der Normalfall auf ARM64): `/api/ppl/status` nennt Architektur, Pfad und die drei Dateien, INSIDE zeigt keinen Knopf, und der Installer endet mit `exit 0` und der Meldung, statt zu scheitern. → Task 8, Task 10.

---

## Dateien

| Datei | Verantwortung |
|---|---|
| `scripts/probe-local-kd.ps1` (neu) | Die Messung auf der Box; schreibt `C:\tools\kd\probe.json`; ändert nichts |
| `webui/kd_session.py` (neu) | Allowlist, benannte Abfragen, Sitzung (Prozess, Tor, Timeouts, Deckel, Reaper) |
| `webui/kd_probe.py` (neu) | Marker lesen und urteilen; Symbolzustand; reine Logik |
| `webui/ppl_grant.py` (neu) | Artefakt-Vertrag, Erhebungsablauf, `HelperReader` |
| `webui/app.py` | Routen `/api/kd/*` und `/api/ppl/status`, Win32-Glue, Symbolpfade |
| `scripts/install-debuggers.ps1` (neu) | Debugging Tools for Windows aus dem SDK, native Architektur |
| `scripts/install-makemeppl.ps1` (neu) | Artefakt installieren oder benennen, was fehlt |
| `scripts/fetch-symbols.py` (neu), `Makefile`, `make.ps1` | `make symbols` auf dem Host |
| `scripts/create-workbench-vm-macos.sh` (neu), `Makefile`, `make.ps1` | `make workbench-vm` |
| `webui/templates/index.html`, `webui/static/js/app.js`, `style.css`, `theme-cyberpunk.css` | KERNEL in beiden Tabs, INSIDE, das KD-Panel |
| `tests/fake_kd.py` (neu); `tests/test_kd_*.py`, `tests/test_ppl_*.py`, `tests/test_kernel_views_ui.py` (neu) | Tests |
| `docs/kernel-views.md` (neu), `docs/README.md`, `docs/api.md`, `docs/troubleshooting.md`, `docs/installation.md`, `README.md` | Doku |

---

# Teil A — Die kd-Sitzung

### Task 1: Die Probe auf der Box

**Files:**
- Create: `scripts/probe-local-kd.ps1`, `tests/test_kd_scripts.py`
- Modify: `Vagrantfile`, `Vagrantfile.utm`, `scripts/setup-macos-utm.sh` (Namenszeile, wie `tdc-unisolate.ps1`), `scripts/deploy-utm.py` (Skriptliste)

**Interfaces:**
- Produces: `scripts/probe-local-kd.ps1 [-Force]`, schreibt `C:\tools\kd\probe.json`:
  `{"at": <ISO>, "build": <str>, "arch": "arm64"|"x64"|…, "kd": <Pfad|null>,
  "secure_boot": <bool|null>, "debug": <bool|null>, "elevated": <bool>,
  "verdict": "works"|"refused"|"unavailable"|"error", "reason": <Satz>,
  "command": <str|null>, "output": <str|null>}`.
- Reihenfolge der Prüfung, und bei der ersten negativen endet es:
  1. Administrator? sonst `error`;
  2. `kd.exe` der **OS-Architektur** gefunden (`Debuggers\arm64\kd.exe` bzw. `x64`, unter `C:\Program Files (x86)\Windows Kits\10\Debuggers`)? sonst `unavailable` mit dem erwarteten Pfad und `install-debuggers.ps1`;
  3. Secure Boot aus (`HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State\UEFISecureBootEnabled`)? sonst `refused`, mit dem Hinweis auf `set-workbench-mode.ps1` und `make workbench-prep`;
  4. Kernel-Debugging an? `bcdedit /enum {current}` wird **roh** in `output` gelegt und nie geparst; geurteilt wird aus `NtQuerySystemInformation(SystemKernelDebuggerInformation)` über `systeminfo`-freies PowerShell (`Add-Type` P/Invoke). Ist es aus: `refused`.
  5. Erst dann: `kd.exe -kl -c "!drvobj Null 1;q"` mit einem Timeout von 60 s, die Ausgabe gekappt auf 8 KB. Enthält sie die Dispatch-Zeile: `works`; sonst `refused` mit der ersten nicht-leeren Zeile als Grund.
- Das Skript setzt **nichts**. `-Force` überschreibt nur einen vorhandenen Marker.

- [ ] **Step 1: Failing tests schreiben** (`tests/test_kd_scripts.py`, nach dem Muster von `tests/test_driver_scripts.py:274-293` und `:395-410`)

```python
def test_the_probe_changes_nothing():
    text = read("scripts/probe-local-kd.ps1")
    for forbidden in ("bcdedit /set", "bcdedit /debug", "Set-ItemProperty", "sc.exe create", "New-Service"):
        assert forbidden not in text

def test_the_probe_satisfies_the_house_rules():
    # header with source and licence, param block, $ErrorActionPreference, exit codes documented
    ...

def test_the_probe_decides_in_this_order():
    text = read("scripts/probe-local-kd.ps1")
    order = [text.index(k) for k in ("IsInRole", "Debuggers", "UEFISecureBootEnabled", "KernelDebugger", "-kl")]
    assert order == sorted(order)

def test_the_probe_never_parses_bcdedit_words():
    text = read("scripts/probe-local-kd.ps1")
    assert "bcdedit" in text and not re.search(r'bcdedit[^\n]*-match', text)

def test_the_probe_reaches_the_vm():
    # named in Vagrantfile, Vagrantfile.utm and scripts/setup-macos-utm.sh exactly once each
    ...
```

- [ ] **Step 2: Tests laufen lassen, Fehlschlag prüfen** — `pytest tests/test_kd_scripts.py` → FAIL
- [ ] **Step 3: Skript schreiben, Namenszeilen in die drei Pfade**
- [ ] **Step 4:** `pytest tests/test_kd_scripts.py tests/test_tool_update_scripts.py tests/test_docs.py` → PASS
- [ ] **Step 5: Commit** — `feat(kd): a probe on the box decides whether local kernel debugging works here`

---

### Task 2: Die Allowlist und die benannten Abfragen

**Files:**
- Create: `webui/kd_session.py` (nur Allowlist und Abfragen in dieser Task), `tests/test_kd_allowlist.py`
- Modify: die fünf Deploy-Stellen, `docs/troubleshooting.md`

**Interfaces:**
- Produces:
  - `MAX_COMMAND = 2000`; `class KdRefused(ValueError)`.
  - `check_command(text) -> None` — wirft `KdRefused(<ein Satz>)`. Geprüft in dieser Reihenfolge: kein `str`; leer; länger als `MAX_COMMAND`; `\n`/`\r`; `\0`; jedes andere Steuerzeichen oder `\x7f`; dann **pro `;`-getrenntem Teil** (nach `strip()`) `_check_one`.
  - `_check_one(part)` — der erste Token (bis Leerzeichen) muss **wörtlich** in `ALLOWED` stehen oder eine erlaubte Erweiterung `!…` aus `EXTENSIONS` sein. Alles andere: *"'<token>' is not on the read-only allowlist of this session"*. Kein Präfix-Match, keine Normalisierung außer `strip()` und `casefold()` für den Vergleich.
  - `ALLOWED: frozenset` — nur Lesen: `dt`, `dps`, `dp`, `dq`, `dd`, `db`, `du`, `dc`, `x`, `ln`, `lm`, `!drvobj`, `!devobj`, `!object`, `!fltkd.filters`, `!process`, `!thread` ist **nicht** dabei (Stacks gibt es lokal nicht), `.sympath` nur lesend (ohne Argument), `version`, `q`.
  - `EXTENSIONS: frozenset` — `kdexts`, `fltkd`; `.load`/`.loadby` sind **nicht** in `ALLOWED` (eine Erweiterung wird nicht nachgeladen).
  - `REFUSED_EXAMPLES: tuple` — die Angriffsliste, die der Test benutzt und die Doku zeigt.
  - `QUERIES: dict[str, dict]` — die benannten Abfragen aus dem Design. Je Eintrag: `{"label", "command", "needs_symbols": bool, "argument": None|"name"|"address"}`. Namen: `driver_object`, `device_object`, `minifilters`, `process_callbacks`, `thread_callbacks`, `image_callbacks`, `process_protection`.
  - `build_query(name, argument=None) -> str` — setzt das Argument ein, nachdem es geprüft wurde: ein Treibername gegen `^[A-Za-z0-9_.-]{1,64}$`, eine Adresse gegen `^0x[0-9A-Fa-f]{1,16}$`. Sonst `KdRefused`. Das Ergebnis geht **selbst** noch durch `check_command`.

- [ ] **Step 1: Failing tests schreiben**

```python
import pytest
from kd_session import KdRefused, check_command, build_query, QUERIES, ALLOWED

@pytest.mark.parametrize("bad", [
    "ed nt!KdDebuggerEnabled 0", "eb 0 1", "w 0", ".write_cmd x", "bp nt!NtCreateFile", "ba r4 0",
    "bu x", "g", "p", "t", "wt", ".crash", ".dump /f x.dmp", ".reboot", ".restart", ".kill", ".attach 4",
    ".shell -ci whoami", "!!dir", ".load mydll", ".loadby sos clr", "r", "k", "kb",
    "!drvobj Null 1; g", "!drvobj Null 1\ng", "!drvobj\x00 1", "!drvobj Null \x1b[1m",
    " ed 0 1", "ED 0 1", "\u0435d 0 1", "dt" * 2000, "", None, 7, ".sympath+ c:\\x",
])
def test_a_command_that_writes_executes_or_escapes_is_refused(bad):
    with pytest.raises(KdRefused) as exc:
        check_command(bad)
    assert str(exc.value)

@pytest.mark.parametrize("good", ["!drvobj WdFilter 7", "!fltkd.filters", "dt nt!_EPROCESS 0xffff8000 Protection",
                                  "dps nt!PspCreateProcessNotifyRoutine L40", "lm", "version", "q"])
def test_a_read_command_is_allowed(good):
    check_command(good)

def test_every_query_is_itself_allowed_and_names_its_symbol_need():
    for name, q in QUERIES.items():
        assert set(q) == {"label", "command", "needs_symbols", "argument"}
        check_command(build_query(name, {"name": "WdFilter", "address": "0xffff8000"}.get(q["argument"])))
    assert {n for n, q in QUERIES.items() if q["needs_symbols"]} == {
        "process_callbacks", "thread_callbacks", "image_callbacks", "process_protection"}

@pytest.mark.parametrize("bad", ["Wd Filter", "Wd;Filter", "../x", "0xZZ", "0x" + "f" * 20, "", None])
def test_a_query_argument_is_checked_before_it_is_put_in(bad):
    with pytest.raises(KdRefused):
        build_query("driver_object", bad)

def test_no_execution_or_write_token_is_on_the_allowlist():
    assert not ({"g", "p", "t", "r", "k", "bp", "ba", "bu", ".dump", ".crash", ".reboot",
                 ".load", ".loadby", ".shell"} & {t.casefold() for t in ALLOWED})
```

- [ ] **Step 2: Tests laufen lassen, Fehlschlag prüfen**
- [ ] **Step 3: Allowlist und Abfragen schreiben.** Der Modul-Header nennt den Grund für die Positivliste und zitiert, dass lokales kd laut Microsoft schreiben *darf*.
- [ ] **Step 4:** `pytest tests/test_kd_allowlist.py tests/test_docs.py` → PASS
- [ ] **Step 5: Commit** — `feat(kd): a fail-closed read-only allowlist and the named kernel queries`

---

### Task 3: Der Symbolzustand und das Probe-Urteil

**Files:**
- Create: `webui/kd_probe.py`, `tests/test_kd_probe.py`
- Modify: die fünf Deploy-Stellen, `docs/troubleshooting.md`

**Interfaces:**
- Produces (reine Logik, kein I/O außer dem, was der Aufrufer übergibt):
  - `VERDICTS = ("works", "refused", "unavailable", "error", "unprobed")`.
  - `read_marker(text: str | None) -> dict` — JSON des Markers zu
    `{"verdict", "reason", "at", "build", "arch", "command", "output", "stale_build": bool}`.
    - `None` oder leer → `{"verdict": "unprobed", "reason": "nothing has measured local kernel debugging on this box yet: run scripts\\probe-local-kd.ps1 as administrator", …}`.
    - Kaputtes JSON, fehlendes `verdict`, unbekanntes `verdict` → `unprobed` mit dem Grund, **nie** `works`.
  - `marker_build_matches(marker, build) -> bool|None` — `None`, wenn eines fehlt. Stimmt der Build nicht, ist `stale_build` wahr und `verdict` wird auf `unprobed` **gesetzt**, mit dem Grund „gemessen auf Build X, diese Box läuft Y".
  - `symbol_state(expected: dict|None, found: dict|None) -> dict` —
    `{"state": "ok"|"stale"|"missing"|"unread", "expected", "found", "reason"}`.
    `expected`/`found` sind `{"guid", "age", "name"}` aus dem PDB-Debug-Directory des `ntoskrnl.exe` der Box bzw. aus dem Store. `missing` heißt kein Store, `stale` heißt Store da und Signatur anders, `unread` heißt eines von beiden war nicht lesbar.
  - `queries_available(marker, symbols) -> dict[str, dict]` — pro Abfrage aus `kd_session.QUERIES`: `{"available": bool, "reason": str|None}`. `needs_symbols` plus `symbols["state"] != "ok"` ergibt nicht verfügbar mit dem Symbolgrund; `verdict != "works"` ergibt für **alle** nicht verfügbar mit dem Probe-Grund.

- [ ] **Step 1: Failing tests schreiben**

```python
def test_no_marker_is_unprobed_and_names_the_script():
    out = read_marker(None)
    assert out["verdict"] == "unprobed" and "probe-local-kd.ps1" in out["reason"]

@pytest.mark.parametrize("text", ["{not json", "{}", '{"verdict": "fine"}', '{"verdict": null}', "[]", "null"])
def test_a_marker_that_says_nothing_usable_is_unprobed_never_works(text):
    assert read_marker(text)["verdict"] == "unprobed"

def test_a_marker_measured_on_another_build_is_unprobed_again():
    m = read_marker('{"verdict": "works", "build": "26100.1", "reason": "ok"}')
    out = marker_build_matches(m, "26220.5770")
    assert out is False and m["stale_build"] and m["verdict"] == "unprobed"

@pytest.mark.parametrize("expected,found,state", [
    ({"guid": "A", "age": 1}, None, "missing"),
    ({"guid": "A", "age": 1}, {"guid": "B", "age": 1}, "stale"),
    ({"guid": "A", "age": 1}, {"guid": "A", "age": 1}, "ok"),
    (None, {"guid": "A", "age": 1}, "unread"),
])
def test_the_symbol_state_tells_missing_from_stale_from_unread(expected, found, state):
    out = symbol_state(expected, found)
    assert out["state"] == state and out["reason"]

def test_a_symbol_hungry_query_is_not_available_without_symbols():
    avail = queries_available(read_marker('{"verdict": "works", "reason": "ok"}'),
                             symbol_state({"guid": "A", "age": 1}, None))
    assert avail["minifilters"]["available"] and not avail["process_callbacks"]["available"]
    assert "symbol" in avail["process_callbacks"]["reason"].lower()

def test_nothing_is_available_while_the_probe_did_not_say_works():
    avail = queries_available(read_marker(None), symbol_state({"guid": "A", "age": 1}, {"guid": "A", "age": 1}))
    assert not any(v["available"] for v in avail.values())
```

- [ ] **Step 2: Tests laufen lassen, Fehlschlag prüfen**
- [ ] **Step 3: Modul schreiben**
- [ ] **Step 4:** `pytest tests/test_kd_probe.py tests/test_docs.py` → PASS
- [ ] **Step 5: Commit** — `feat(kd): the probe verdict and the symbol state as named states, never a guess`

---

### Task 4: Die Sitzung

**Files:**
- Modify: `webui/kd_session.py` (die Sitzung dazu)
- Create: `tests/fake_kd.py`, `tests/test_kd_session.py`

**Interfaces:**
- Consumes: `check_command`, `build_query` (Task 2).
- Produces:
  - `KD_EXE_ENV = "TDC_KD"` — der Pfad, den ein Test und die Box setzen.
  - Fehler: `KdTimeout`, `KdDied`, `KdBusy`, `KdTooLarge`, `KdNotOpen`, alle mit einem Satz.
  - `COMMAND_TIMEOUT = 60.0`, `QUERY_TIMEOUT = 120.0`, `START_TIMEOUT = 120.0`, `ANSWER_MAX = 8 << 20`, `IDLE_SECONDS = 900`, `GATE_WAIT = 2.0`.
  - `class KdSessions(exe=None, idle_seconds=IDLE_SECONDS)` mit `max_sessions = 1`:
    - `open() -> dict` — `{"session": <id>, "exe", "started_at", "banner"}`. Eine zweite offene Sitzung: `KdBusy`.
    - `command(sid, text) -> str` — durch `check_command`, dann an kd.
    - `query(sid, name, argument=None) -> {"name", "command", "output"}`.
    - `close(sid)`, `describe()`, `reap()`.
  - Die Rahmung: kd wird mit `-kl` gestartet; jede Anfrage wird mit einem Echo-Marker eingerahmt (`.echo <nonce>`), und gelesen wird bis zum Marker — nicht bis zum Prompt, weil der Prompt in der Ausgabe stehen kann. `.echo` steht dafür in `ALLOWED`.
  - Unter Windows liegt der Prozess in einem Job-Objekt, das mit der Web-UI stirbt; das Muster ist `rizin_sessions._Job`.
  - `KdTimeout`/`KdDied` **beenden** die Sitzung; `KdTooLarge` nicht.
- `tests/fake_kd.py`: ein Python-Skript, das `-kl` erwartet, einen Banner schreibt, Zeilen liest, `.echo <nonce>` beantwortet und für die Abfragen feste Antworten liefert. Schalter über Umgebung: `FAKE_KD_SLOW=<cmd>:<s>`, `FAKE_KD_CRASH=<cmd>`, `FAKE_KD_HUGE=<cmd>:<bytes>`, `FAKE_KD_NO_KL` (verweigert `-kl` wie eine Box ohne Debugging).

- [ ] **Step 1: Failing tests schreiben**

```python
def test_a_session_answers_a_query_and_closes(kd):            # fake_kd over TDC_KD
    s = kd.open()["session"]
    out = kd.query(s, "driver_object", "WdFilter")
    assert "Dispatch routines" in out["output"] and out["command"].startswith("!drvobj")
    kd.close(s)

def test_only_one_session_at_a_time(kd):
    kd.open()
    with pytest.raises(KdBusy):
        kd.open()

def test_a_refused_command_never_reaches_kd(kd, log):
    s = kd.open()["session"]
    with pytest.raises(KdRefused):
        kd.command(s, ".shell -ci whoami")
    assert ".shell" not in log.read()

def test_a_command_that_hangs_ends_the_session_with_a_reason(kd_slow):
    s = kd_slow.open()["session"]
    with pytest.raises(KdTimeout):
        kd_slow.command(s, "lm")
    assert kd_slow.describe()["session"] is None

def test_an_answer_over_the_cap_is_named_and_the_session_lives(kd_huge):
    s = kd_huge.open()["session"]
    with pytest.raises(KdTooLarge):
        kd_huge.command(s, "lm")
    assert kd_huge.describe()["session"] == s

def test_kd_that_dies_is_a_named_error_not_a_hang(kd_crash):
    ...  # KdDied, and describe() has no session

def test_a_box_that_refuses_kl_is_a_named_error(kd_no_kl):
    with pytest.raises(KdDied) as exc:
        kd_no_kl.open()
    assert "local kernel debugging" in str(exc.value).lower()

def test_an_idle_session_is_reaped(kd):
    ...  # idle_seconds=0, reap() closes it, describe() empty

def test_a_command_on_a_closed_session_is_not_open(kd):
    with pytest.raises(KdNotOpen):
        kd.command("nope", "lm")
```

- [ ] **Step 2: Tests laufen lassen, Fehlschlag prüfen**
- [ ] **Step 3: Sitzung und Fake schreiben**
- [ ] **Step 4:** `pytest tests/test_kd_session.py tests/test_kd_allowlist.py` → PASS
- [ ] **Step 5: Commit** — `feat(kd): one local session at a time, bounded, framed and reaped`

---

### Task 5: Symbole vom Host — `make symbols`

**Files:**
- Create: `scripts/fetch-symbols.py`, `tests/test_symbol_fetch.py`
- Modify: `Makefile` (`.PHONY: symbols`, Ziel mit `##`-Hilfe, wie `geoip:` `:549-551`), `make.ps1` (`ValidateSet`, Fall `'symbols'`), `docs/installation.md` (Zieltabelle), `.gitignore`

**Interfaces:**
- Produces: `scripts/fetch-symbols.py [--kernel PATH] [--out DIR] [--dry-run]`.
  - Liest **PDB-Name, GUID und Age aus dem Debug-Directory** eines `ntoskrnl.exe` (das der Box, über den Deploy-Pfad geholt oder per `--kernel` benannt) — mit `pefile`, das schon Abhängigkeit ist. Keine Vermutung über die Version.
  - Holt `https://msdl.microsoft.com/download/symbols/<pdb>/<GUID><age>/<pdb>` und legt einen Store `<out>/<pdb>/<GUID><age>/<pdb>` an, dazu `<out>/store.json` mit `{"pdb", "guid", "age", "kernel_build", "fetched_at", "source"}`.
  - `--dry-run` druckt, was es holen würde, und holt nichts.
  - Der Store ist **gitignoriert** (`prebuilt/symbols/`); das Skript ist committet — das Muster von `fetch-geoip.py`.
  - Funktionen, die der Test direkt aufruft: `pdb_signature(data: bytes) -> {"pdb", "guid", "age"} | None`, `symbol_url(sig) -> str`, `store_path(out, sig) -> str`.
- Nicht in dieser Task: die VM-Seite (das Deployen des Stores). Sie steht in Task 6 über `SYMBOL_DIR`.

- [ ] **Step 1: Failing tests schreiben**

```python
def test_the_signature_comes_out_of_the_binary_not_a_guess():
    sig = pdb_signature(make_pe_with_codeview(pdb="ntkrnlmp.pdb", guid="3A2B...", age=1))
    assert sig == {"pdb": "ntkrnlmp.pdb", "guid": "3A2B...", "age": 1}

@pytest.mark.parametrize("data", [b"", b"MZ", b"MZ" + b"\0" * 4096])
def test_a_file_without_a_codeview_record_is_none_not_an_exception(data):
    assert pdb_signature(data) is None

def test_the_url_and_the_store_path_are_the_symbol_server_layout():
    sig = {"pdb": "ntkrnlmp.pdb", "guid": "ABC", "age": 2}
    assert symbol_url(sig) == "https://msdl.microsoft.com/download/symbols/ntkrnlmp.pdb/ABC2/ntkrnlmp.pdb"
    assert store_path("/out", sig).endswith("/out/ntkrnlmp.pdb/ABC2/ntkrnlmp.pdb")

def test_a_pdb_name_from_the_binary_cannot_escape_the_store():
    for bad in ("../../x.pdb", "a/b.pdb", "a\\b.pdb", "", "x" * 300):
        with pytest.raises(ValueError):
            store_path("/out", {"pdb": bad, "guid": "A", "age": 1})

def test_dry_run_fetches_nothing():
    ...  # no network call, exit 0, the URL printed

def test_the_make_target_and_the_gitignore_are_there():
    assert "\nsymbols:" in read("Makefile") and "prebuilt/symbols/" in read(".gitignore")
    assert "'symbols'" in read("make.ps1")
```

- [ ] **Step 2: Tests laufen lassen, Fehlschlag prüfen**
- [ ] **Step 3: Skript, `make`-Ziele, Doku-Zeile, `.gitignore`**
- [ ] **Step 4:** `pytest tests/test_symbol_fetch.py tests/test_docs.py` → PASS
- [ ] **Step 5: Commit** — `feat(kd): make symbols fetches the box's own ntoskrnl.pdb into a local store`

---

### Task 6: Die Routen und `install-debuggers.ps1`

**Files:**
- Modify: `webui/app.py` (Abschnitt `# --- KD ---` hinter dem EDR-Abschnitt), `docs/api.md`
- Create: `scripts/install-debuggers.ps1`, `tests/test_kd_api.py`
- Modify: `tests/conftest.py` (die Fixture `tdc`), `Vagrantfile`, `Vagrantfile.utm`, `scripts/setup-macos-utm.sh` (Provisioner-Reihenfolge, vor `install-webui.ps1`), `tests/test_kd_scripts.py`

**Interfaces:**
- Consumes: `kd_session`, `kd_probe`, `_posture()`.
- Produces:
  - `KD_PROBE_FILE = C:\tools\kd\probe.json` (überschreibbar; in Tests `tmp_path`), `SYMBOL_DIR = C:\tools\kd\symbols`, `_kd_sessions = None` (faul), `_kd_marker()`, `_kd_symbols()`.
  - `GET /api/kd/status` → `{"arch", "exe": <Pfad|null>, "posture": {secure_boot, kernel_debug}, "probe": <read_marker-Antwort>, "symbols": <symbol_state>, "queries": <queries_available>, "session": <id|null>}`. Diese Route **öffnet nie** eine Sitzung.
  - `POST /api/kd/open` → `409 {"error": …, "probe": …}`, solange `probe.verdict != "works"`; sonst `200 {"session": …}`; eine zweite: `409 {"busy": true}`.
  - `POST /api/kd/query` `{session, name, argument?}` → `200 {"name", "command", "output"}`; `400` bei unbekannter Abfrage oder schlechtem Argument; `409 {"unavailable": true, "reason"}`, wenn `queries_available` sie nicht erlaubt (**vor** jedem Aufruf von kd).
  - `POST /api/kd/command` `{session, command}` → `200 {"output"}`; `400 {"refused": <Satz>}` bei `KdRefused`; `409` bei `KdBusy`; `504` bei `KdTimeout`; `500` bei `KdDied`/`KdTooLarge`, jeweils mit Satz.
  - `POST /api/kd/close` → `200 {"closed": <id>}`; `404`, wenn keine offen ist.
  - `scripts/install-debuggers.ps1`: holt `winsdksetup.exe` und installiert still
    `/features OptionId.WindowsDesktopDebuggers /quiet /norestart`, legt einen
    `tdc-release.txt`-Marker, nennt den Pfad des nativen `kd.exe`, und endet mit
    `exit 0`, wenn der Download nicht geht (nur unter `-Force` mit `exit 1`) —
    das Hausmuster.
- `conftest.py`: `KD_PROBE_FILE`, `SYMBOL_DIR` nach `tmp_path`, `_kd_sessions` auf `None`.

- [ ] **Step 1: Failing tests schreiben**

```python
def test_status_without_a_marker_is_unprobed_and_opens_nothing(tdc, client):
    out = client.get("/api/kd/status").get_json()
    assert out["probe"]["verdict"] == "unprobed" and out["session"] is None
    assert client.post("/api/kd/open").status_code == 409

def test_open_is_refused_while_the_probe_did_not_say_works(tdc, client, marker):
    marker('{"verdict": "refused", "reason": "Secure Boot is on"}')
    r = client.post("/api/kd/open")
    assert r.status_code == 409 and "Secure Boot" in r.get_json()["error"]

def test_a_query_that_needs_symbols_is_409_before_kd_is_asked(tdc, client, marker, fake_kd, log):
    marker('{"verdict": "works", "reason": "ok"}')            # no symbol store
    s = client.post("/api/kd/open").get_json()["session"]
    r = client.post("/api/kd/query", json={"session": s, "name": "process_callbacks"})
    assert r.status_code == 409 and r.get_json()["unavailable"]
    assert "PspCreateProcessNotifyRoutine" not in log.read()

def test_a_query_without_symbols_still_answers_the_ones_that_need_none(tdc, client, marker, fake_kd):
    ...  # minifilters → 200, output from fake_kd

def test_a_write_command_is_400_and_kd_never_sees_it(tdc, client, marker, fake_kd, log):
    ...  # {"refused": …}, log has no "ed "

def test_the_timeout_is_504_and_the_session_is_gone(tdc, client, marker, fake_kd_slow):
    ...

def test_a_second_open_is_409_busy(tdc, client, marker, fake_kd):
    ...

def test_close_without_a_session_is_404(tdc, client):
    assert client.post("/api/kd/close").status_code == 404

def test_the_installer_satisfies_the_house_rules_and_reaches_the_vm():
    ...  # as tests/test_driver_scripts.py:274 and :395 do
```

- [ ] **Step 2: Tests laufen lassen, Fehlschlag prüfen**
- [ ] **Step 3: Routen, Installer, `docs/api.md`-Zeilen unter `### Kernel debugger`**
- [ ] **Step 4:** `pytest tests/test_kd_api.py tests/test_kd_scripts.py tests/test_docs.py` → PASS
- [ ] **Step 5: Commit** — `feat(kd): the kd routes, which ask the kernel nothing a named state forbids`

---

### Task 7: KERNEL in beiden Tabs und das KD-Panel

**Files:**
- Modify: `webui/templates/index.html` (`#drivers-kernel` `:1578-1585` verliert `data-plan="D"` und `.drivers-panel-later`, bekommt `id="drivers-kernel-body"`; ein faltbares `KD`-Panel im unteren Bereich von DRIVERS; `?v=`), `webui/static/js/app.js`, `webui/static/css/style.css`, `theme-cyberpunk.css`
- Modify: `tests/test_drivers_ui.py` (die geschlossenen Listen, `test_the_dossier_has_the_four_sections_with_the_later_ones_disabled` `:193-206`, der Asset-Ratchet), `tests/test_edr_ui.py`
- Create: `tests/test_kernel_views_ui.py`

**Interfaces:**
- Consumes: `/api/kd/status`, `/api/kd/open`, `/api/kd/query`, `/api/kd/command`, `/api/kd/close`.
- Produces: ein Block `KERNEL VIEWS` am Ende von `app.js` mit dem Präfix `kd`:
  - `kdState = {status, statusError, session, output, outputError, busy, notice}`;
  - `kdRefresh()`, `kdTabShown()` (von DRIVERS **und** EDR aufgerufen), `kdOpen()`, `kdClose()`, `kdRunQuery(name, argument)`, `kdRunCommand()`, `kdStatusHtml(status)`, `kdQueriesHtml(status)`, `kdOutputHtml(state)`, `kdClosedHtml(status)`;
  - Element-Ids: `kd-state`, `kd-queries`, `kd-output`, `kd-command`, `kd-notice`, `drivers-kernel-body`.
  - `driversRenderDossier` schreibt `#drivers-kernel-body` ← `kdClosedHtml(kdState.status)`, solange `probe.verdict != "works"`, sonst die drei treiberbezogenen Abfragen als Knöpfe (`driver_object`, `device_object`, `minifilters`).
  - Der KERNEL-Abschnitt von EDR HUNTING (`#edr-kernel`) zeigt dasselbe für den Agent: die Callback-Abfragen und `process_protection` seines Prozesses, oder `kdClosedHtml`.
- Die Wörter, wörtlich:
  - `unprobed`: *"Nothing has measured local kernel debugging on this box yet. Run `scripts\probe-local-kd.ps1` as administrator; this tab will not guess."*
  - `refused`: *"The box refuses local kernel debugging: {reason}"*
  - `unavailable`: *"No kernel debugger is installed for this architecture: {reason}"*
  - `error`: *"The probe could not finish: {reason}"*
  - Symbol-Zustand `missing`/`stale`/`unread`: der Satz nennt den Zustand, die erwartete und die vorhandene Signatur und `make symbols`.
  - Unter der Konsole, immer: *"A local session can read memory. It cannot break in, step, show registers or stacks, or write a dump — those commands are not offered."*
- Kein Knopf, der nichts tut: ist eine Abfrage nicht verfügbar, steht ihr Grund an ihrer Stelle.

- [ ] **Step 1: Failing tests schreiben** (nach dem Muster von `tests/test_edr_ui.py`: `_block()`, geschlossene Listen, `PRELUDE`)

```python
def test_the_drivers_kernel_panel_is_no_longer_a_plan_placeholder():
    assert 'data-plan="D"' not in INDEX_HTML and 'id="drivers-kernel-body"' in INDEX_HTML

def test_an_unprobed_box_says_so_in_both_tabs_and_offers_no_button():
    html = kd_closed_html({"probe": {"verdict": "unprobed", "reason": "run scripts\\probe-local-kd.ps1"}})
    assert "will not guess" in html and "<button" not in html

@pytest.mark.parametrize("verdict,word", [("refused", "refuses"), ("unavailable", "No kernel debugger"),
                                          ("error", "could not finish")])
def test_each_verdict_has_its_own_sentence(verdict, word):
    ...

def test_a_query_that_needs_symbols_shows_its_reason_instead_of_a_button():
    html = kd_queries_html(status_with(queries={"process_callbacks": {"available": False, "reason": "symbols are missing"}}))
    assert "symbols are missing" in html and "kdRunQuery('process_callbacks'" not in html

def test_the_console_says_what_local_kd_cannot_do():
    assert "cannot break in" in kd_output_html({}) or "cannot break in" in _block()

def test_output_from_the_kernel_reaches_the_page_escaped():
    html = kd_output_html({"output": "<img src=x onerror=alert(1)>"})
    assert "<img" not in html and "&lt;img" in html

def test_no_success_colour_and_no_red_for_a_kd_state(): ...
def test_the_lists_of_the_tests_cover_the_whole_block(): ...
def test_the_assets_moved_on(): ...   # style.css 114, theme-cyberpunk 45, app.js 193
```

- [ ] **Step 2: Tests laufen lassen, Fehlschlag prüfen**
- [ ] **Step 3: Markup, Block, CSS, `?v=`-Bump, Ratchet in beiden UI-Tests**
- [ ] **Step 4:** `node --check webui/static/js/app.js && pytest tests/test_kernel_views_ui.py tests/test_drivers_ui.py tests/test_edr_ui.py tests/test_theme.py tests/test_frontend.py tests/test_docs.py` → PASS
- [ ] **Step 5: Commit** — `feat(kd): KERNEL in both tabs, with the named state where the kernel cannot be asked`

---

# Teil D — Der PPL-Vertrag

### Task 8: Der Artefakt-Vertrag und `/api/ppl/status`

**Files:**
- Create: `webui/ppl_grant.py`, `tests/test_ppl_grant.py`, `tests/test_ppl_api.py`
- Modify: `webui/app.py`, `docs/api.md`, die fünf Deploy-Stellen, `docs/troubleshooting.md`, `tests/conftest.py`

**Interfaces:**
- Produces:
  - `ARTIFACT_FILES = ("MakeMePPL.sys", "PplCtl.exe", "ppl_test.cer")`, `ARTIFACT_DIR = "prebuilt/makemeppl/<arch>"`.
  - `UPSTREAM_X64_ONLY` — der belegte Satz: *"MakeMePPL is x64-only upstream (its README requires a Windows x64 test VM) and ships no release, so there is no arm64 artifact to install; a kernel driver has no compatibility mode on arm64."*
  - `PROTECTION_ANTIMALWARE = 0x31`.
  - `artifact_state(arch, present: dict[str, bool], loaded: bool|None, build: str|None, supported_builds=None) -> dict` →
    `{"arch", "dir", "files": [{"name", "present"}], "complete": bool, "loaded", "build", "build_supported": bool|None, "state": "ready"|"incomplete"|"absent"|"unsupported_arch", "reason"}`.
    - `arch != "x64"` → `unsupported_arch` mit `UPSTREAM_X64_ONLY`, auch wenn Dateien dort lägen.
    - `loaded is None` heißt „nicht gelesen" und wird nie als `False` dargestellt.
  - `grant_steps(pid) -> tuple[dict, ...]` — der Ablauf als Daten, damit der Test ihn prüfen kann, ohne Windows: `set`, `query`, `resume`, `clear`, jeder mit `{"step", "command"|None, "expect"|None, "always": bool}`. `clear` hat `always: True`.
  - `verify_protection(answer: str) -> bool` — `True` nur, wenn `0x31` darin bestätigt ist; alles andere `False` (kein „sieht gut aus").
  - `class HelperReader(syscall_scan.ProcessReader)` — implementiert alle sieben Methoden über einen injizierten `run(args) -> str` (JSON). `modules_whole()` gibt **nur** dann eine Liste, wenn der Helfer ausdrücklich `complete: true` meldet, sonst `None`.
- `GET /api/ppl/status` → `{"artifact": <artifact_state>, "posture": {secure_boot, testsigning, hvci, makemeppl}, "closed": [<Gründe>]}`. Die Gründe sind dieselben Sätze, die `edr_agents.closed_sections` für INSIDE benutzt, plus der Artefakt-Grund — eine Quelle, nicht zwei.

- [ ] **Step 1: Failing tests schreiben**

```python
def test_arm64_is_unsupported_arch_with_the_upstream_reason():
    out = artifact_state("arm64", {f: False for f in ARTIFACT_FILES}, False, "26220.5770")
    assert out["state"] == "unsupported_arch" and "x64-only" in out["reason"]
    assert "compatibility mode" in out["reason"]

def test_a_file_that_is_there_and_one_that_is_not_are_both_named():
    out = artifact_state("x64", {"MakeMePPL.sys": True, "PplCtl.exe": False, "ppl_test.cer": True}, False, "26100.1")
    assert out["state"] == "incomplete" and [f["present"] for f in out["files"]] == [True, False, True]
    assert out["dir"].endswith("x64")

def test_loaded_that_was_not_read_is_not_false():
    assert artifact_state("x64", {f: True for f in ARTIFACT_FILES}, None, "26100.1")["loaded"] is None

def test_the_grant_always_clears_even_when_the_check_fails():
    steps = grant_steps(4242)
    assert [s["step"] for s in steps] == ["set", "query", "resume", "clear"]
    assert steps[-1]["always"] and "4242" in steps[0]["command"]

@pytest.mark.parametrize("answer,ok", [("Protection: 0x31", True), ("0x31", True), ("", False),
                                       ("Protection: 0x00", False), ("0x51", False), ("error", False)])
def test_only_a_confirmed_0x31_counts(answer, ok):
    assert verify_protection(answer) is ok

def test_the_helper_vouches_for_the_module_list_or_gives_none():
    assert HelperReader(run=lambda a: '{"modules": [], "complete": false}').modules_whole() is None
    assert HelperReader(run=lambda a: '{"modules": [], "complete": true}').modules_whole() == []

def test_the_status_route_names_arch_dir_files_and_the_closed_reasons(tdc, client):
    out = client.get("/api/ppl/status").get_json()
    assert out["artifact"]["dir"] and out["closed"] and len(out["artifact"]["files"]) == 3
```

- [ ] **Step 2: Tests laufen lassen, Fehlschlag prüfen**
- [ ] **Step 3: Modul und Route schreiben, `docs/api.md`-Zeile**
- [ ] **Step 4:** `pytest tests/test_ppl_grant.py tests/test_ppl_api.py tests/test_docs.py` → PASS
- [ ] **Step 5: Commit** — `feat(ppl): the artifact contract, the grant sequence and the helper reader`

---

### Task 9: `install-makemeppl.ps1`

**Files:**
- Create: `scripts/install-makemeppl.ps1`, Tests in `tests/test_ppl_scripts.py`
- Modify: `Vagrantfile`, `Vagrantfile.utm`, `scripts/setup-macos-utm.sh`, `.gitignore` (`prebuilt/` steht schon drin — prüfen und sonst ergänzen)

**Interfaces:**
- Produces: `scripts/install-makemeppl.ps1 [-Force]`:
  - bestimmt die OS-Architektur **aus der Registry** (Hausregel, nicht aus `$env:PROCESSOR_ARCHITECTURE`);
  - erwartet `prebuilt\makemeppl\<arch>\` mit den drei Dateien; fehlt etwas, endet es mit `exit 0` und nennt Pfad und Dateien (unter `-Force`: `exit 1`);
  - importiert `ppl_test.cer` nach `Cert:\LocalMachine\Root` **und** `Cert:\LocalMachine\TrustedPublisher`, bevor der Dienst angelegt wird;
  - legt den Kernel-Dienst an (`Type` 1, `Start` 3) und startet ihn; scheitert der Start, bleibt die Meldung bei der Ursache (Signatur, Test-Signing, Secure Boot) und der Dienst wird wieder entfernt;
  - baut **nichts** und lädt kein SDK;
  - schreibt einen `tdc-release.txt`-Marker.

- [ ] **Step 1: Failing tests schreiben**

```python
def test_the_installer_needs_no_artifact_to_exit_cleanly():
    text = read("scripts/install-makemeppl.ps1")
    assert "exit 0" in text and "prebuilt" in text and "makemeppl" in text

def test_the_certificate_goes_into_both_stores_before_the_service_is_made():
    text = read("scripts/install-makemeppl.ps1")
    assert text.index("TrustedPublisher") < text.index("New-Service") or text.index("TrustedPublisher") < text.index("sc.exe")
    assert "LocalMachine\\Root" in text

def test_the_installer_builds_nothing():
    for forbidden in ("msbuild", "winsdksetup", "Build.ps1", "cl.exe"):
        assert forbidden.lower() not in read("scripts/install-makemeppl.ps1").lower()

def test_the_installer_reads_the_architecture_from_the_registry(): ...
def test_the_installer_satisfies_the_house_rules_and_reaches_the_vm(): ...
```

- [ ] **Step 2: Tests laufen lassen, Fehlschlag prüfen**
- [ ] **Step 3: Skript schreiben, drei Provisioner-Zeilen**
- [ ] **Step 4:** `pytest tests/test_ppl_scripts.py tests/test_tool_update_scripts.py tests/test_docs.py` → PASS
- [ ] **Step 5: Commit** — `feat(ppl): install the MakeMePPL artifact, or say which three files are missing`

---

### Task 10: INSIDE zeigt den Vertrag

**Files:**
- Modify: `webui/static/js/app.js` (EDR-Block: `#edr-inside`), `webui/templates/index.html` (`?v=`), `tests/test_edr_ui.py`, `tests/test_kernel_views_ui.py`
- Modify: `webui/edr_agents.py` (`closed_sections` nimmt den Artefakt-Zustand statt eines festen Satzes), `tests/test_edr_agents.py`, `webui/app.py` (das Dossier übergibt ihn)

**Interfaces:**
- Consumes: `/api/ppl/status`.
- Produces: `edrInsideHtml(closed, ppl)` — die Gründe, dazu Architektur, Verzeichnis und die drei Dateien mit ihrem Zustand. Kein Knopf.
- `closed_sections(posture, artifact=None)`: der INSIDE-Satz kommt aus `artifact["reason"]`, wenn einer übergeben wird — damit die Seite nicht mehr behauptet „No MakeMePPL artifact is installed on this box", wenn eines da ist (der vertagte Minor aus dem Abschlussreview).

- [ ] **Step 1: Failing tests schreiben**

```python
def test_inside_names_the_three_files_and_offers_no_button():
    html = edr_inside_html(["needs PPL"], {"arch": "arm64", "dir": "prebuilt/makemeppl/arm64",
                                           "files": [{"name": "MakeMePPL.sys", "present": False}, ...],
                                           "state": "unsupported_arch", "reason": "x64-only upstream"})
    assert "MakeMePPL.sys" in html and "prebuilt/makemeppl/arm64" in html and "<button" not in html

def test_the_inside_reason_comes_from_the_artifact_not_from_a_fixed_sentence():
    assert "is installed" in closed_sections({"secure_boot": True}, {"state": "ready", "reason": "the artifact is installed"})["inside"][0]
```

- [ ] **Step 2: Tests laufen lassen, Fehlschlag prüfen**
- [ ] **Step 3: UI und `closed_sections` ändern, `?v=`-Bump und Ratchet**
- [ ] **Step 4:** `node --check webui/static/js/app.js && pytest tests/test_edr_ui.py tests/test_edr_agents.py tests/test_kernel_views_ui.py tests/test_edr_api.py` → PASS
- [ ] **Step 5: Commit** — `feat(ppl): INSIDE names the architecture, the path and the three files it waits for`

---

# Teil C — Die x64-Werkbank

### Task 11: `make workbench-vm` und die Doku

**Files:**
- Create: `scripts/create-workbench-vm-macos.sh`, `tests/test_workbench_vm.py`, `docs/kernel-views.md`
- Modify: `Makefile`, `make.ps1`, `docs/installation.md`, `docs/README.md`, `docs/edr-hunting.md` (`**Next:**` zeigt auf die neue Seite), `docs/drivers.md` (Querverweis), `tests/test_docs.py`, `tests/test_wiki.py`, `README.md`

**Interfaces:**
- Produces: `scripts/create-workbench-vm-macos.sh --iso PATH [--name NAME] [--disk GB] [--ram MB] [--dry-run]`:
  - prüft `qemu-system-x86_64` und die ISO, legt eine qcow2 an und schreibt ein Startskript;
  - **Secure Boot aus** (Firmware ohne `secboot`), **kein TPM**, TCG statt HVF, weil x86_64 auf Apple Silicon nicht virtualisiert werden kann;
  - installiert Windows **nicht**; es druckt die nächsten Schritte (Installation, dann `make deploy`, `install-debuggers.ps1`, `install-makemeppl.ps1`, `set-workbench-mode.ps1 -On`);
  - `--dry-run` legt nichts an;
  - jede Ausgabe nennt die Kosten: eine Größenordnung langsamer, **keine Detonationskammer**.
- `make workbench-vm` ruft es auf Darwin auf; auf anderen Plattformen sagt es, dass Hyper-V dafür eine normale x64-VM ist.
- `docs/kernel-views.md`: eine Seite über **beide** Teile — die kd-Sitzung (Probe, die vier Zustände, die Abfragen, Symbole, was lokales kd nicht kann) und den PPL-Vertrag (die drei Dateien, warum es auf ARM64 kein Artefakt gibt, mit den vier belegten Rahmenbedingungen des Designs), dazu die x64-Werkbank mit ihren Kosten und dem **ungeprüften** Teil.

- [ ] **Step 1: Failing tests schreiben**

```python
def test_the_script_never_virtualises_and_never_enables_secure_boot():
    text = read("scripts/create-workbench-vm-macos.sh")
    assert "tcg" in text.lower() and "hvf" not in text.lower()
    assert "secboot" not in text and "tpm" not in text.lower().replace("no tpm", "")

def test_the_script_installs_no_windows_and_says_the_cost():
    text = read("scripts/create-workbench-vm-macos.sh")
    assert "not a detonation chamber" in text.lower()
    assert "--dry-run" in text

def test_dry_run_creates_nothing(tmp_path): ...     # exit 0, no qcow2

def test_the_make_targets_and_the_docs_row_are_there():
    assert "\nworkbench-vm:" in read("Makefile") and "'workbench-vm'" in read("make.ps1")
    assert "workbench-vm" in read("docs/installation.md")

def test_the_page_is_reachable_and_says_what_is_untested():
    page = read("docs/kernel-views.md")
    assert page.startswith("# ") and page.rstrip().splitlines()[-1].startswith("**Next:**")
    assert "not been tested" in page.lower() or "ungeprüft" in page.lower()
    assert "kernel-views.md" in read("docs/README.md")
```

- [ ] **Step 2: Tests laufen lassen, Fehlschlag prüfen**
- [ ] **Step 3: Skript, `make`-Ziele, Seite, Links, die beiden Seitenlisten-Tests**
- [ ] **Step 4: Volle Suite** — das Testkommando aus *Global Constraints* → grün bis auf die zwei bekannten Fälle
- [ ] **Step 5: Commit** — `feat(workbench): an emulated x64 workbench VM, and the page that says what it costs`
