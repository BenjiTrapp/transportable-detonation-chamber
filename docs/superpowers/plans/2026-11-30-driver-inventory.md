# Treiber-Inventar und BYOVD-Abgleich — Implementierungsplan (Plan A von 5)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ein neuer Tab `DRIVERS`, der jeden Treiber der Box und jedes
mitgebrachte `.sys` als Record mit Hashes, Signatur, LOLDrivers-Treffer und
Blocklist-Zustand zeigt, persistiert und über die LOGS-Suche auffindbar macht.

**Architecture:** Reine Logik in vier neuen Modulen unter `webui/`
(`driver_policy.py`, `driver_catalog.py`, `driver_inventory.py`,
`driver_record.py`), importierbar ohne Flask und ohne Windows, Win32-Zugriffe
hinter einem injizierbaren Reader wie `syscall_scan.ProcessReader`. `app.py`
bekommt nur Routen und die ctypes-Glue. Records liegen als JSON in einem
`_ResultStore` und werden zusätzlich in eine neue LOGS-Quelle `drivers`
gespiegelt.

**Tech Stack:** Python 3.12, Flask, `pefile`, `cryptography`, ctypes,
Vanilla JS, pytest.

**Spec:** `docs/superpowers/specs/2026-11-30-driver-workbench-design.md`
(Abschnitte 1, 3, 9, 10, 11, 12, 13, 14 sowie *Architektur ist ein Parameter*;
Abschnitt 2 nur der lesende Teil)

## Nicht in diesem Plan

Aus dem Design, in eigenen Plänen: statische `.sys`-Analyse und Rizin-Funde
(Plan B), Haltungswechsel plus Treiber laden plus Effekt-Diff (Plan C),
kd-Sitzung (Plan D), PPL und MakeMePPL (Plan E). Dieser Plan liefert den Record,
den Tab und die Suche, auf die alle vier aufsetzen.

`/api/posture` ist hier **nur lesend** — es berichtet den Istzustand, weil der
BYOVD-Abgleich ohne den Blocklist-Zustand nicht interpretierbar ist. Der
Haltungswechsel und die Quittung an `/api/submit` gehören zu Plan C.

## Global Constraints

- Python **3.12** im Gast, Flask, kein Build-Step, Vanilla JS.
- Neue Module in `webui/` halten **reine Logik**: importierbar ohne Flask,
  ohne Windows, in CI auf macOS testbar. Win32 nur per **ctypes**, nie über ein
  Fremdbinary, und immer hinter einem injizierbaren Reader.
- **Architektur ist ein Parameter**: kein Teil dieses Plans wird auf x64
  festgeschrieben. Fehlendes wird als fehlende Datei benannt, nie als nicht
  unterstützte Architektur.
- Ein Treiber-Record wird über **SHA-256** identifiziert, nicht über den Pfad.
- `blocklist.state` ist ein **Tri-State**: `blocked` | `allowed` | `unknown`.
  `unknown` wird nie grün dargestellt und nie zu `allowed` verkürzt.
- `_normalize_scan` liefert für `Drivers` **`analyzed`**, nie `detected`.
- Jede `@app.route("/api/…")` braucht **genau eine** Zeile in der
  README-API-Tabelle (`tests/test_docs.py:22-28`).
- Tab-Buttons in `index.html`, README-`### Web UI Tabs`-Zeilen und die
  `<h4>`-Überschriften in `#help-usage` müssen **gleich und in gleicher
  Reihenfolge** sein (`tests/test_docs.py:54-65`).
- Jedes PNG in `static/` muss referenziert sein und jedes referenzierte
  existieren (`tests/test_docs.py:46-51`).
- Die `@mcp.tool()`-Menge muss der README-Liste **und** der dort genannten
  Anzahl entsprechen (`tests/test_docs.py:36-43`).
- Jedes neue `webui/*.py` muss in `deploy-utm.py`, im `Makefile`-`deploy`-Ziel
  **und** im `'deploy'`-Block von `make.ps1` stehen
  (`tests/test_docs.py:72-87`).
- Neue Install-Skripte erfüllen `tests/test_tool_update_scripts.py`:
  `param`-Block mit `[switch]$Force`, eine `-not $Force`-Zeile,
  `tdc-release.txt` plus `Set-Content`, ARM64 **aus der Registry**
  (`HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment`,
  `PROCESSOR_ARCHITEW6432`, `$isArm64 = ($osArch -eq "ARM64")`), **niemals**
  `$env:PROCESSOR_ARCHITECTURE -eq "ARM64"`, `Copy-Item`/`Move-Item` ins
  Zielverzeichnis mit `-ErrorAction Stop`, und `exit 1` nur unter `-Force`.
- Asset-`?v=` in `index.html` bumpen, wenn `app.js` oder CSS sich ändert
  (`tests/test_frontend.py:147-152`).
- `node --check webui/static/js/app.js` muss durchlaufen (CI).

## Review Focus

Fünf Eingaben, die das Design voraussetzt, ohne sie zu nennen. Jede bekommt
ihren Test in der Aufgabe, die den Code besitzt:

1. **Eine leere oder unlesbare Policy macht jeden Treiber `unknown`, nicht
   `allowed`.** Keine Deny-Regel zu finden heißt „keine Aussage", nicht „nicht
   blockiert". Der umgekehrte Fehlschluss erklärt jede Box zum BYOVD-Paradies.
   → Aufgabe 2.
2. **Eine Datei mit Endung `.sys`, die kein Treiber ist** (umbenannte DLL, Text,
   abgeschnittenes PE): kommt als `kind: unknown` mit Grund in den Record, nie
   als Treiber und nie als Ausnahme. → Aufgabe 3.
3. **Zwei Pfade, ein SHA-256** (dieselbe Datei in `System32\drivers` und im
   Dienst-Pfad, oder zweimal hochgeladen): **ein** Record mit zwei Pfaden, nicht
   zwei Records. → Aufgabe 4.
4. **Ein Dienst, dessen `ImagePath` auf eine gelöschte Datei zeigt**, oder eine
   Datei, die nicht gelesen werden darf: Record mit `state: missing`
   beziehungsweise `unreadable`, kein 500, und das Inventar läuft weiter. →
   Aufgabe 3.
5. **Ein Katalogeintrag ohne `KnownVulnerableSamples` oder mit abweichendem
   Schema**: wird gezählt und übersprungen, nicht geraten, und bringt den Ladevorgang
   nicht um. → Aufgabe 2.

---

## Dateien

| Datei | Verantwortung |
|---|---|
| `webui/driver_policy.py` (neu) | Blocklist: XML und `.p7b` → Deny-Regeln. Kein Abgleich |
| `webui/driver_catalog.py` (neu) | LOLDrivers-Katalog laden, normalisieren, gegen Regeln abgleichen |
| `webui/driver_record.py` (neu) | Der Record: Form, Zusammenführung über SHA-256, Serialisierung, LOGS-Ereignisse |
| `webui/driver_inventory.py` (neu) | Die vier Quellen und ihre Reader-Verträge |
| `webui/log_store.py` | `SOURCES` und `SOURCE_CAPS` um `drivers`; Collector liest Sysmon EID 6 |
| `webui/app.py` | Routen, ctypes-Glue (`SystemModuleInformation`), Posture-Leser, `_normalize_scan`-Zweig, `_ResultStore`-Instanz |
| `webui/templates/index.html` | Tab-Button, `#tab-drivers`, Hilfe-Abschnitt, `?v=`-Bump |
| `webui/static/js/app.js` | Block `DRIVERS` |
| `webui/static/css/style.css`, `theme-cyberpunk.css`, `theme-layout.css` | Zustandsfarben |
| `scripts/fetch-loldrivers.py` (neu), `Makefile`, `make.ps1` | Host-Seite: Katalog und Policy holen |
| `scripts/install-loldrivers.ps1` (neu), `Vagrantfile`, `Vagrantfile.utm`, `scripts/setup-macos-utm.sh` | Bereitstellung im Gast |
| `mcp/server.py` | `tdc_drivers_list`, `tdc_driver_report` |
| `README.md`, `docs/drivers.md` (neu), `docs/api-drivers.md` (neu) | Doku |
| `tests/test_driver_policy.py`, `test_driver_catalog.py`, `test_driver_inventory.py`, `test_driver_record.py`, `test_drivers_api.py`, `test_drivers_ui.py` (neu) | Tests |
| `tests/samples/drivers/` (neu) | Fixtures: Policy-XML, Policy-Blob, Katalog-JSON, ein winziges `.sys`, eine umbenannte DLL |

---

### Task 1: Policy aus XML

**Files:**
- Create: `webui/driver_policy.py`
- Test: `tests/test_driver_policy.py`
- Create: `tests/samples/drivers/policy_small.xml`, `policy_empty.xml`

**Interfaces:**
- Consumes: nichts
- Produces:
  ```python
  @dataclass(frozen=True)
  class DenyRule:
      kind: str            # "hash" | "filename" | "signer"
      value: str           # Hex-Digest klein, Dateiname klein, oder TBS-Hash klein
      rule_id: str
      algorithm: str | None = None   # "sha1" | "sha256" | "authenticode_sha1" | "authenticode_sha256"
      friendly_name: str | None = None

  @dataclass(frozen=True)
  class Policy:
      source: str                       # "xml" | "p7b"
      version: str | None
      rules: tuple[DenyRule, ...]
      counts: dict[str, int]            # kind -> Anzahl
      note: str | None = None

  def parse_policy_xml(text: str) -> Policy
  def digests(policy: Policy) -> dict[str, frozenset[str]]   # algorithm -> Digests
  def filenames(policy: Policy) -> frozenset[str]
  def signers(policy: Policy) -> frozenset[str]
  ```

- [ ] **Step 1: Fixtures anlegen**

`policy_small.xml` nach dem Schema der veröffentlichten Microsoft-Blocklist: ein
`<SiPolicy>` mit `<FileRules>` aus zwei `<Deny>` (eines mit `Hash` in SHA-256-
Länge, eines mit `FileName`) und einem `<Signers><Signer>` mit
`<CertPublisher Value="…"/>` plus `<CertRoot Type="TBS" Value="…"/>`, dazu
`<SigningScenarios>`, die den Signer in `Deny` referenzieren.
`policy_empty.xml`: dasselbe Gerüst, `<FileRules/>` leer, keine Signer.

- [ ] **Step 2: Failing tests schreiben**

```python
def test_hash_rules_are_read_with_their_algorithm():
    p = parse_policy_xml(read("policy_small.xml"))
    assert ("sha256", 1) in [(r.algorithm, 1) for r in p.rules if r.kind == "hash"]
    assert digests(p)["sha256"] == frozenset({"aa" * 32})

def test_filename_rules_are_lowercased():
    assert filenames(parse_policy_xml(read("policy_small.xml"))) == frozenset({"vulndrv.sys"})

def test_signer_rules_carry_the_tbs_hash():
    assert signers(parse_policy_xml(read("policy_small.xml"))) == frozenset({"bb" * 20})

def test_an_empty_policy_has_no_rules_and_says_so():
    p = parse_policy_xml(read("policy_empty.xml"))
    assert p.rules == () and p.counts == {} and p.note

def test_allow_rules_are_ignored():
    # ein <Allow> mit demselben Hash darf keine DenyRule werden
    assert all(r.rule_id != "ID_ALLOW_A" for r in parse_policy_xml(read("policy_small.xml")).rules)

def test_malformed_xml_raises_policy_error_not_a_bare_exception():
    with pytest.raises(PolicyError):
        parse_policy_xml("<SiPolicy>")
```

- [ ] **Step 3: Tests laufen lassen, Fehlschlag prüfen**

Run: `python -m pytest tests/test_driver_policy.py -v`
Expected: FAIL, `ModuleNotFoundError: webui.driver_policy`

- [ ] **Step 4: `parse_policy_xml`, `digests`, `filenames`, `signers` und `PolicyError` in `webui/driver_policy.py` implementieren**

`xml.etree.ElementTree`, Namespace-tolerant (Tag-Namen über `tag.rpartition("}")`
vergleichen). Nur Regeln, die in einem `Deny`-Kontext referenziert werden oder
`<Deny>`-Elemente sind. Hex-Werte klein, Dateinamen klein.

- [ ] **Step 5: Tests laufen lassen, Erfolg prüfen**

Run: `python -m pytest tests/test_driver_policy.py -v` → PASS

- [ ] **Step 6: Commit**

```bash
git add webui/driver_policy.py tests/test_driver_policy.py tests/samples/drivers
git commit -m "feat(drivers): read deny rules from a CI policy XML"
```

---

### Task 2: Katalog und Abgleich

**Files:**
- Create: `webui/driver_catalog.py`
- Test: `tests/test_driver_catalog.py`
- Create: `tests/samples/drivers/loldrivers_small.json`

**Interfaces:**
- Consumes: `driver_policy.Policy`, `digests`, `filenames`, `signers`
- Produces:
  ```python
  @dataclass(frozen=True)
  class CatalogEntry:
      id: str
      name: str                 # Dateiname des bekannten Samples, klein
      tags: tuple[str, ...]
      category: str | None
      link: str
      commands: str | None
      sha256: frozenset[str]
      sha1: frozenset[str]
      md5: frozenset[str]
      publishers: frozenset[str]
      imports: tuple[str, ...]

  @dataclass(frozen=True)
  class Catalog:
      entries: tuple[CatalogEntry, ...]
      by_sha256: dict[str, CatalogEntry]
      by_sha1: dict[str, CatalogEntry]
      by_md5: dict[str, CatalogEntry]
      fetched_at: str | None
      skipped: int                      # Einträge ohne brauchbares Sample
      source: str

  def load_catalog(text: str, fetched_at: str | None = None) -> Catalog
  def match(catalog: Catalog, *, digests: Mapping[str, str]) -> CatalogEntry | None
  def blocklist_state(entry: CatalogEntry | None, policy: Policy | None, *,
                      digests: Mapping[str, str],
                      name: str, tbs: str | None) -> dict
  ```
  `blocklist_state` liefert
  `{"state": "blocked"|"allowed"|"unknown", "rule_kind": str|None, "rule_id": str|None,
  "policy_source": str|None, "basis": list[str], "complete": bool}`.

  **`digests` statt einzelner Hash-Argumente, und warum** (Ruling 5): eine
  Hash-Regel in einer CI-Policy ist ein **Authenticode- oder Page-Hash**, nicht
  der SHA-256 der Datei. Wer nur Datei-Hashes vergleicht, übersieht echte
  Blocks und behauptet `allowed`, wo die Datei blockiert ist. Schlüssel von
  `digests`: `sha256`, `sha1`, `md5`, `authenticode_sha256`,
  `authenticode_sha1` — vorhanden ist, was der Aufrufer berechnen konnte.
  `basis` listet, was wirklich verglichen wurde; `complete` ist `False`, sobald
  ein Authenticode-Digest fehlte. `allowed` heißt damit „keine Regel getroffen",
  nicht „nicht blockiert".

- [ ] **Step 1: Fixture anlegen**

`loldrivers_small.json`: drei Einträge — einer mit vollständigen
`KnownVulnerableSamples` (MD5/SHA1/SHA256, `Publisher`, `Imports`), einer, dessen
Sample nur einen SHA-256 hat, einer **ohne** `KnownVulnerableSamples`.

- [ ] **Step 2: Failing tests schreiben**

```python
def test_entries_without_samples_are_counted_and_skipped():
    c = load_catalog(read("loldrivers_small.json"))
    assert len(c.entries) == 2 and c.skipped == 1

def test_match_prefers_sha256_then_sha1_then_md5():
    c = load_catalog(read("loldrivers_small.json"))
    assert match(c, digests={"sha256": "aa" * 32}).id == "entry-full"
    assert match(c, digests={"sha256": "00" * 32, "sha1": "bb" * 20}).id == "entry-full"
    assert match(c, digests={"sha256": "00" * 32, "sha1": "00" * 20, "md5": "cc" * 16}).id == "entry-full"
    assert match(c, digests={"sha256": "00" * 32}) is None

def test_a_hash_deny_rule_makes_it_blocked_and_names_the_rule():
    s = blocklist_state(entry, policy, digests={"sha256": "aa" * 32}, name="vulndrv.sys", tbs=None)
    assert s["state"] == "blocked" and s["rule_kind"] == "hash" and s["rule_id"] == "ID_DENY_A"
    assert s["basis"] == ["sha256"]

def test_an_authenticode_digest_is_compared_too():          # Ruling 5
    s = blocklist_state(entry, policy, digests={"sha256": "99" * 32,
                                                "authenticode_sha256": "aa" * 32},
                        name="other.sys", tbs=None)
    assert s["state"] == "blocked" and "authenticode_sha256" in s["basis"]

def test_a_missing_authenticode_digest_makes_the_answer_incomplete():   # Ruling 5
    s = blocklist_state(entry, policy, digests={"sha256": "99" * 32}, name="other.sys", tbs=None)
    assert s["state"] == "allowed" and s["complete"] is False

def test_a_signer_deny_rule_blocks_by_tbs():
    s = blocklist_state(entry, policy, digests={"sha256": "99" * 32}, name="other.sys", tbs="bb" * 20)
    assert s["state"] == "blocked" and s["rule_kind"] == "signer" and s["basis"] == ["signer_tbs"]

def test_a_catalog_entry_without_a_matching_rule_is_allowed():
    assert blocklist_state(entry, policy, ..., name="other.sys", tbs=None)["state"] == "allowed"

def test_no_policy_means_unknown_never_allowed():        # Review Focus 1
    assert blocklist_state(entry, None, ...)["state"] == "unknown"

def test_an_empty_policy_means_unknown_never_allowed():  # Review Focus 1
    assert blocklist_state(entry, parse_policy_xml(read("policy_empty.xml")), ...)["state"] == "unknown"

def test_a_file_not_in_the_catalog_is_unknown_even_with_a_policy():
    assert blocklist_state(None, policy, ...)["state"] == "unknown"

def test_a_truncated_catalog_raises_catalog_error():
    with pytest.raises(CatalogError):
        load_catalog("[{")
```

- [ ] **Step 3: Tests laufen lassen, Fehlschlag prüfen**

- [ ] **Step 4: `load_catalog`, `match`, `blocklist_state`, `CatalogError` implementieren**

Reihenfolge in `blocklist_state`: Hash-Regel (sha256, sha1, md5, dazu die
Authenticode-Varianten), dann Signer über `tbs`, dann Dateiname. Fehlt die
Policy oder hat sie keine Regeln, ist das Ergebnis `unknown` mit
`policy_source=None` — die Entscheidung aus Review Focus 1 steht als Kommentar
an der Stelle, die sie trifft.

- [ ] **Step 5: Tests laufen lassen, Erfolg prüfen**

- [ ] **Step 6: Commit**

```bash
git commit -m "feat(drivers): match a file against the LOLDrivers catalog and the deny rules"
```

---

### Task 3: Inventar und die vier Quellen

**Files:**
- Create: `webui/driver_inventory.py`
- Test: `tests/test_driver_inventory.py`
- Create: `tests/samples/drivers/tiny.sys`, `tests/samples/drivers/renamed.sys`

**Interfaces:**
- Consumes: nichts aus Aufgabe 1 und 2
- Produces:
  ```python
  class SystemReader(Protocol):
      def kernel_modules(self) -> list[dict]: ...      # [{"name","path","base","size"}]
      def kernel_services(self) -> list[dict]: ...     # [{"service","image_path","start"}]
      def driver_files(self) -> list[str]: ...         # Pfade in System32\drivers
      def read_file(self, path: str) -> bytes: ...
      def stat(self, path: str) -> dict | None: ...    # None = existiert nicht

  @dataclass(frozen=True)
  class Found:
      path: str
      source: str          # "loaded" | "disk" | "dropped" | "uploaded"
      service: str | None
      base: int | None
      size: int | None
      state: str           # "ok" | "missing" | "unreadable"
      detail: str | None

  def collect(reader: SystemReader, *, dropped: Sequence[str] = (), uploaded: Sequence[str] = ()) -> list[Found]
  def identify(data: bytes) -> dict
  ```
  `identify` liefert `{"kind": "wdm"|"kmdf"|"minifilter"|"unknown", "arch": "x64"|"arm64"|"x86"|None, "subsystem": int|None, "detail": str|None}` —
  `kind` ist `unknown`, wenn Subsystem nicht `IMAGE_SUBSYSTEM_NATIVE` (1) ist
  oder kein Import von `ntoskrnl.exe`/`hal.dll`/`wdfldr.sys`/`fltmgr.sys`
  vorliegt, mit `detail` als Grund.

- [ ] **Step 1: Fixtures anlegen**

`tiny.sys`: ein minimales PE mit Subsystem 1 und Import `ntoskrnl.exe` (per
`pefile` erzeugt oder von Hand gebaut, einige hundert Byte).
`renamed.sys`: eine beliebige kleine DLL, umbenannt.

- [ ] **Step 2: Failing tests schreiben**

```python
def test_identify_names_a_wdm_driver():
    assert identify(read_bytes("tiny.sys"))["kind"] == "wdm"

def test_identify_refuses_a_renamed_dll_with_a_reason():     # Review Focus 2
    out = identify(read_bytes("renamed.sys"))
    assert out["kind"] == "unknown" and out["detail"]

def test_identify_survives_a_truncated_file():               # Review Focus 2
    assert identify(b"MZ")["kind"] == "unknown"

def test_a_service_pointing_at_a_deleted_file_is_missing():  # Review Focus 4
    found = collect(FakeReader(services=[{"service": "ghost", "image_path": r"C:\gone.sys"}]))
    assert [f.state for f in found] == ["missing"]

def test_an_unreadable_file_is_unreadable_and_the_rest_continues():   # Review Focus 4
    found = collect(FakeReader(files=[r"C:\a.sys", r"C:\b.sys"], unreadable={r"C:\a.sys"}))
    assert {f.state for f in found} == {"unreadable", "ok"}

def test_a_loaded_module_wins_over_the_same_path_on_disk():
    found = collect(FakeReader(modules=[{"name": "a.sys", "path": r"C:\a.sys", "base": 1, "size": 2}],
                               files=[r"C:\a.sys"]))
    assert [f.source for f in found] == ["loaded"]

def test_every_source_is_represented():
    found = collect(FakeReader(modules=[mod], files=[r"C:\d.sys"],
                               services=[{"service": "s", "image_path": r"C:\s.sys"}]),
                    dropped=[r"C:\drop.sys"], uploaded=[r"C:\up.sys"])
    assert {f.source for f in found} == {"loaded", "disk", "dropped", "uploaded"}
```

`FakeReader` lebt in der Testdatei und implementiert `SystemReader` — genau das,
wofür der Vertrag existiert.

- [ ] **Step 3: Tests laufen lassen, Fehlschlag prüfen**

- [ ] **Step 4: `collect`, `identify`, `SystemReader`, `Found` implementieren**

`identify` über `pefile` (`OPTIONAL_HEADER.Subsystem`,
`FILE_HEADER.Machine`, Importnamen). `collect` fängt pro Pfad, nie global: ein
Fehler wird ein `Found` mit `state`, keine Ausnahme.

- [ ] **Step 5: Tests laufen lassen, Erfolg prüfen**

- [ ] **Step 6: Commit**

```bash
git commit -m "feat(drivers): collect drivers from loaded modules, services, disk and drops"
```

---

### Task 4: Der Record

**Files:**
- Create: `webui/driver_record.py`
- Test: `tests/test_driver_record.py`

**Interfaces:**
- Consumes: `driver_inventory.Found`, `identify`, `driver_catalog.match`,
  `blocklist_state`, `driver_policy.Policy`
- Produces:
  ```python
  def build(found: list[Found], *, read: Callable[[str], bytes],
            verify: Callable[[str], dict],
            catalog: Catalog | None, policy: Policy | None,
            posture: dict, now: str) -> list[dict]

  def merge(records: list[dict]) -> list[dict]      # über sha256
  def log_events(record: dict) -> list[dict]        # [{"time","message","fields"}]
  ```
  Record-Form wie in Abschnitt 9 des Designs; zusätzlich `paths: [str]` statt
  eines einzelnen Pfads, `sources: [str]`, und `posture` als eingebettetes Dict.

  `verify(path)` ist **injiziert**, weil die Authenticode-Prüfung in `app.py`
  lebt (`_authenticode_verify`, `:12610`, `_pe_embedded_signature`, `:12593`)
  und dieses Modul ohne Flask importierbar bleiben muss. Es liefert
  `{"signer": str|None, "publisher": str|None, "tbs": str|None, "status": str,
  "signed_at": str|None}`; `tbs` ist der kleingeschriebene TBS-Hash, den
  `blocklist_state` für die Signer-Regeln braucht. Aufgabe 5 übergibt einen
  Wrapper, die Tests einen Fake.

- [ ] **Step 1: Failing tests schreiben**

```python
def test_two_paths_one_sha256_become_one_record_with_two_paths():   # Review Focus 3
    recs = build([found_a, found_b_same_bytes], ...)
    assert len(recs) == 1 and sorted(recs[0]["paths"]) == [r"C:\a.sys", r"C:\b.sys"]
    assert set(recs[0]["sources"]) == {"loaded", "disk"}

def test_a_missing_file_still_yields_a_record_without_hashes():
    assert build([found_missing], ...)[0]["sha256"] is None

def test_the_record_carries_the_posture_it_was_built_under():
    assert build([found_a], ..., posture={"testsigning": True})[0]["posture"]["testsigning"] is True

def test_the_signer_comes_from_the_injected_verifier():
    recs = build([found_a], ..., verify=lambda p: {"signer": "Acme", "tbs": "bb" * 20,
                                                   "publisher": "Acme", "status": "valid",
                                                   "signed_at": "2013-04-01T00:00:00Z"})
    assert recs[0]["signer"] == "Acme" and recs[0]["signature"]["signed_at"].startswith("2013")

def test_a_signer_deny_rule_reaches_the_record_through_the_tbs():
    assert build([found_a], ..., policy=signer_policy, verify=verify_with_tbs)[0]["blocklist"]["state"] == "blocked"

def test_log_events_expose_the_searchable_fields():
    ev = log_events(record)[0]
    assert {"sha256", "name", "signer", "blocklist", "severity"} <= set(ev["fields"])

def test_an_unknown_blocklist_state_is_never_written_as_allowed():
    rec = build([found_a], ..., catalog=catalog, policy=None)[0]
    assert rec["blocklist"]["state"] == "unknown" and rec["blocklist"]["policy_source"] is None
```

- [ ] **Step 2: Tests laufen lassen, Fehlschlag prüfen**

- [ ] **Step 3: `build`, `merge`, `log_events` implementieren**

Hashes werden einmal pro Pfad gelesen und über `sha256` zusammengeführt;
`merge` vereinigt `paths`, `sources` und behält den „stärksten" Zustand
(`dropped` > `uploaded` > `loaded` > `disk`, Ruling 11: `sources` hält alle,
die Präzedenz entscheidet nur die primär angezeigte — und dass ein Sample den
Treiber mitgebracht hat, steht nirgends sonst, während `loaded` ein eigenes
Feld hat).

- [ ] **Step 4: Tests laufen lassen, Erfolg prüfen**

- [ ] **Step 5: Commit**

```bash
git commit -m "feat(drivers): assemble driver records keyed by sha256"
```

---

### Task 5: Routen, Persistenz und Posture

**Files:**
- Modify: `webui/app.py` (neuer Abschnitt `# --- Drivers (DRIVERS tab) ---`,
  `_normalize_scan` bei `:503`, `_ResultStore`-Instanz bei den anderen bei `:7273`)
- Test: `tests/test_drivers_api.py`

**Interfaces:**
- Consumes: alle vier Module
- Produces: `/api/posture`, `/api/drivers`, `/api/drivers/<sha256>`,
  `/api/drivers/inventory`, `/api/drivers/catalog`;
  `_driver_records = _ResultStore(DRIVER_RESULTS_DIR, limit=600)`;
  `_win32_system_reader()` als `SystemReader`-Implementierung über ctypes
  (`NtQuerySystemInformation(SystemModuleInformation)`, Registry, Dateisystem).

  **Diese Aufgabe besitzt die Pfadkonstanten** und Aufgabe 8 schreibt genau
  dorthin: `LOLDRIVERS_DIR = r"C:\tools\loldrivers"`,
  `CATALOG_FILE = LOLDRIVERS_DIR + r"\loldrivers.json"`,
  `POLICY_FILE = LOLDRIVERS_DIR + r"\policy.xml"`,
  `DRIVER_RESULTS_DIR` neben den anderen Ergebnisverzeichnissen.

- [ ] **Step 1: Failing tests schreiben**

```python
def test_posture_reports_every_field_even_when_nothing_can_be_read(tdc, client):
    d = client.get("/api/posture").get_json()
    assert {"secure_boot", "hvci", "blocklist", "testsigning", "kernel_debug", "makemeppl"} <= set(d)

def test_drivers_is_empty_before_an_inventory_run(tdc, client):
    assert client.get("/api/drivers").get_json()["drivers"] == []

def test_inventory_stores_records_and_lists_them(tdc, client, monkeypatch):
    # SystemReader gefälscht, Katalog und Policy aus den Fixtures
    assert client.post("/api/drivers/inventory").status_code == 200
    assert client.get("/api/drivers").get_json()["drivers"][0]["sha256"]

def test_a_record_survives_a_restart_through_the_result_store(tdc, client):
    client.post("/api/drivers/inventory")
    sha = client.get("/api/drivers").get_json()["drivers"][0]["sha256"]
    app_module._driver_records = app_module._ResultStore(app_module.DRIVER_RESULTS_DIR, limit=600)
    assert client.get(f"/api/drivers/{sha}").status_code == 200

def test_an_unknown_sha256_is_404(tdc, client):
    assert client.get("/api/drivers/" + "ff" * 32).status_code == 404

def test_a_bad_sha256_is_400_not_404(tdc, client):
    assert client.get("/api/drivers/nope").status_code == 400

def test_catalog_route_reports_missing_artifacts_as_a_state(tdc, client):
    d = client.get("/api/drivers/catalog").get_json()
    assert d["catalog"]["state"] == "missing" and d["policy"]["state"] == "missing"

def test_normalize_scan_maps_drivers_to_analyzed():
    assert _normalize_scan("Drivers", {"flag_count": 3})[0] == "analyzed"
```

- [ ] **Step 2: Tests laufen lassen, Fehlschlag prüfen**

- [ ] **Step 3: Routen, `_driver_records`, `_win32_system_reader()` und den `_normalize_scan`-Zweig implementieren**

Die Inventarisierung läuft auf einem eigenen Thread mit Timeout wie
`_syscall_read_process` (`app.py:10220`) und antwortet bei Überschreitung mit
504. `_record_scan("Drivers", …)` pro Lauf, nicht pro Record.

- [ ] **Step 4: Tests laufen lassen, Erfolg prüfen**

- [ ] **Step 5: `webui/driver_*.py` in `deploy-utm.py`, `Makefile`-`deploy` und `make.ps1`-`'deploy'` eintragen**

Run: `python -m pytest tests/test_docs.py -v` → PASS (prüft die Dreifach-Parität)

- [ ] **Step 6: Commit**

```bash
git commit -m "feat(drivers): routes, record store and posture read"
```

---

### Task 6: Suche — LOGS-Quelle und Sysmon EID 6

**Files:**
- Modify: `webui/log_store.py:60-63` (`SOURCES`, `SOURCE_CAPS`), `:699` (Collector)
- Modify: `webui/app.py:14367` (`_read_sysmon_for_logs`-Aufrufer)
- Test: `tests/test_log_store.py` (erweitern), `tests/test_logs_api.py` (erweitern)

**Interfaces:**
- Consumes: `driver_record.log_events`
- Produces: Quelle `"drivers"` im Store;
  `drivers_from_sysmon(events: list[dict]) -> list[dict]` für Sysmon EID 6 mit
  `fields` aus `ImageLoaded`, `Hashes`, `Signed`, `Signature`,
  `SignatureStatus`; dazu die Farbklasse `logs-source-drivers` in
  `style.css` **und** `theme-cyberpunk.css` — die LOGS-Chips werden aus
  `/api/logs/sources` gerendert, eine Quelle ohne Klasse bleibt farblos.

- [ ] **Step 1: Failing tests schreiben**

```python
def test_drivers_is_a_known_source_with_a_cap():
    assert "drivers" in log_store.SOURCES and log_store.SOURCE_CAPS["drivers"] > 0

def test_a_driver_event_is_searchable_by_its_fields(tdc, client):
    # Ereignis einspielen, dann: q=blocklist=allowed
    assert client.get("/api/logs/search?q=blocklist%3Dallowed").get_json()["count"] == 1

def test_driver_load_events_come_from_sysmon_event_6():
    store = log_store.LogStore(persist_dir=None)
    c = log_store.Collector(store, read_sysmon=fake_sysmon([event_6]), read_powershell=none,
                            read_firewall=none)
    c.tick()
    assert store.snapshot()[0]["fields"]["image_loaded"].endswith(".sys")

def test_the_collector_asks_sysmon_for_event_6():
    asked = []
    log_store.Collector(store, read_sysmon=lambda ids, since: asked.append(ids) or []).tick()
    assert 6 in asked[0]

def test_an_event_6_without_a_process_id_is_still_stored():
    # EID 6 trägt keine ProcessId - das darf das Ereignis nicht verwerfen
    ev = drivers_from_sysmon([{"event_id": 6, "ImageLoaded": r"C:\x.sys", "Hashes": "SHA256=AA"}])
    assert len(ev) == 1 and "pid" not in ev[0]["fields"]
```

Die genauen Namen der Reader-Parameter von `Collector` stehen im Vertrag bei
`webui/log_store.py:25` — übernimm sie von dort, statt sie zu erfinden.

- [ ] **Step 2: Tests laufen lassen, Fehlschlag prüfen**

- [ ] **Step 3: `SOURCES`, `SOURCE_CAPS` und den Sysmon-Aufruf von `[3, 22]` auf `[3, 6, 22]` erweitern, `drivers_from_sysmon` schreiben**

- [ ] **Step 4: Tests laufen lassen, Erfolg prüfen**

- [ ] **Step 5: Commit**

```bash
git commit -m "feat(drivers): driver findings and Sysmon driver loads are searchable"
```

---

### Task 7: Der Tab

**Files:**
- Modify: `webui/templates/index.html` (Tab-Button nach `syscalls`,
  `#tab-drivers`, `#help-usage`-Abschnitt, `?v=`-Bump)
- Modify: `webui/static/js/app.js` (Block `DRIVERS`, `switchTab`-Hook)
- Modify: `webui/static/css/style.css`, `theme-cyberpunk.css`, `theme-layout.css`
- Test: `tests/test_drivers_ui.py`

**Interfaces:**
- Consumes: `/api/drivers`, `/api/drivers/<sha256>`, `/api/drivers/catalog`,
  `/api/posture`
- Produces: `renderDrivers()`, `driversTabShown()`, `driverOpenDetail(sha256)`

- [ ] **Step 1: Failing tests schreiben**

```python
def test_the_tab_button_exists_and_sits_after_syscalls():
    assert tab_order().index("drivers") == tab_order().index("syscalls") + 1

def test_unknown_is_not_rendered_with_the_success_colour():   # Review Focus 1
    assert "drivers-state-unknown" in css() and "--success" not in rule_for("drivers-state-unknown")

def test_every_state_has_a_colour_in_both_stylesheets():
    for state in ("blocked", "allowed", "unknown"):
        assert f"drivers-state-{state}" in read("style.css")
        assert f"drivers-state-{state}" in read("theme-cyberpunk.css")

def test_the_posture_banner_is_in_the_markup():
    assert 'id="drivers-posture"' in markup()

def test_the_dossier_has_the_four_sections_with_the_later_ones_disabled():
    m = markup()
    assert all(s in m for s in ("drivers-identity", "drivers-static", "drivers-dynamic", "drivers-kernel"))
    assert 'data-plan="B"' in m and 'data-plan="C"' in m and 'data-plan="D"' in m
```

Die Gleichheit der drei Tab-Listen prüft `tests/test_docs.py:54-65` bereits —
hier kein zweiter Test dafür.

- [ ] **Step 2: Tests laufen lassen, Fehlschlag prüfen**

- [ ] **Step 3: Markup, JS-Block und Zustandsfarben implementieren**

Liste links, Dossier rechts, unten faltbar `BEFUNDE` und `KATALOG`. Die Liste
**dämpft** beim Filtern, statt Zeilen zu entfernen. Drei Zustandsfarben:
`blocked` neutral, `allowed` warnend, `unknown` gedämpft.

Das Dossier hat **alle vier** Abschnitte aus Abschnitt 1 des Designs
(`drivers-identity`, `drivers-static`, `drivers-dynamic`, `drivers-kernel`).
Gefüllt ist hier nur *Identität*; die anderen drei tragen `data-plan` und einen
Satz, welcher Plan sie füllt. Sie jetzt anzulegen kostet nichts und erspart
später den Umbau des Layouts.

- [ ] **Step 4: Tests und Syntaxprüfung laufen lassen**

Run: `node --check webui/static/js/app.js && python -m pytest tests/test_drivers_ui.py tests/test_frontend.py -v` → PASS

- [ ] **Step 5: Commit**

```bash
git commit -m "feat(drivers): the DRIVERS tab"
```

---

### Task 8: Bereitstellung — Host und Gast

**Files:**
- Create: `scripts/fetch-loldrivers.py`, `scripts/install-loldrivers.ps1`
- Modify: `Makefile` (Ziel `loldrivers`), `make.ps1`, `Vagrantfile`,
  `Vagrantfile.utm`, `scripts/setup-macos-utm.sh`
- Test: `tests/test_driver_scripts.py`

**Interfaces:**
- Produces: `C:\tools\loldrivers\loldrivers.json`,
  `C:\tools\loldrivers\policy.xml` beziehungsweise `policy.p7b`,
  `C:\tools\loldrivers\tdc-release.txt`

- [ ] **Step 1: Failing tests schreiben**

```python
def test_the_install_script_satisfies_the_house_rules():
    # Force-Switch, -not $Force-Zeile, tdc-release.txt + Set-Content,
    # Registry-ARM64, kein $env:PROCESSOR_ARCHITECTURE -eq "ARM64"
    ...

def test_the_script_reaches_the_vm():
    # install-loldrivers.ps1 wird vom Glob erfasst; Provisioner in beiden
    # Vagrantfiles und im SCRIPTS-Array von setup-macos-utm.sh
    ...

def test_fetch_writes_both_artifacts_and_a_stamp(tmp_path):
    ...
```

- [ ] **Step 2: Tests laufen lassen, Fehlschlag prüfen**

- [ ] **Step 3: Skripte und Provisioner schreiben**

`fetch-loldrivers.py` nach dem Muster von `scripts/fetch-geoip.py`.
`install-loldrivers.ps1` nimmt die Dateien aus `prebuilt/loldrivers`, wenn
vorhanden, und lädt sonst selbst — Provisionierung darf ins Netz.

- [ ] **Step 4: Tests laufen lassen, Erfolg prüfen**

- [ ] **Step 5: Commit**

```bash
git commit -m "feat(drivers): fetch and install the LOLDrivers catalog and the blocklist"
```

---

### Task 9: MCP und Doku

**Files:**
- Modify: `mcp/server.py`, `README.md`
- Create: `docs/drivers.md`, `docs/api-drivers.md`
- Modify: `tests/test_mcp.py`

**Interfaces:**
- Produces: `tdc_drivers_list(state: str | None = None)`,
  `tdc_driver_report(sha256: str)`

- [ ] **Step 1: Failing tests schreiben**

```python
def test_tdc_drivers_list_formats_text_and_caps_the_list(fake_api):
    out = tdc_drivers_list()
    assert out.splitlines()[0].startswith("Drivers:") and len(out.splitlines()) <= 25

def test_tdc_driver_report_surfaces_the_blocklist_state(fake_api):
    assert "allowed" in tdc_driver_report("aa" * 32)

def test_tdc_drivers_list_filters_by_state(fake_api):
    assert "vulndrv.sys" in tdc_drivers_list(state="allowed")

def test_there_is_no_mcp_tool_for_loading_a_driver():
    names = {f.__name__ for f in mcp_tools()}
    assert not {"tdc_driver_load", "tdc_driver_unload", "tdc_kd_command"} & names
```

README, API-Tabelle, MCP-Zähler, Tab-Listen und Screenshots prüft
`tests/test_docs.py` — dort kommt kein neuer Test dazu, die bestehenden müssen
grün werden.

- [ ] **Step 2: Tests laufen lassen, Fehlschlag prüfen**

- [ ] **Step 3: Die zwei MCP-Werkzeuge, den README-Abschnitt `## Drivers`, die fünf API-Zeilen, die Tab-Zeile, die `<h4>`-Hilfe, die vier ARM64-Zeilen, den Screenshot und die zwei `docs/`-Seiten schreiben**

Die Zahl im README-Text `"(N tools"` muss um **2** steigen, sonst bricht
`tests/test_docs.py:36-43`.

Kein MCP-Werkzeug für Laden, Entladen oder kd — das steht so im Design und gilt
auch für die späteren Pläne.

- [ ] **Step 4: Die ganze Suite laufen lassen**

Run: `node --check webui/static/js/app.js && python -m pytest -v` → PASS

- [ ] **Step 5: Commit**

```bash
git commit -m "docs(drivers): README, docs pages and MCP tools for the driver inventory"
```

---

### Task 10: Signer-Regeln über den TBS-Hash

Nachgetragen während der Ausführung (Ruling 15). Ohne diese Aufgabe treffen die
**Signer**-Deny-Regeln der Blocklist nichts, und ein großer Teil der
Microsoft-Liste blockt genau darüber. Die Lücke ist nach Task 5 sichtbar
(`complete: False`, kein `signer_tbs` in `basis`), aber sie ist eine Lücke.

**Files:**
- Modify: `webui/app.py` (die `verify`-Implementierung aus Task 5)
- Test: `tests/test_drivers_api.py` (erweitern)

**Interfaces:**
- Produces: `verify(path)` liefert `tbs` als kleingeschriebenen Hex-Hash

- [ ] **Step 1: Failing test schreiben**

```python
def test_the_verifier_computes_the_tbs_hash_not_the_thumbprint():
    # Ein DER-Zertifikat aus einer Fixture: der TBS-Hash ist SHA-1 über
    # tbs_certificate_bytes, NICHT der Thumbprint über das ganze Zertifikat.
    assert _tbs_hash(der) == "..." and _tbs_hash(der) != hashlib.sha1(der).hexdigest()

def test_a_signer_deny_rule_now_blocks_a_signed_driver(tdc, client):
    ...
```

- [ ] **Step 2: Test laufen lassen, Fehlschlag prüfen**

- [ ] **Step 3: `_tbs_hash(der: bytes) -> str` implementieren und in `verify` einhängen**

`cryptography` ist schon Abhängigkeit:
`x509.load_der_x509_certificate(der).tbs_certificate_bytes`, darüber SHA-1 und
SHA-256 (CI-Policies nutzen beide Längen, wie bei den Hash-Regeln). Die Kette
kommt aus der eingebetteten Signatur, die `_pe_embedded_signature`
(`webui/app.py:12593`) schon liest.

- [ ] **Step 4: Tests laufen lassen, Erfolg prüfen**

- [ ] **Step 5: Commit**
