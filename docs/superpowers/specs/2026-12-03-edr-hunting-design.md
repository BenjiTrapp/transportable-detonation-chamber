# Kernel Workbench: DRIVERS und EDR HUNTING – Design

## Absicht

Die DRIVERS-Tab beantwortet heute die Frage „welcher Treiber liegt oder lädt
hier, und was weiß die Blocklist über ihn". Die dritte Frage des
Werkbank-Designs (`2026-11-30-driver-workbench-design.md`, *Absicht* Punkt 3)
hat noch keinen Ort: **„um EDRs oder PPL-Prozesse zu untersuchen"**, mit den
Worten des Nutzers vom Anfang des Projekts.

Sie bekommt einen eigenen Tab, weil ihr Gegenstand ein anderer ist. Ein
Treiber-Record ist eine **Datei**, identifiziert über SHA-256. Ein EDR ist ein
**Verbund**: ein geschützter User-Mode-Prozess (`MsMpEng.exe`, PPL-Antimalware
`0x31`), sein Treiber, sein Minifilter, seine Dienste – und später seine
Kernel-Callbacks. Keines davon ist die Identität des Ganzen.

Beide Tabs gehören trotzdem zusammen, und das sagen sie: dieselbe Klammer als
Überschrift, dasselbe Haltungsbanner, und die Treiber eines Agents sind
dieselben Records wie in DRIVERS.

Dieses Dokument ergänzt das Werkbank-Design; wo es schweigt, gilt jenes.

## Vom Nutzer entschieden

- **Klammer: „Kernel Workbench"**, als Überschrift *innerhalb* beider Tabs. Die
  Navigation von TDC ist flach und bleibt es.
- **Tab 1 heißt weiter `DRIVERS`, Tab 2 heißt `EDR HUNTING`**, wörtlich. Er steht
  direkt hinter DRIVERS.
- **Der Record von Tab 2 ist ein Agent, also ein Produkt.** „Defender" ist eine Zeile
  und sammelt seinen Prozess, seinen Treiber, seinen Minifilter und seine Dienste
  unter sich.
- **Defender ist der eingebaute Standard-Agent**, weil er in jeder Box läuft und
  frei ist.
- **Weitere Agents legt der Nutzer selbst an und benennt sie.**
- **Ein Agent findet seine Teile über Prozess- und Treibernamen.** Gibt der Nutzer
  einen Pfad oder einen Prozess ausdrücklich an, gilt das ebenfalls.
- **Die Signatur prüft, sie sammelt nicht.** Sie bestätigt einen über den Namen
  gefundenen Teil oder widerspricht ihm. Ein Teil mit dem richtigen Namen und
  fremder Signatur ist selbst ein Befund.
- **Plan C1 (`feature/driver-posture`) behält die drei Messbefunde.** Das sind das
  Banner mit seinen vier Haltungen, die Gesamt-Frist des Inventarlaufs und Secure
  Boot auf UTM. Dieser Plan baut darauf auf: Er hängt das Banner in beide Tabs,
  baut es aber nicht um.

## Gemessen auf der echten Box (2026-12-03, `192.168.64.4`)

Warum die Signatur nicht sammeln darf, gemessen über WinRM mit
`Get-AuthenticodeSignature`:

| Datei | Signer (CN) |
|---|---|
| `…\Platform\<ver>\MsMpEng.exe`, `NisSrv.exe` | Microsoft Windows Publisher |
| `System32\drivers\wd\WdFilter.sys`, `WdNisDrv.sys` | Microsoft Windows |
| `System32\drivers\wd\WdBoot.sys` | Microsoft Windows Early Launch Anti-malware Publisher |

- **Derselbe Signer steht auf fast jeder Datei der Box.** Mit „von Microsoft
  signiert" als Sammelregel zöge Defender ganz Windows an sich.
- **Bei Fremd-EDRs ist der Treiber-Signer in der Regel Microsoft**
  („Microsoft Windows Hardware Compatibility Publisher", Attestation/WHQL). Der
  Signer nennt dann nicht den Hersteller.

Weitere Messungen:

- **Minifilter:** `fltmc filters` listet `WdFilter` mit Altitude `328010` und 6
  Instanzen. Daneben stehen `SysmonDrv` (`385201`) und `UCPD`, also auch TDCs
  eigene Telemetrie.
- **Dienste:**
  - `WinDefend` (`MsMpEng.exe`), `WdNisSvc` (`NisSrv.exe`) und `MDCoreSvc` (`MpDefenderCoreService.exe`) laufen.
  - `Sense` (`MsSense.exe`, MDE) ist gestoppt.
  - `WdFilter` und `WdNisDrv` laufen.
  - `WdBoot` (ELAM) ist gestoppt, und das ist sein Normalzustand nach dem Boot.
- **Mehrere Platform-Versionen liegen nebeneinander auf der Platte.** Es läuft die
  Version, die der Dienst `WinDefend` im `ImagePath` nennt.

## Aufbau

### Die Klammer, in beiden Tabs gleich

- Im `content-header` von `#tab-drivers` und `#tab-edr` steht über dem `<h2>` ein
  kleiner Vorspann: **Kernel Workbench**. Er ist in beiden Tabs gleich und kein Link.
- Darunter steht das Haltungsbanner, in beiden Tabs **dieselbe Funktion**
  (`driversPostureHtml`) auf **dasselbe** `/api/posture`-Objekt. So wie Plan C1 es
  einteilt, ist nur `workbench` rot. EDR HUNTING rechnet keine eigene Haltung.

### EDR HUNTING

Der Tab folgt der Sprache von DRIVERS: links eine Liste, rechts ein Dossier,
unten faltbar.

**Links: die Agents.** Eine Zeile pro Agent:

- der Name, und `built-in` beim eingebauten Defender;
- die Zahl der gefundenen gegen die erwarteten Teile;
- die Schutzstufe des Hauptprozesses (`PPL Antimalware`, `none`, `not read`);
- ein Signaturzustand: der lauteste der Teile, siehe unten.

Daneben steht **NEW AGENT**.

**Rechts: das Dossier, in fünf festen Abschnitten.**

1. **PARTS.** Jeder Teil hat eine Zeile mit diesen Angaben:
   - die Art (`process`, `service`, `driver`, `minifilter`, `path`);
   - der Name;
   - der **Zustand** (siehe *Zustände*);
   - **die Grundlage** in Worten, z. B. „named in the definition: driver
     `WdFilter.sys`", „named by the user: `C:\…\x.exe`" oder „ImagePath of
     service `WinDefend`";
   - das **Signatururteil**;
   - bei Prozessen PID, Schutzstufe und Bild;
   - bei Treibern der Link **in DRIVERS ▸** auf den Record mit derselben SHA-256,
     falls das Inventar ihn kennt, sonst der Satz „not in the driver inventory
     yet";
   - bei Minifiltern Altitude, Frame und Instanzen.
2. **BEHAVIOUR** – die Verhaltenshälfte für einen gewählten Prozess-Teil:
   - die letzten Sysmon-Ereignisse seiner PID über `/api/sysmon?pid=…`, nach EID
     gezählt und gelistet;
   - die Sprünge „Open process" (das Instanz-Dossier) und „in LOGS ▸".
   - Ein Agent ohne laufenden Prozess sagt das, statt eine leere Tabelle zu zeigen.
3. **HOOKS** – was der Agent in *anderen* Prozessen hookt, so weit die
   Syscall-Map es gemessen hat. Gezeigt werden die Abweichungen aller
   gespeicherten Syscall-Messungen, deren `target_owner` ein Modul des Agents
   ist. Die Abschnitte nennen ihre Grundlage getrennt:
   - „keine Messung gespeichert",
   - „N Messungen, keine nennt diesen Agent",
   - die Treffer mit Messung, Prozess, Syscall und Muster.
   Defender hookt im User-Mode typischerweise nichts, und das ist ein Ergebnis,
   keine Lücke.
4. **INSIDE** – die Innenansicht (Speicher, Module, Dump). **Geschlossen**, mit dem
   Grund aus dem Istzustand:
   - kein MakeMePPL-Artefakt für `<arch>` unter `prebuilt/makemeppl/<arch>/`;
   - Secure Boot an (aus `/api/posture`);
   - Plan E.
   Kein Knopf, keine Andeutung, dass er heute etwas täte.
5. **KERNEL** – Callbacks und die Dispatch-Tabelle des Treibers aus kd.
   **Geschlossen**, mit Verweis auf Plan D und den Grund (Secure Boot verhindert
   `bcdedit /debug on`).

**Unten, faltbar: DEFINITION.** Hier steht die Definition des gewählten Agents:

- Prozessnamen, Treibernamen, Dienstnamen, Minifilternamen, Pfade, erwartete
  Signer, Hook-Module.
- Beim eingebauten Agent ist sie nur lesbar.
- Bei einem eigenen Agent ist sie editierbar, mit SAVE und DELETE.
- NEW AGENT öffnet dieselbe Fläche leer.

## Datenmodell

### Definition

```
{id, name, builtin: bool,
 processes:   ["MsMpEng.exe", …],      # Basisnamen eines Prozessbilds
 drivers:     ["WdFilter.sys", …],     # Basisnamen einer .sys
 services:    ["WinDefend", …],        # Dienstnamen (User- und Kernel-Dienste)
 minifilters: ["WdFilter", …],         # Filternamen wie fltmc sie nennt
 paths:       ["C:\\…\\x.exe", …],     # vom Nutzer benannt, absolut, Laufwerkspfad
 signers:     ["Microsoft Corporation"],   # O= oder CN= des Signer-Subjekts
 modules:     ["umppc*.dll"]}          # Basisnamen, die als target_owner einer Hook-Abweichung zählen; * als einziger Platzhalter
```

**Defender, eingebaut:**

| Feld | Werte |
|---|---|
| `processes` | `MsMpEng.exe`, `NisSrv.exe`, `MpDefenderCoreService.exe` |
| `services` | `WinDefend`, `WdNisSvc`, `MDCoreSvc`, `WdFilter`, `WdNisDrv`, `WdBoot` |
| `drivers` | `WdFilter.sys`, `WdNisDrv.sys`, `WdBoot.sys` |
| `minifilters` | `WdFilter` |
| `signers` | `Microsoft Corporation` |
| `modules` | `mpclient.dll`, `mpoav.dll` |

MDE (`Sense`) gehört nicht in den Standard-Agent. Er ist nur bei onboardeten Boxen
da, und als „erwartet, nicht gefunden" auf jeder anderen Box wäre er Lärm. Wer
MDE onboardet, legt einen eigenen Agent an.

**Eigene Agents** liegen in `webui/edr_results/agents.json`. Die Datei wird
atomar geschrieben, enthält eine Liste, und der eingebaute Agent steht nie darin.
Es gelten diese Regeln:

- `id` wird aus dem Namen abgeleitet (`[a-z0-9-]`, höchstens 40 Zeichen).
- `defender` ist reserviert.
- Pro Liste sind höchstens 32 Einträge erlaubt, pro Datei höchstens 32 Agents.
- Namen sind Basisnamen ohne Pfadtrenner.
- Pfade müssen Laufwerkspfade sein (die Regel von `_readable_path`, **ohne** deren
  Wurzelliste: ein Pfad wird hier nur gespeichert und verglichen, nie geöffnet). Ein `\\`-Pfad wird
  verweigert.

### Auflösung: die Momentaufnahme

Die Auflösung ist eine reine Funktion `resolve(definition, snapshot,
driver_records, measurements)`. Die Momentaufnahme liefert ein Reader im Stil von
`net_system`/`driver_inventory`, injizierbar, ctypes oder stdlib, kein
Fremdbinary:

| Quelle | Wie | Was |
|---|---|---|
| Prozesse | `CreateToolhelp32Snapshot`, dann je PID `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)`, `QueryFullProcessImageNameW`, `GetProcessTimes`, `NtQueryInformationProcess(ProcessProtectionInformation = 61)` | pid, Bild, Start, `PS_PROTECTION`-Byte |
| Dienste | `winreg` unter `HKLM\SYSTEM\CurrentControlSet\Services`, alle `Type`, dazu der Laufzustand über `QueryServiceStatusEx` (ctypes, advapi32) | Name, Typ, `ImagePath`, Zustand |
| Minifilter | `fltlib!FilterFindFirst`/`FilterFindNext` mit `FilterAggregateStandardInformation` | Name, Altitude, Frame, Instanzen |
| Treiber | die gespeicherten Records von DRIVERS (`_ResultStore`) | SHA-256, Pfad, `loaded` |
| Signaturen | `_driver_verify_batch` über die Pfade der gefundenen Teile, zwischengespeichert nach `(Pfad, Größe, mtime)` | Status, Subject |
| Hooks | Scan-Historie, `tool == "Syscalls"`, `result.deviations` | Messung, Prozess, Syscall, `target_owner`, Muster |

**Jede Quelle fällt für sich.** Kann eine Quelle nicht gelesen werden, etwa weil
`fltlib` ohne Admin verweigert, stehen ihre Teile auf `unread` mit dem Grund. Sie
stehen nie auf „nicht gefunden".

**Treiber werden über den Namen gefunden:**

- in der Momentaufnahme, also im `ImagePath` eines Dienstes,
- in den DRIVERS-Records, als Basisname des Pfads.

Gibt es mehrere Records mit demselben Basisnamen (mehrere Versionen), werden alle
gezeigt.

**Prozesse werden über den Basisnamen des laufenden Bilds gefunden.** Laufen
mehrere Instanzen, sind es mehrere Teile.

### Zustände eines Teils

| Zustand | Heißt |
|---|---|
| `running` / `loaded` / `present` | gefunden: Prozess läuft; Treiber oder Minifilter ist geladen; Datei oder Dienst existiert, läuft aber nicht |
| `expected` | die Definition nennt ihn, die gelesene Quelle hat ihn nicht. Das ist ein Befund, kein Fehler |
| `unread` | die Quelle, die ihn hätte zeigen können, war nicht lesbar; mit Grund |

### Signatururteil eines Teils

| Urteil | Wann |
|---|---|
| `match` | Signatur gültig, und `O=` oder `CN=` des Subjects ist einer der `signers`; es nennt den getroffenen |
| `attested` | gültig, Signer ist „Microsoft Windows Hardware Compatibility Publisher", und der Agent nennt keinen Microsoft-Signer. Die Zeile sagt: „Microsoft's attestation signature: it says the driver passed Microsoft's signing, not who made it" |
| `mismatch` | gültig, aber von jemand anderem. **Ein Befund:** „a file under this name signed by …" – die lauteste Zeile im Dossier |
| `unsigned` / `invalid` | keine oder eine ungültige Signatur, mit dem Status |
| `unread` | nicht geprüft (kein Pfad, Batch-Fehler, nicht Windows), mit Grund. **Nie** `match` |
| `n/a` | ein Teil ohne Datei (ein Minifilter ohne zugeordneten Treiber) |

Ein Agent ohne `signers` hat für jeden Teil das Urteil `unread` mit dem Grund „the
definition names no signer". Das ist kein `match`.

### Schutzstufe

`PS_PROTECTION` wird dekodiert:

- `Type` (Bits 0–2): `none`, `light`, `full`.
- `Signer` (Bits 4–7): `none`, `authenticode`, `codegen`, `antimalware`, `lsa`,
  `windows`, `wintcb`, `windows-tcb-light`… die Tabelle steht im Code.
- `raw` als Hex.

Ein Prozess, der sich nicht öffnen lässt, hat die Schutzstufe `not read`.

## Routen

| Methode | Route | Zweck |
|---|---|---|
| GET | `/api/edr/agents` | alle Agents mit Zusammenfassung (Teile gefunden/erwartet, Schutzstufe des Hauptprozesses, lautestes Signatururteil) |
| GET | `/api/edr/agents/<id>` | das Dossier: Definition, aufgelöste Teile, Hooks, Gründe der geschlossenen Abschnitte, `read_at`, Quellenfehler |
| POST | `/api/edr/agents` | einen eigenen Agent anlegen oder ersetzen (`id` im Body ersetzt); `400` mit Grund bei ungültiger Definition, `409` bei `defender` |
| DELETE | `/api/edr/agents/<id>` | einen eigenen Agent löschen; `409` beim eingebauten |

Die Verhaltenshälfte ruft die bestehenden Routen `/api/sysmon?pid=` und
`/api/processes/<key>` auf und bekommt **keine** Aggregatroute (Werkbank-Design,
*Dem Builder überlassen*: entschieden).

## Nicht-Ziele dieses Plans

- **Die Innenansicht und die Kernel-Sicht.** Sie bleiben benannt geschlossen; Plan
  D und Plan E öffnen sie.
- **Banner, Inventar-Frist und Secure Boot.** Das ist Plan C1.
- **MCP-Werkzeuge für EDR HUNTING.** Plan C1 zählt die Werkzeuge gerade von 52 auf
  53. Ein lesendes `tdc_edr_agents` kommt nach dem Merge von C1 als eigene kleine
  Arbeit. Ein Werkzeug, das Agents anlegt oder löscht, gibt es nicht.
- **Automatische Erkennung fremder EDRs.** Es gibt keine mitgelieferte
  Liste von CrowdStrike- oder SentinelOne-Namen. Eine falsche Vorlage wäre eine
  falsche Zuordnung mit TDCs Unterschrift; der Nutzer benennt, was er
  installiert hat.
- **Laden, Entladen, Beenden.** Der Tab liest nur.

## Anti-Ziele

- **Ein Teil wird ohne Grundlage zugeordnet.** Jede Zeile in PARTS nennt, welche
  Regel sie getroffen hat.
- **`expected` und `unread` verschwimmen.** „Nicht da" und „nicht nachgesehen"
  sind verschiedene Sätze.
- **Eine Signatur, die nicht geprüft wurde, liest sich wie eine passende.**
- **Der Tab verspricht die Innenansicht.** Ein Knopf, der ohne PPL nichts tut,
  verbraucht das Vertrauen in alles andere.
- **Das Banner in EDR HUNTING sagt etwas anderes als in DRIVERS.**

## Ansätze

### Was ein Record ist

- **A — der Agent als Produkt *(gewählt)*.** Er entspricht dem Gegenstand: Ein EDR
  ist ein Verbund. Er kostet eine Definition, die jemand pflegt, und eine
  Zuordnungsregel, die ihre Grundlage nennen muss.
- **B — der laufende geschützte Prozess.** Billig, weil der Instanz-Schlüssel
  existiert. Verworfen: Treiber und Minifilter wären nur Anhängsel, der Agent
  verschwindet bei jedem Neustart des Dienstes, und „Agent installiert,
  Prozess läuft nicht" hätte keine Zeile.
- **C — das Prozessbild über SHA-256, wie ein Treiber-Record.** Verworfen: Jede
  Platform-Version von Defender wäre ein eigener Record, und der Verbund bliebe
  ungelöst.

### Wie ein Agent seine Teile findet

- **A — Namen und benannte Pfade sammeln, die Signatur prüft *(gewählt)*.**
- **B — die Signatur sammelt.** Verworfen nach der Messung oben: Microsoft signiert
  ganz Windows, und Fremd-Treiber tragen Microsofts Attestation.

### Verhältnis zu Plan C1

- **A — auf C1 aufbauen *(gewählt)*.** Der Branch startet von `main`, und die Task,
  die das Banner in beide Tabs hängt, kommt zuletzt und wird nach dem Merge von C1
  rebased.
- **B — warten.** Verworfen: Der größte Teil dieser Arbeit (Modul, Routen, Tab)
  berührt C1 nicht.
- **C — die Befunde selbst übernehmen.** Verworfen: C1 setzt sie gerade um.

## Rahmenbedingungen

- **Drei Listen bleiben gleich und in derselben Reihenfolge** (`tests/test_docs.py`
  `test_readme_tabs_match_the_ui`, `test_help_tab_guide_covers_every_tab`):
  - die `data-tab`-Buttons;
  - die README-Zeilen unter `### Web UI Tabs`;
  - die `<h4>` in `#help-usage`.
  Der neue Eintrag heißt in allen dreien `EDR HUNTING` und steht hinter `DRIVERS`.
- **Doku:**
  - Die Routen bekommen ihre Zeilen in `docs/api.md`.
  - Die Prosa steht in einer neuen Seite `docs/edr-hunting.md`, verlinkt aus
    `docs/README.md`, mit `**Next:**`-Zeile.
- **Neue Module:** `webui/edr_agents.py` (reine Logik) und `webui/edr_system.py`
  (Reader).
  - Beide stehen an den fünf Deploy-Stellen.
  - Beide stehen im Baum von `docs/troubleshooting.md`.
- **Der DRIVERS-Block von `app.js` bleibt unverändert, wo er ist.**
  - EDR HUNTING bekommt einen eigenen Block mit eigenem `// ====`-Banner.
  - Dazu kommt eine eigene Testdatei `tests/test_edr_ui.py` mit geschlossenen
    Listen nach dem Muster von `tests/test_drivers_ui.py`.
  - `driversPostureHtml` ist dort ein erlaubter Helfer.
- **`?v=`:** Die Bumps kommen erst nach dem Rebase auf C1 und liegen über dessen
  Ständen. Die Ratchet-Minima in `tests/test_drivers_ui.py` werden mitgezogen.
- **Die Leiste muss den längsten Eintrag tragen.** Vor dem Merge wird im Browser
  gegen die laufende Box geprüft, bei 1280 px und bei schmalerem Fenster.

## Dem Builder überlassen

- Toolhelp oder `NtQuerySystemInformation(SystemProcessInformation)` für die
  Prozessliste.
- Wie lange die Signaturen zwischengespeichert werden.
- Die genaue Gestalt der Zusammenfassungszeile, solange die vier Angaben drin sind.
- Wie viele Sysmon-Ereignisse BEHAVIOUR holt (die Route kappt selbst).

## Offen, nicht in diesem Plan

- **Die „elf vertagten Display-Befunde aus Task 7".** In keinem Worktree, in keiner
  SDD-Datei und in keinem Commit habe ich eine Liste dazu gefunden. Sie werden im
  Browser gegen die laufende Box geprüft, sobald der Nutzer sagt, wo die Liste
  liegt.
