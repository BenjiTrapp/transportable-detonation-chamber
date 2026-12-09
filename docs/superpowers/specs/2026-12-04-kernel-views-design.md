# Die geschlossenen Ansichten der Kernel Workbench: kd-Sitzung, PPL-Vertrag, x64-Werkbank – Design

## Absicht

Die Kernel Workbench (`DRIVERS` und `EDR HUNTING`) zeigt heute zwei Abschnitte als
*geschlossen* mit Grund: **KERNEL** (was ein Kernel-Debugger über einen Treiber
sagt) und **INSIDE** (Speicher, Module, Dump eines geschützten Prozesses). Beide
sollen aufgehen, soweit die Maschine es zulässt — und dort, wo sie es nicht
zulässt, soll der Grund belegt sein statt behauptet.

Der Zweck ist unverändert der des Werkbank-Designs: **erfahren, was ein EDR
tut.** Die Verhaltenshälfte steht (Sysmon, Prozesse, Minifilter, Signaturen). Was
fehlt, ist die Kernel-Seite: welche Callbacks hängen im System und wem gehören
sie, welche IRP-Majors bedient der Treiber wirklich, wie sieht der Schutzzustand
aus Kernel-Sicht aus.

Dieses Dokument ergänzt `2026-11-30-driver-workbench-design.md` (Abschnitte 7, 8,
12) und `2026-12-03-edr-hunting-design.md`. Wo es schweigt, gelten jene.

## Belegte Rahmenbedingungen (nachgelesen, nicht vermutet)

Diese vier Befunde bestimmen den Zuschnitt. Sie sind zitiert, weil der
vorherige Stand des Designs auf einer falschen Annahme beruhte („es gibt keinen
Windows-Host zum Bauen" — das stimmt für x64, nicht für ARM64).

1. **Ein Kernel-Treiber hat auf ARM64 keinen Kompatibilitätsmodus.** Microsoft:
   *„Kernel drivers must be built as native Arm64."* Die x64-Emulation von Windows
   on ARM gilt nur für User-Mode. Ein x64-`MakeMePPL.sys` lädt auf der ARM64-Box
   also nie; `PplCtl.exe` liefe emuliert, redet aber mit einem Treiber, der nicht
   da ist.
2. **MakeMePPL ist nach eigener Angabe x64-only und hat keine Releases.** Das
   README verlangt *„Windows x64 test VM"*, Windows 11 24H2/25H2 als getestetes
   Ziel, VS2022 plus SDK/WDK 10.0.26100, *„Secure Boot off, HVCI / memory
   integrity off"*. Der Offset für `PS_PROTECTION` stammt aus einer von KDU
   übernommenen Tabelle pro NT-Build, und die ist x64. Das Projekt bezeichnet
   sich selbst als von einem Modell geschrieben.
3. **Ein ARM64-Treiber ließe sich hier trotzdem bauen.** Microsoft: *„You can
   install and run the WDK and EWDK natively on ARM64 hardware"*, und VS2022 ist
   seit 17.4 eine native ARM64-Anwendung, die ARM64-Ziele baut. Der fehlende
   Baustein ist also nicht der Compiler, sondern der **Offset pro Build** — und
   den selbst zu bestimmen wäre ein Fork von MakeMePPL, was das Werkbank-Design
   unter *Nicht-Ziele* ausschließt.
4. **Lokales kd darf lesen, nicht anhalten.** Microsoft zu `kd -kl`: *„All memory
   input and output commands are available. You can freely read from user memory
   and kernel memory"*, aber keine Ausführungs-, Breakpoint-, Register-, Stack-,
   Dump- oder Reboot-Kommandos. Dass Schreiben technisch erlaubt ist, macht es
   nicht zulässig: dieselbe Seite warnt, ein falscher Schreibzugriff beschädige
   Kernel-Strukturen. Zur Architektur sagt die Seite **nichts** — `kd -kl` auf
   ARM64 bleibt die ungeprüfte Annahme, und die SDK liefert `Debuggers\arm64`.

Dazu der Istzustand der Box, gemessen: **Secure Boot ist an**
(`UEFISecureBootEnabled = 1`), weil UTM wegen des aktiven TPM die
`secboot`-Firmware lädt. Ohne Secure Boot aus gibt es weder `bcdedit /debug on`
noch Test-Signing.

## Vom Nutzer entschieden

- **Weg A (kd-Sitzung) wird gebaut**, weil er nativ auf ARM64 läuft, keinen
  fremden Kernel-Code braucht und die EDR-Frage direkt beantwortet.
- **Weg D (PPL-Vertrag) wird daneben gebaut**: der Platz für das Artefakt
  entsteht, ohne das Artefakt zu haben.
- **Weg C (emulierte x64-Werkbank-VM) wird zusätzlich bereitgestellt**, als
  dokumentierter, skriptierter Pfad — für den Fall, dass die Innenansicht
  wirklich gebraucht wird.
- **Weg B (ARM64-Fork von MakeMePPL) wird nicht gebaut.** Eigene Offsets in den
  Kernel zu schreiben ist ein Anti-Ziel, und der Fehlermodus ist ein Bugcheck.
- Die Umsetzung läuft **ohne Rückfragen durch** und wird mit einem
  **adversarialen Review** geprüft.

## Ziel 1: Die kd-Sitzung (Weg A)

### Die Prüfung kommt zuerst, und sie ist ein Skript

Ob `kd -kl` auf ARM64 läuft, kann niemand hier entscheiden: die Box braucht
vorher Secure Boot aus, und das ist ein Handgriff am Host. Deshalb wird die
Prüfung **kein Implementierungsschritt, sondern ein mitgeliefertes Skript**:

- `scripts/probe-local-kd.ps1` prüft der Reihe nach: Architektur, ob das native
  `kd.exe` da ist, Secure Boot, `bcdedit /debug`, Administratorrechte — und
  startet dann genau eine Sitzung mit einem einzigen Lesekommando.
- Es schreibt sein Ergebnis als JSON nach `C:\tools\kd\probe.json`: Zeitpunkt,
  Build, Architektur, das Kommando, die rohe Antwort, und ein Urteil
  (`works` | `refused` | `unavailable`) mit Grund.
- `GET /api/kd/status` **liest dieses Urteil und erfindet keines.** Ohne Probe
  lautet der Zustand `unprobed` mit dem Pfad des Skripts. Damit ist die
  ungeprüfte Annahme ein benannter Zustand statt eines stillen Fehlschlags, und
  der ganze Rest ist heute baubar und testbar.

Das Skript ändert **nichts** an der Haltung der Box. `bcdedit /debug on` bleibt
`set-workbench-mode.ps1` (Plan C1) vorbehalten; die Probe nennt es nur, wenn es
fehlt. Sie parst die lokalisierte `bcdedit`-Ausgabe nicht, sondern druckt sie roh
und urteilt aus der Registry und der Posture.

### Die Sitzung

Eins zu eins nach dem Rizin-Vorbild, weil das Problem dasselbe ist: ein
langlebiger fremder Prozess an einer Pipe, der nie etwas Gefährliches tun darf.
Übernommen werden Form und Grenzen, **nicht** der Code (`rizin_sessions.py` ist
auf Rizins Rahmung gebaut):

| Teil | Wert |
|---|---|
| Sitzungen gleichzeitig | **1** — der Kernel erlaubt nur eine |
| Prozess | einer, in einem Job-Objekt, das mit der Web-UI stirbt |
| Serialisierung | ein Tor pro Sitzung; wer wartet, bekommt `409 busy` |
| Timeout | pro Kommandoklasse, Vorbild `VIEW`/`CONSOLE` |
| Antwortdeckel | pro Kommando, darüber ein benannter Fehler, die Sitzung lebt |
| Leerlauf | Reaper, wie bei Rizin |

### Kommando-Allowlist: fail-closed, nur lesen

Eine **Positivliste**. Alles, was nicht darauf steht, wird mit einem Satz
abgelehnt. Verweigert werden ausdrücklich: Speicher schreiben (`e*`, `w*`,
`.write_cmd`), Breakpoints (`bp`, `ba`, `bu`), Ausführung (`g`, `p`, `t`),
Zustandswechsel (`.reboot`, `.crash`, `.dump`, `.restart`, `.kill`, `.attach`),
Shell (`.shell`, `!!`), fremde Erweiterungen (`.load`/`.loadby` außer einer
festen Liste). Die Prüfung läuft pro `;`-getrenntem Teil, kennt keine
Fortsetzungszeilen und keine Steuerzeichen — nach dem Vorbild der
Rizin-Allowlist und gegen eine Angriffsliste getestet.

Dass lokales kd laut Doku schreiben *darf*, ist genau der Grund für die Liste.

### Was die Sitzung beantwortet

Nicht als Konsolenübung, sondern als **benannte Abfragen**, die KERNEL selbst
füllen. Jede nennt ihr Kommando und ihre Voraussetzung:

| Abfrage | Kommando | Braucht Symbole |
|---|---|---|
| Treiberobjekt und Dispatch-Tabelle | `!drvobj <name> 7` | nein |
| Geräteobjekt und Sicherheitsbeschreibung | `!devobj <addr>` | nein |
| Minifilter | `!fltkd.filters` | nein |
| Prozess-Callbacks | `dps nt!PspCreateProcessNotifyRoutine L40` | **ja** |
| Thread-Callbacks | `dps nt!PspCreateThreadNotifyRoutine L40` | **ja** |
| Image-Callbacks | `dps nt!PspLoadImageNotifyRoutine L40` | **ja** |
| Schutzzustand aus Kernel-Sicht | `dt nt!_EPROCESS <addr> Protection` | **ja** |

Eine Abfrage ohne Symbole wird **nicht ausgeführt**, sondern als nicht verfügbar
ausgewiesen, mit dem Symbolzustand als Grund. Ein leeres Ergebnis zu zeigen, wo
die Frage nicht gestellt werden konnte, ist das Anti-Ziel.

Dazu eine Konsole für ein Kommando aus der Allowlist, mit der Warnung, was
lokales kd nicht kann (kein `k`, kein `r`, keine Breakpoints) — ausgesprochen,
statt angeboten und dann leer.

### Symbole

Ohne `ntoskrnl.pdb` fallen die Callback-Fragen weg. Die Box hat kein echtes
Internet, also kommt der Store über den Host, nach dem **committeten** Muster
von `scripts/fetch-geoip.py` plus `make geoip`:

- `scripts/fetch-symbols.py` plus `make symbols` liest PDB-GUID und Age aus dem
  `ntoskrnl.exe` **der Box** (nicht aus einer Vermutung), holt die PDB von
  `msdl.microsoft.com` und legt einen Store an, der wie `prebuilt/` in die VM
  geht.
- `_NT_SYMBOL_PATH` zeigt auf diesen lokalen Store, **ohne** Server-Fallback.
- Bewegt ein Windows-Update den Kernel, passt der Store nicht mehr: dann meldet
  `/api/kd/status` `symbols: stale` mit der erwarteten und der vorhandenen
  Signatur und dem Hinweis auf `make symbols`. Kein Fehler, kein leeres
  Ergebnis.

### Routen

| Methode | Route | Zweck |
|---|---|---|
| GET | `/api/kd/status` | Architektur, `kd.exe` vorhanden, Haltung, Symbolzustand, das Probe-Urteil, ob eine Sitzung offen ist |
| POST | `/api/kd/open` | Sitzung öffnen (nur wenn die Probe `works` sagt) |
| POST | `/api/kd/query` | Eine **benannte** Abfrage der Tabelle oben |
| POST | `/api/kd/command` | Ein Kommando aus der Allowlist |
| POST | `/api/kd/close` | Sitzung schließen |

### UI

- `#drivers-kernel` verliert `data-plan="D"` und zeigt für den gewählten Treiber
  Treiberobjekt, Dispatch-Tabelle und Minifilter.
- Der KERNEL-Abschnitt von `EDR HUNTING` zeigt für den gewählten Agent die
  Callbacks, die seinen Modulen gehören, und den Schutzzustand seines Prozesses
  aus Kernel-Sicht — die Frage, auf die User-Mode keine Antwort hat.
- Ein faltbares `KD`-Panel trägt die Sitzung: Zustand, die benannten Abfragen als
  Knöpfe, die Konsole.
- Jeder dieser Orte zeigt im Fall `unprobed`/`refused`/`unavailable` **denselben
  benannten Zustand mit Grund** und keinen Knopf, der nichts tut.

**Kein MCP-Werkzeug für kd.** Ein Agent fährt keinen Kernel-Debugger.

## Ziel 2: Der PPL-Vertrag (Weg D)

Gebaut wird der Platz, nicht das Artefakt. Alles davon ist ohne Treiber testbar.

- **`GET /api/ppl/status`** nennt: Architektur, das erwartete Verzeichnis
  `prebuilt/makemeppl/<arch>/`, die drei erwarteten Dateien (`MakeMePPL.sys`,
  `PplCtl.exe`, `ppl_test.cer`) je mit vorhanden/fehlt, ob der Treiber geladen
  ist, den unterstützten Build, und **warum INSIDE zu ist** — mit dem belegten
  Grund aus den Rahmenbedingungen, nicht mit „nicht unterstützt".
- **`scripts/install-makemeppl.ps1`** importiert `ppl_test.cer` in
  `LocalMachine\Root` **und** `TrustedPublisher` (ohne Vertrauensstellung
  scheitert `sc start` mit einem Signaturfehler, unabhängig von Test-Signing),
  legt den Dienst an und startet ihn. Fehlt das Artefakt für die laufende
  Architektur, endet es mit `exit 0` und der Meldung, welche drei Dateien unter
  welchem Pfad erwartet werden. Es baut nichts in der VM.
- **Die Erhebung ist deterministisch**, ohne Rennen: Prozess mit
  `CREATE_SUSPENDED` starten, `PplCtl set --pid`, `PplCtl query --pid` prüfen und
  erst bei bestätigtem `0x31` weiter, `ResumeThread`, am Ende `PplCtl clear` —
  auch im Fehlerfall. Der Namensfilter wird **nicht** benutzt: er greift erst
  rund 100 ms nach Prozesserzeugung und verliert das Rennen gegen das erste
  `OpenProcess` des Werkzeugs.
- **Die Web-UI wird nie selbst PPL.** Die Innenansicht läuft über einen
  kurzlebigen, erhobenen Hilfsprozess hinter der **vorhandenen** Naht
  `ProcessReader` (`webui/syscall_scan.py:80`, sieben Methoden): ein neuer
  `HelperReader` implementiert sie, liest und gibt JSON zurück. Keine Änderung
  an der Messlogik.
- **INSIDE** liest `/api/ppl/status` und nennt, was fehlt. Kein Knopf.

## Ziel 3: Die x64-Werkbank (Weg C)

Der einzige Weg zu MakeMePPL **wie es ausgeliefert wird**, ohne Fork, auf diesem
Host. TDC braucht dafür fast keinen Code — es braucht einen Weg und die Wahrheit
darüber.

- **`scripts/create-workbench-vm-macos.sh`** plus `make workbench-vm` legt eine
  **x86_64-Windows-VM unter vollständiger Emulation** an (QEMU TCG, keine
  Hardware-Virtualisierung auf Apple Silicon): Firmware ohne Secure Boot, kein
  TPM, Platte, Netz, die ISO vom Nutzer. Es installiert Windows nicht — es legt
  die VM an und sagt, was danach zu tun ist.
- Danach gilt der **vorhandene** Weg: `make deploy`, `install-debuggers.ps1`,
  `install-makemeppl.ps1`, `set-workbench-mode.ps1 -On`. Die x64-Box ist für TDC
  eine Box wie jede andere.

  > **Nachtrag 2026-12-09: Reihenfolge korrigiert, weil install-makemeppl.ps1 ohne Test-Signing zurückrollt.**
  > Die Liste oben bleibt als das, was zuerst geschrieben stand. Gültig ist:
  > `install-debuggers.ps1` → `set-workbench-mode.ps1 -On -Reboot` → (nach dem
  > Neustart) `install-makemeppl.ps1` → `probe-local-kd.ps1`.
- **Die Doku sagt die Kosten ohne Beschönigung:** unter Emulation läuft die VM um
  etwa eine Größenordnung langsamer; sie ist **nicht zum Detonieren** gedacht,
  weil ein Sample die Zeitverzerrung messen kann, sondern eine
  Untersuchungs-Werkbank. Defender läuft in ihr wie in jeder Windows-VM, und in
  ihr kann auch MakeMePPL gebaut werden (VS2022 plus WDK), ohne die Kammer
  anzufassen.
- **Was nicht geprüft ist, steht als nicht geprüft da:** die Installation von
  Windows x64 unter Emulation ist in dieser Arbeit nicht durchgeführt worden. Das
  Skript prüft seine Eingaben und beschreibt, was es tut; die Seite nennt den
  ungeprüften Teil.

## Nicht-Ziele

- **Kein Fork von MakeMePPL**, keine eigenen Offset-Tabellen, keine eigenen
  Leseprimitive im Kernel (Weg B).
- **Kein Schreiben in den Kernel**, über kd nicht und über einen Treiber nicht.
- **Keine Remote-kd-Sitzung** vom Host (serielle Pipe, KDNET). Lokal reicht für
  die gestellten Fragen.
- **Kein LiveKD.** Es ist x64-only, hilft auf dieser Box also nicht, und es lädt
  seinen eigenen Treiber.
- **Keine Manipulation** von Minifiltern oder Callbacks. Nur lesen.
- **Kein Haltungswechsel per Klick.** `bcdedit`, Test-Signing und Firmware
  bleiben Skripten und dem Host.
- **Keine Windows-Installation durch TDC** in der x64-VM.

## Anti-Ziele (Misserfolg, auch wenn es technisch läuft)

- **Eine Ansicht verspricht Tiefe, die lokal nicht existiert.** Wer `k`,
  Register oder Breakpoints angeboten bekommt und ein leeres Ergebnis erhält,
  misstraut danach dem ganzen Tab.
- **Ein leeres Ergebnis, wo die Frage nicht gestellt werden konnte.** Ohne
  Symbole fallen die Callback-Fragen aus, und das muss dastehen.
- **Die UI behauptet ein Probe-Ergebnis, das niemand gemessen hat.**
  `unprobed` ist ein eigener Zustand und nie „läuft nicht".
- **Die x64-VM wird als Detonationskammer verkauft.** Eine Kammer, die
  zwanzigmal zu langsam ist, produziert Befunde, denen niemand ansieht, dass das
  Sample die Umgebung gemessen hat.
- **Ein Bugcheck als Fehlermodus.** Keine Zeile dieses Designs schreibt in den
  Kernel.

## Ansätze

**A — kd-Sitzung, nativ *(gewählt)*.** Kein fremder Kernel-Code, kein x64, kein
Fork. Preis: die Box muss mit Debugging booten (für Samples über
`SystemKernelDebuggerInformation` lesbar), Symbole müssen vorab in die VM, und ob
`kd -kl` auf ARM64 trägt, ist ungeprüft — deshalb die Probe als erster Schritt.

**B — ARM64-Fork von MakeMePPL *(verworfen)*.** Der Compiler wäre da (Befund 3),
der Offset nicht (Befund 2). Eigene Offsets sind ein Anti-Ziel, und ein falscher
schreibt in fremde Felder.

**C — emulierte x64-Werkbank *(gewählt, als Zugabe)*.** Der einzige Weg zu
Upstream-MakeMePPL auf diesem Host. Preis: eine Größenordnung langsamer, deshalb
keine Kammer.

**D — PPL-Vertrag ohne Artefakt *(gewählt)*.** Billig, ohne Treiber testbar, und
der Tag, an dem ein Artefakt kommt, braucht keine Designänderung.

**Verworfen, weil es die Frage nicht beantwortet:** die Innenansicht aus
User-Mode zu erzwingen. PPL verweigert `PROCESS_VM_READ` im Kernel; zwei
Access-Masken probieren und aufgeben ist der heutige Zustand.

## Dem Builder überlassen

- Rahmung und Prompt-Erkennung der kd-Antworten, die Timeout-Werte pro
  Kommandoklasse, das Reaper-Intervall.
- Ob `kd_session.py` und die Allowlist ein Modul sind oder zwei.
- Die Gestalt des Fake-kd für die Tests, nach dem Vorbild von
  `tests/fake_rizin.py`.
- Wie `fetch-symbols.py` an das `ntoskrnl.exe` der Box kommt (über den
  Deploy-Pfad oder als Parameter).
- Ob die benannten Abfragen eine Route mit Namen sind oder je eine Route.
- Die konkrete Gestalt der x64-VM-Erzeugung (UTM-Bundle oder reines QEMU),
  solange Secure Boot und TPM aus sind und die Doku die Kosten nennt.

## Entscheidungen des Assistenten (zur Prüfung)

- **Die kd-Probe ist ein Skript mit Marker, keine Route.** Eine Route, die selbst
  probiert, müsste eine Sitzung öffnen, um zu erfahren, ob sie eine öffnen kann.
- **`unprobed` ist ein eigener Zustand.** Ohne Messung sagt die UI nicht „läuft
  nicht".
- **Die Allowlist ist eine Positivliste**, obwohl die Doku lokales Schreiben
  erlaubt — genau deshalb.
- **Abfragen ohne Symbole werden nicht ausgeführt**, sondern als nicht verfügbar
  ausgewiesen.
- **Dieses Design dupliziert `set-workbench-mode.ps1` nicht** (Plan C1). Die
  Probe liest die Haltung und nennt das Skript, falls es fehlt.
- **Die x64-VM ist keine Kammer**, und die Doku sagt das an jeder Stelle, an der
  jemand es verwechseln könnte.
- **`kd -kl` auf ARM64 bleibt bis zur Probe unbeantwortet.** Fällt sie negativ
  aus, bleibt KERNEL geschlossen — mit dem gemessenen Grund, und LiveKD wird
  **nicht** als Ersatz nachgeschoben (x64-only).
