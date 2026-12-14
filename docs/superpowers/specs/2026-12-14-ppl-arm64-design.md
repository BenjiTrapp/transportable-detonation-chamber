# PPL auf der ARM64-Box – Design

## Wunsch

Die INSIDE-Ansicht von EDR HUNTING (Speicher, Module und Dump eines geschützten
Prozesses) soll auf der ARM64-Box laufen, also der UTM-VM auf Apple Silicon.
Heute ist sie dort geschlossen, weil MakeMePPL nur x64 kennt. Gefragt war, ob
sich eine Portierung lohnt. Gewählt wurde: **erst ein Spike für den Weg ohne
Treiber (B); trägt er nicht, der ARM64-Fork von MakeMePPL (A)**. Gebaut wird im
Fall A in der TDC-Box selbst.

## Was heute ist (gemessen am 2026-12-14)

- `/api/ppl/status` meldet `state: unsupported_arch`, Architektur `arm64`, Build
  `26300.10251`. Das Verzeichnis `prebuilt/makemeppl/` gibt es auf dem Host nicht.
- `/api/posture` meldet Secure Boot an, Test-Signing aus, Kernel-Debugging aus
  und HVCI aus, Haltung `capable`.
- In TDC ist der Ablauf eines Grants **nur als Daten und Schnittstelle** da,
  aufgerufen wird er nirgends, auch nicht auf x64 (vom Prüfer gefunden und
  nachgeprüft): `ppl_grant.grant_steps(pid)` beschreibt die Folge (Helfer
  angehalten starten, auf PPL-Antimalware `0x31` setzen, prüfen, weiterlaufen
  lassen, am Ende immer zurücksetzen), `verify_protection` prüft eine Antwort,
  und `HelperReader` ist die `syscall_scan.ProcessReader`-Schnittstelle zu
  einem Helfer, der JSON auf `view/build/modules/read/region` antwortet. Es
  fehlen: ein Ablauf, der die Folge ausführt, das Helfer-Programm selbst und
  die INSIDE-Ansicht. Heute zeigt INSIDE nur das Statuspanel aus
  `/api/ppl/status`.
- Das Gerüst für den lokalen Kernel-Debugger ist ebenfalls fertig:
  `kd_session.py` steuert `kd.exe -kl` hinter einer Positivliste,
  `probe-local-kd.ps1` misst, ob das auf der Box geht, und `make symbols` holt
  das PDB des Box-Kernels. Ob `kd -kl` auf ARM64 überhaupt antwortet, ist laut
  `docs/kernel-views.md` **nicht gemessen**.

## Was MakeMePPL bindet (Quellcode dobin/MakeMePPL, 9ed0936)

Der Treiber besteht aus etwa 2.300 Zeilen reinem C gegen die WDK, ohne
Assembler und ohne Intrinsics. An x64 hängen nur drei Stellen:

1. Die Build-Konfiguration: Die drei `.vcxproj`, die `.sln` und `Build.ps1`
   (`ValidateSet('x64')`) kennen nur x64.
2. Die Offset-Tabelle `shared/PplBuilds.c`: Sie sagt pro NT-Build, an welchem
   Offset im EPROCESS das Byte `PS_PROTECTION` liegt. Die Werte gelten nur für
   x64 und enden bei 25H2. 26300 (26H2) steht **bewusst nicht** darin, ein
   unbekannter Build schaltet SET und FILTER ab. Auf ARM64 ist die Struktur
   anders aufgebaut. Der Offset muss also eigens bestimmt werden und darf
   **nie geraten** sein, sonst droht ein Bugcheck.
3. `KUSER_SHARED_DATA` steht als feste Adresse im Code
   (`0xFFFFF78000000000`). Das WDK-Makro `SharedUserData` gilt für beide
   Architekturen.

Die Haltung ist für beide Wege die übliche Workbench-Haltung: Secure Boot aus
(in UTM das TPM aus, Schritte in `make workbench-prep`), HVCI aus, dazu für A
Test-Signing an und für B Kernel-Debugging an (`set-workbench-mode.ps1 -On`
setzt beides).

## Ziele

1. Auf der ARM64-Box öffnet die INSIDE-Ansicht einen geschützten Prozess in der
   Workbench-Haltung. Gewählt wurde der volle Umfang: der Grant, der Ablauf,
   der ihn ausführt, das Helfer-Programm und die INSIDE-Ansicht. Dieselbe
   Ansicht gilt auf x64 mit dem Upstream-Artefakt.
2. Der Offset von `PS_PROTECTION` stammt nachweislich aus dem PDB **dieses**
   Kernels. Vor jedem Schreiben wird er zur Laufzeit gegengeprüft.
3. Ein Grant wird immer wieder zurückgenommen (`clear`, auch nach Fehlern), wie
   `grant_steps` es beschreibt.
4. Was INSIDE zeigt: die Syscall-Messung (Hooks) im geschützten Prozess des
   Agents über `HelperReader` und `syscall_scan.measure`, die Modulliste des
   Prozesses und auf Knopfdruck einen Dump.

## Keine Ziele

- Die Detonations-Haltung (`capable`) aufweichen. PPL gibt es nur in der
  Workbench-Haltung.
- Einen allgemeinen Kernel-Schreibzugang über die KERNEL-Ansicht. Die
  Positivliste von `kd_session.py` bekommt **kein** freies `eb`.
- Upstream-Code von MakeMePPL in dieses Repo kopieren (GPL-3.0).

## Was es nicht werden darf

- Kein Offset aus einer Nachbar-Build-Tabelle, kein Offset per Mustersuche ohne
  Gegenprüfung.
- Kein Schreibbefehl, den ein Nutzer oder Agent frei formulieren kann. Der
  Grant ist eine feste Folge mit festen Werten (`0x31`, dann das Original).
- **Kein Agent löst einen Grant aus** (eigene Entscheidung): nur die Web UI,
  nie ein MCP-Tool. Die Regel in `docs/kernel-views.md` („no MCP tool reaches
  any of it") bleibt und wird um den Grant ergänzt.
- Kein stilles Weiterlaufen: Scheitert eine Prüfung, wird nicht geschrieben,
  und die Ansicht nennt den Grund.

## Ansätze

- **B, ohne Treiber, über den lokalen Kernel-Debugger (zuerst, als Spike).** TDC
  sucht das EPROCESS über `!process 0n<pid> 0`, liest den Offset über
  `dt nt!_EPROCESS Protection` aus dem Box-PDB, liest das Originalbyte und
  schreibt mit `eb` `0x31`, danach wieder das Original. Laut Microsoft darf
  eine lokale Session in den Kernelspeicher schreiben. Seiten mit
  Schreibschutz macht sie nicht beschreibbar, aber EPROCESS liegt in
  beschreibbarem Pool. Vorteile: kein Build, kein Fork, kein Zertifikat, keine
  Tabelle, und ein Windows-Update braucht nur ein neues PDB (`make symbols`).
  Nachteil: Die Box braucht Kernel-Debugging an. Offen und vom Spike zu
  belegen: ob `kd -kl` auf ARM64 antwortet und ob `eb` dort tatsächlich
  schreibt.
- **A, ein ARM64-Fork von MakeMePPL.** Dazu gehören eine ARM64-Plattform in den
  Projekten und `Build.ps1`, `SharedUserData` statt der festen Adresse, ein
  Eintrag in der ARM64-Offset-Tabelle aus dem PDB (mit Architektur als zweitem
  Schlüssel) und eine Laufzeitprüfung vor SET. Die Prüfung liest das Byte am
  Offset im System-Prozess (erwartet `0x72`, WinTcb-Protected) und in einem mit
  `PsIsProtectedProcessLight` geschützten Prozess und vergleicht. Bleibt der
  Vertrag mit `PplCtl.exe`, ändert sich in TDC nur, dass `arm64` angenommen
  wird. Kosten: VS2022 und WDK 26100 mit ARM64-Komponenten in der Box, ein
  eigenes Fork-Repo und ein Testzertifikat.
- **C, keine Portierung (x64-Workbench-VM oder VirtualBox auf x86_64).** Bleibt
  daneben bestehen, ist aber nicht die Box, um die es geht.

## Wie

### Spike B (Schritt 1, von Hand, mit Snapshot)

Voraussetzungen, alle durch den Betreiber: BitLocker prüfen, Snapshot anlegen,
in UTM das TPM aus, `set-workbench-mode.ps1 -On -Reboot`,
`install-debuggers.ps1`, `make symbols KERNEL=…`. Danach misst der Spike in
dieser Reihenfolge und bricht beim ersten Nein ab:

1. `probe-local-kd.ps1 -Force` meldet `works` (`kd -kl` antwortet auf ARM64).
2. `dt nt!_EPROCESS Protection` nennt einen Offset, der aus dem PDB stammt
   (Symbole geladen, nicht exportbasiert).
3. Gegenprobe ohne Schreiben: Am System-Prozess (`!process 4 0`) steht an diesem
   Offset `0x72`, an einem gewöhnlichen Prozess `0x00`.
4. An einem eigenen Testprozess (`notepad.exe`, angehalten gestartet) schreibt
   `eb <eprocess>+<offset> 31`. Danach meldet `dt` den Wert `0x31`, und
   `PsIsProtectedProcessLight` sieht den Prozess als geschützt: Ein Prozess
   ohne Schutz kann ihn nicht mehr mit `PROCESS_VM_READ` öffnen.
5. **Der echte Fall:** Ein so hochgestufter Helfer (TDCs Python, angehalten
   gestartet, dann `0x31`) öffnet `MsMpEng.exe` mit `PROCESS_VM_READ |
   PROCESS_QUERY_INFORMATION` und liest die ersten Bytes von `ntdll.dll` darin.
   Scheitert das, während das Byte nachweislich gesetzt ist, **endet der Plan
   hier** (eigene Entscheidung). Der Fork A würde dasselbe Byte schreiben und
   hülfe nicht. Dann bleibt nur C, und auch das nur, wenn es auf x64 anders
   ist.
6. Das Original wird zurückgeschrieben, die Box läuft 10 Minuten stabil weiter.

Das Ergebnis kommt mit den gemessenen Werten und der Ausgabe von kd nach
`docs/kernel-views.md`, auch wenn es ein Nein ist. Tragen 1 bis 6, gilt B. Trägt
1 oder 4 nicht (kd antwortet nicht oder schreibt nicht), folgt A.

### Ein Grant pro INSIDE-Sitzung (eigene Entscheidung)

`HelperReader` war als „pro Frage ein Helfer" beschrieben. Über kd wären das für
einen Speicherscan Tausende Grants. Deshalb gilt: Eine INSIDE-Sitzung startet
**einen** Helfer angehalten, stuft ihn hoch, prüft, lässt ihn laufen und
schickt ihm alle Fragen der Sitzung zeilenweise über stdin/stdout. Am Ende
(Schließen, Fehler, Neustart der Web UI) und **spätestens nach 5 Minuten** wird
der Schutz zurückgesetzt und der Helfer beendet. Die Schnittstelle `run(args)
-> str` von `HelperReader` bleibt, dahinter steht die Sitzung.

### Der Helfer

`webui/ppl_helper.py`, ausgeführt von TDCs eigenem Python, nativ für die
Architektur der Box. Er liest mit `syscall_scan.Win32Reader`, beantwortet
`view/build/modules/read/region` als JSON-Zeilen und schreibt auf `dump <pfad>`
einen Minidump (`MiniDumpWriteDump`). Er nimmt nur diese Befehle an und nur die
PID, die ihm beim Start genannt wurde.

### Wenn B trägt: der Ausbau

- `ppl_grant.py` bekommt eine zweite Grant-Quelle `kd`: `grant_steps(pid,
  via="kd")` liefert statt der PplCtl-Kommandos die festen kd-Folgen
  (EPROCESS suchen, Offset lesen, gegenprüfen, Original lesen, `eb 31`, `dt`
  prüfen, am Ende das Original zurück). Werte, die eingesetzt werden, sind nur
  die selbst gelesene EPROCESS-Adresse, der Offset und die zwei festen Bytes.
- `kd_session.py` führt diese Folge über eine eigene Methode aus, nicht über
  die Positivliste der Konsole. Die Konsole bleibt ohne `eb`.
- `artifact_state` und `/api/ppl/status` kennen den neuen Zustand
  `kd_grant` (bzw. `ready` mit `via: kd`): bereit, wenn die Haltung Workbench
  ist, `kd` `works` meldet und das PDB zum Kernel passt. Ohne MakeMePPL-Artefakt
  und auf ARM64 ist das die Quelle der Wahl. Liegt ein Artefakt bereit, wird es
  bevorzugt (Treiber vor Debugger).
- Die INSIDE-Ansicht nennt, über welchen Weg der Grant lief.

### Für beide Wege: Ablauf und Ansicht

- `ppl_grant.py` bekommt `GrantSession(pid_of_agent, grant, helper)`: Sie startet
  den Helfer angehalten, führt die Folge des gewählten Wegs aus, hält die
  Sitzung und nimmt den Grant in jedem Fall zurück (`finally`, Zeitlimit,
  Neustart). Ausführen und Prozess-Start kommen als Parameter herein und sind
  im Test ersetzbar.
- Routen: `POST /api/ppl/inside` (öffnet eine Sitzung für einen Agent-Prozess,
  nur in der Workbench-Haltung und nur aus der Web UI), `GET
  /api/ppl/inside/<sid>` (Module, Syscall-Messung), `POST
  /api/ppl/inside/<sid>/dump`, `DELETE /api/ppl/inside/<sid>`. Keine MCP-Tools.
- Die INSIDE-Karte in EDR HUNTING wird zum Knopf „Open inside view", sobald
  `/api/ppl/status` bereit meldet, sonst bleibt sie geschlossen mit Grund wie
  heute. Geöffnet zeigt sie den Weg, die Restzeit der Sitzung, die
  Modulliste, die Hooks aus der Syscall-Messung und „Dump".

### Wenn B nicht trägt: A

- Fork `MakeMePPL` unter dem eigenen GitHub-Konto. Darin kommen ARM64 in die
  Projekte, die `.sln` und `Build.ps1`, `SharedUserData` statt der festen
  Adresse, eine Architektur-Spalte in der Offset-Tabelle mit dem Eintrag für
  26300/ARM64 aus dem PDB und die Laufzeitprüfung vor SET.
- Gebaut wird in der TDC-Box (gewählt): VS2022 ARM64 nativ mit WDK 26100 und
  ARM64-Komponenten, signiert mit dem Testzertifikat des Forks. Das Artefakt
  landet in `prebuilt/makemeppl/arm64/`.
- In TDC: `ppl_grant.artifact_state` und `install-makemeppl.ps1` nehmen
  `arm64` an. Die Texte zu `UPSTREAM_X64_ONLY` nennen den Fork statt der
  Absage. Der Vertrag mit `PplCtl.exe` bleibt gleich.
- Die Werkzeuge (VS, WDK) liegen danach in einer Box, die Malware sieht. Die
  Doku sagt das, und `-Off` der Workbench-Haltung entfernt sie nicht.

## Was offen bleibt für den Bauenden

- Wie ein Offset aus dem PDB auf dem Host gelesen wird, falls kd ihn nicht
  liefert (`llvm-pdbutil` oder ein kleiner Parser). Für B kommt er aus kd
  selbst.
- Welcher geschützte Prozess die zweite Gegenprobe ist (z. B. `csrss.exe`).
