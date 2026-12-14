# Der Prozessbaum eines Laufs bleibt – Design

## Wunsch

Ein Sample, das gelaufen ist, soll im Graph-Tab seinen Prozessbaum öffnen, auch
Tage später. Heute erscheint auf der Landing-Seite jedes Sample als
`static-only`, auch `injectsim.exe`, `beaconsim.exe` und `pipesim.exe`, die mit
einer `agent_pid` gelaufen sind.

## Warum, gemessen

Am 2026-12-14 an der UTM-VM (`192.168.64.4:9000`) gemessen:

- `_build_samples` nennt ein Sample `executed` nur, wenn seine SHA256 in einem
  ProcessCreate (EID 1) von `_build_full_process_map` steht. Diese Karte baut
  auf den **neuesten 4000 Sysmon-Ereignissen** (`max_events=4000`, EIDs 1, 3, 8,
  11, 12, 13, 14, 22).
- Diese 4000 Ereignisse reichten nur von 09:09 bis 12:53 zurück, also knapp 4
  Stunden. 3786 davon waren ProcessCreate, und **3564 davon hat die Web UI
  selbst gestartet**: `python.exe` → `wevtutil.exe` 2429×, `tasklist.exe` 675×,
  `sc.exe` 460×. Das sind die Statusabfragen (`_is_sysmon_running`,
  `_is_rustinel_running`, Fibratus) und jedes `_read_sysmon_events`.
- Das Sysmon-Log selbst (auf 512 MB gesetzt) begann am 13.12. Die Samples
  liefen zwischen dem 2. und dem 7.12. Ihre Ereignisse gibt es nicht mehr, nur
  noch die Submission in `webui/submissions.json` mit Name, SHA256 und
  `agent_pid`.

Mehr Ereignisse zu lesen hilft also nicht. Ein Lauf muss seinen Baum sichern,
solange Sysmon ihn noch hat, und das Rauschen der Web UI darf das Fenster nicht
füllen.

Wie ein alter Lauf heute aussieht: `rascal-windows-amd64.exe`
(`5876@1794404016`, gelaufen am 11.11.) erscheint als einzelner Knoten mit
`source: alert`. Er hat keinen Elternprozess, keine Kinder und keine
Aktivität, nur die drei YARA-Alerts beim Start, und die tragen keine
`parent_pid`. Weder die Agent-Kette darüber noch das, was die Datei getan hat,
lässt sich nachträglich noch irgendwo lesen.

## Ziele

1. Jeder Lauf mit `agent_pid` sichert die Sysmon-Ereignisse seines Baums in
   eine eigene Datei. Die Sicherung beginnt mit der Submission und endet, wenn
   der Baum beendet ist.
2. Die Landing-Seite zeigt ein solches Sample als `executed`. Ein Klick öffnet
   den Baum: live, solange Sysmon ihn hat, sonst aus der Sicherung. Zum Baum
   gehören die Umgebung des Samples, also die Kette der Vorfahren darüber
   (DetonatorAgent und dessen Eltern), seine Kinder und deren Aktivität: Netz,
   DNS, Dateien, Registry, Pipes und Injektionen. Isometric (seit dem
   2026-12-14 die Standardansicht), Tree, Force und das Detailpanel
   funktionieren wie bei einem live gelesenen Baum.
3. Die Web UI startet deutlich weniger eigene Prozesse, und die Prozesse, die
   sie noch startet, schreibt Sysmon nicht mehr als ProcessCreate.
4. Die Speicher-Scans eines Laufs (Aether, Hunt-Sleeping-Beacons, BeaconEye,
   Process Dump, Syscalls, Exit Capture) stehen im Graph am Prozess des Samples
   und bleiben im Submit-Tab auch nach 6 Stunden sichtbar.

## Keine Ziele

- Läufe vor dieser Änderung nachträglich retten. Ihre Ereignisse sind weg.
- Ein Archiv aller Sysmon-Ereignisse der VM.
- Die Detonationsergebnisse (LitterBox, Urteil) anders speichern. Sie bleiben,
  wo sie sind. Die Alert-Daten der Baum-Prozesse kommen zusätzlich in die
  Sicherung, damit ein alter Baum seine Farben behält.

## Was es nicht werden darf

- **Kein Filter, hinter dem sich ein Sample verstecken kann.** `wevtutil cl`
  (Logs löschen), `sc stop`/`sc delete` und `tasklist` als Erkundung sind
  klassische Techniken von Malware. Eine Sysmon-Ausnahme darf nur den
  Python-Prozess der Web UI als Elternprozess treffen und nur dessen eigene
  Kommandozeilen, nie ein Image allein.
- Keine Sicherung, die die Submission verlangsamt oder scheitern lässt. Die
  Sicherung läuft im Hintergrund, ihr Fehler steht in der Datei und im Log.
- Kein zweiter Graph-Code: Der gesicherte Baum geht durch dieselben Funktionen
  (`_process_map_from`, die Auswahl in `api_process_graph`) wie ein live
  gelesener.

## Ansätze

Was wird gesichert, und wann:

1. **Rohe Sysmon-Ereignisse des Baums, von einem Wächter-Thread (gewählt).**
   Ein Thread startet mit der Submission, liest etwa alle 30 s die neuen
   Ereignisse und behält die Ereignisse des Sample-Baums. Der Graph rechnet
   daraus mit dem heutigen Code. Ein späterer, besserer Graph-Code gilt auch für
   alte Läufe. Kostet ein paar hundert KB pro Lauf.
2. Fertiges Graph-Payload beim Ansehen der Ergebnisse. Wenig Code, aber ein
   Lauf, den niemand rechtzeitig öffnet, geht verloren, und Kinder, die später
   kommen, fehlen.
3. Fertiges Payload vom Wächter-Thread. Kleiner, lässt sich aber nicht neu
   berechnen und hängt an den Schaltern (Network, DNS, Files …) zum Zeitpunkt
   der Sicherung.

Das Rauschen: in der Sysmon-Konfiguration ausnehmen **und** in der Web UI
weniger Prozesse starten (gewählt: beides). Die Konfiguration allein lässt eine
VM, die nicht neu provisioniert wurde, beim alten Zustand. Weniger Prozesse
allein senkt die Zahl nur, statt sie zu beseitigen.

## Wie

### Die Sicherung eines Laufs

- **Wo:** `webui/run_results/<submission id>.json`, geschrieben wie
  `submissions.json` (über `.tmp`, `flush`, `fsync`, `os.replace`). Beide Namen
  kommen in `.gitignore` und in die drei Deploy-Wege, wie bei
  `webui/net_results/`.
- **Inhalt:** `submission_id`, `sha256`, `filename`, `agent_pid`, `started_at`
  (der Zeitpunkt der Submission), `state` (`watching` | `done` | `failed`),
  `ended_reason` (`exited` | `timeout` | `restart` | Fehlertext), `ancestors`
  (die EID-1-Ereignisse der Vorfahren des Sample-Prozesses, einmal zu Beginn
  gelesen: Elternprozess für Elternprozess über seine PID, unter den Starts vor
  dem Kind und mit dem Programm, das Sysmon als ParentImage nennt, höchstens 16
  Stufen; der beim Booten gestartete Agent steht in keinem Fenster der neuesten
  Ereignisse) und `events` (die rohen Ereignisse aus `_read_sysmon_events`, so wie
  sie heute in `_process_map_from` gehen), dazu `alerts`: pro Instanzschlüssel
  des Baums das, was `_process_map_from` heute aus `events_store` übernimmt
  (Schweregrad, Bedrohungen, `detonated`, `detonation_sources`, die
  Aktivitätszähler), und die Titel der Alerts. `alerts` wird bei jedem
  Schreiben der Datei neu genommen, zuletzt am Ende der Beobachtung.
- **Welche Ereignisse:** EIDs 1, 3, 5, 8, 11, 12, 13, 14, 17, 18 und 22, deren
  Prozess zum Baum gehört. Zum Baum gehört der Prozess mit `agent_pid`, der zum
  Zeitpunkt der Submission startete, und jeder Prozess, dessen Eltern-Instanz
  zum Baum gehört. Eltern werden wie heute über `_PidInstances` aufgelöst
  (Zeit und Image), PID-Wiederverwendung zählt also nicht. Bei EID 8 wird
  gesichert, wenn Quelle **oder** Ziel im Baum liegt. Ein fremder Zielprozess
  wird dadurch kein Mitglied des Baums. Der Graph zeigt Injektionen wie heute
  nur, wenn beide Enden im Baum liegen (eigene Entscheidung: der gesicherte
  Graph gleicht dem live gelesenen, die Rohdaten bleiben für später).
- **Wann:** Der Thread startet in `_submit_run`, wenn `agent_pid` bekannt ist.
  Er liest alle 30 s die Ereignisse seit dem letzten Lesen (`since=`, mit 60 s
  Überlappung, Doppelte nach `RecordID` verworfen) und schreibt die Datei neu.
  Er endet, wenn kein Prozess des Baums mehr lebt und 60 s lang nichts Neues
  kam, spätestens 30 Minuten nach der Submission. Ob ein Prozess lebt, fragt
  der Thread das Betriebssystem (PID **und** Startzeit, damit eine neu
  vergebene PID nicht zählt). Auf EID 5 allein ist kein Verlass: Die
  SwiftOnSecurity-Konfiguration schreibt es nur für Images unter `C:\Users`
  (eigene Entscheidung). EID 5 wird trotzdem gesichert, wo es kommt.
- **Neustart der Web UI:** Beim Start nimmt die Web UI jede Datei mit
  `state: watching` wieder auf und liest ab ihrem letzten Lesezeitpunkt weiter,
  wenn die 30 Minuten noch nicht um sind. Sonst schließt sie die Datei mit
  `ended_reason: restart`.
- **Läufe ohne `agent_pid`** (nur LitterBox, ein Agent, der nicht startete)
  bekommen keine Sicherung.
- **Wo der Thread läuft:** dort, wo Sysmon läuft, also in der Web UI der VM.
  Eine Web UI auf dem Host, die an die VM weiterreicht, sichert nichts. Dieser
  Aufbau bleibt außen vor (eigene Entscheidung: der gemessene und übliche
  Aufbau ist die Web UI in der VM).

### Der Graph liest die Sicherung

- `_build_samples`: Ein Sample, das live nicht gefunden wird, aber eine
  Sicherung hat, ist `executed`, mit `run` = der Submission-ID und `pid` = dem
  Instanzschlüssel des Sample-Prozesses in der Sicherung. Die Landing-Karte
  sagt dazu „saved run“ statt der live PID.
- `/api/process-graph?run=<id>&pid=<key>`: Mit `run` baut der Endpunkt
  `proc_map` aus `ancestors + events` statt aus dem Live-Log. Die Anreicherung
  kommt aus `alerts` der Sicherung statt aus `events_store`: `_process_map_from`
  bekommt dafür die Alert-Prozesse als Parameter, heute liest sie
  `events_store` selbst. Die Auswahl (Vorfahren, Nachfahren, Aktivität) bleibt
  derselbe Code. Die Antwort trägt `"source": "saved run"` und `saved_at`.
- Das Frontend merkt sich `run` in `graphState` neben `focusPid`. Ein Wechsel
  der Fokus-PID innerhalb des Baums behält `run`, die Breadcrumb ebenso. Ein
  Fokus von außen (Alert-Pivot, Suche) löscht `run`.
- Das Detailpanel: Seine Sysmon-Ereignisliste kommt bei einem gesicherten Lauf
  aus der Sicherung, nicht aus `/api/sysmon`. Signaturprüfung und Live-Scanner
  gelten einem laufenden Prozess. Bei einem gesicherten Lauf sagt das Panel,
  dass der Prozess nicht mehr läuft, statt einen leeren Fehler zu zeigen.

### Weniger eigene Prozesse

- `_is_sysmon_running`, `_is_rustinel_running` und die Fibratus-Prüfung fragen
  den Dienst- und Prozesszustand über die Windows-API (`psutil` oder
  `ctypes`/`QueryServiceStatusEx`) statt über `sc.exe` und `tasklist.exe`.
  Wenn das nicht geht, bleibt `sc`/`tasklist`, aber mit 60 s Cache statt 10 s.
- `wevtutil` bleibt das Werkzeug zum Lesen. Die Graph-Endpunkte lesen das Log
  einmal pro Anfrage und nicht pro Teilabfrage. Ein kurzer Cache von 5 s für
  `_build_full_process_map` fängt Landing und Graph ab, die direkt hintereinander
  kommen.

### Die Sysmon-Ausnahme

- `install-sysmon.ps1` bekommt `Set-ProcessCreateExcludes` nach dem Muster von
  `Set-PipeEventExclude`: eine ProcessCreate-Ausnahme, in der jede Regel
  `ParentImage`, `ParentCommandLine`, `Image` **und** einen Anfang von
  `CommandLine` verlangt. Gemessen am 2026-12-14: Der Elternprozess ist
  `C:\Python312\python.exe` mit der Kommandozeile `"C:\Python312\python.exe"
  app.py ` (das venv startet den Basis-Python, das Arbeitsverzeichnis ist
  `C:\DetonationChamberUI`). Die Kinder: `C:\Windows\System32\wevtutil.exe`
  mit `wevtutil qe`, `C:\Windows\System32\tasklist.exe` mit `tasklist /FI`
  bzw. `tasklist /fo`, `C:\Windows\System32\sc.exe` mit `sc query`, dazu
  `wevtutil gli`/`gl`. `wevtutil cl`, `sc stop`, `sc delete` und
  `sc config` bleiben immer sichtbar, ebenso jeder andere Elternprozess.
- `powershell.exe`, das die Web UI startet (39-mal in den 4 gemessenen Stunden),
  wird **nicht** ausgenommen. Eine Regel auf `powershell -Command` wäre ein
  großes Versteck, und der Anteil ist klein (eigene Entscheidung).
- Für eine VM, die schon läuft: `make sysmon-config` / `.\make.ps1
  sysmon-config` wendet die Konfiguration mit `sysmon -c` an, ohne neu zu
  provisionieren.

### Speicher-Scans am Lauf

Heute (gemessen und im Code nachgelesen): Aether, Hunt-Sleeping-Beacons,
BeaconEye, Process Dump, Syscalls und Exit Capture eines Laufs stehen nur im
Submit-Tab (History → Results → Reiter **Memory**). Der Graph zeigt sie nirgends.
Sein Panel verknüpft nur statische Scans über die SHA256 des Images, und
Speicher-Scans tragen keine. Gespeichert sind sie in `webui/memory_results/`
(`_ResultStore`), das einen Neustart übersteht. `lookup` verwirft aber jeden
Eintrag, der älter als 6 Stunden ist, sobald eine PID mitkommt, und
`/api/detonation/results` fragt immer mit PID. Deshalb ist der Memory-Reiter
eines alten Laufs leer, obwohl die Dateien noch da sind.

- **Die 6-h-Grenze:** `_ResultStore.lookup` bekommt `since` (Epoche). Mit
  `since` zählt ein Eintrag, wenn er nach `since − 60 s` gespeichert wurde.
  Das ersetzt das Alter. Mit `until` (der Zeitpunkt der nächsten Submission
  derselben Datei mit derselben PID) zählt er nur davor, damit ein späterer
  Lauf seine Scans nicht einem früheren leiht. Die bestehenden Regeln (PID-Eintrag eines anderen
  Samples, Hash-Eintrag einer anderen PID) bleiben. `/api/detonation/results`
  sucht die Submission des Laufs mit `_submission_index(subs, sha256, pid)` und
  gibt deren Zeitpunkt als `since` mit. Ohne Submission bleibt es bei 6 h.
- **Der Lauf eines Graph-Knotens:** `/api/process-graph` hängt an jeden
  Prozess, der ein Lauf einer Submission ist, `run = {submission_id,
  submitted_at, filename, sha256, agent_pid}`. Ein Prozess ist ein Lauf, wenn
  seine PID die `agent_pid` der Submission ist und er zwischen 60 s vor und
  10 min nach der Submission startete (bzw. erstmals gesehen wurde). Dazu muss
  entweder seine Image-SHA256 die der Submission sein, oder, bei einem Knoten
  ohne Hashes (nur aus Alerts), der Dateiname seines Images gleich dem Namen
  der Submission. So bekommen auch alte Läufe wie `rascal-windows-amd64.exe`
  ihre Speicher-Scans, deren Baum verloren ist.
- **Ein leichter Endpunkt:** `/api/detonation/memory?submission=<id>` gibt nur
  die sechs Speicher-Ergebnisse dieses Laufs zurück, unter denselben Namen wie
  `/api/detonation/results` (`hunt_sleeping_beacons`, `beaconeye`, `aether`,
  `syscalls`, `process_dump`, `exit_capture_result`). Beide Endpunkte nutzen
  dieselbe Funktion. Kein Aufruf an LitterBox oder den Agenten.
- **Im Graph-Panel:** Ein Knoten mit `run` bekommt einen Abschnitt **MEMORY
  SCANS**: pro Werkzeug eine Zeile mit Urteil bzw. Score, im Stil von
  `renderGraphScans`, und einen Knopf „Full results“, der
  `viewDetonationResult` für diese Submission öffnet. Ohne Ergebnisse sagt der
  Abschnitt „No memory scans recorded for this run“.

## Was offen bleibt für den Bauenden

- Die genauen Kommandozeilen der Ausnahme: aus den `_run_cmd`-Aufrufen in
  `app.py` zusammentragen. Ein Test hält sie mit der Konfiguration gleich.
- Ob `psutil` schon in `webui/requirements.txt` steht oder `ctypes` reicht.
- Wie die Sicherung im Detailpanel und auf der Karte aussieht, im Stil der
  heutigen Badges.
- Die Aufräumregel: höchstens die neuesten 200 Sicherungen, wie
  `SCAN_HISTORY_MAX`.
