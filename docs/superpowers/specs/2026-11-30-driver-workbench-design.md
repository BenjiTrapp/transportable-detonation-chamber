# Treiber-Werkbank: BYOVD, Treiber-Detonation und geschützte Prozesse – Design

## Absicht

TDC kann heute alles über einen Prozess sagen, solange der Prozess sich öffnen
lässt. Drei Fragen bleiben dadurch unbeantwortet:

1. **„Was tut dieser Treiber?"** — `.sys` ist dem Code unbekannt.
   `IMAGE_SUBSYSTEM_NATIVE` hat null Treffer im Repo, `is_dll` und
   `subsystem_name` werden in `/api/file/pe` gemeldet und nie ausgewertet
   (`webui/app.py:12390-12408`), und der Binary-Graph schließt
   `System32\drivers` ausdrücklich aus (`webui/app.py:11093-11097`). Ein
   Treiber ist in TDC derzeit eine Datei wie jede andere.
2. **„Welcher verwundbare Treiber lädt hier noch?"** — die BYOVD-Frage. Es gibt
   keinen Katalog, keinen Blocklist-Abgleich, kein Inventar der geladenen
   Kernel-Module. `BYOVD` hat null Treffer in `webui/`, `docs/`, `rules/` und
   `scripts/`.
3. **„Was tut ein geschützter Prozess?"** — ein EDR oder jeder andere
   PPL-Prozess. `webui/syscall_scan.py:917-925` probiert zwei Access-Masken
   und gibt dann auf; die drei Memory-Scanner und Process Dump scheitern an
   `PROCESS_VM_READ`. `MsMpEng.exe` läuft in jeder Box — RTP wird trotz des
   Kommentars in `scripts/install-prerequisites.ps1:99` nie abgeschaltet, dort
   stehen nur Exclusions — und ist PPL-Antimalware (`0x31`). Ein echtes Ziel
   ist also ohne Zusatzinstallation vorhanden.

Die drei Fragen gehören zusammen, weil sie dasselbe Objekt betreffen: Code, der
im Kernel läuft oder von dort geschützt wird. Sie bekommen **eine** View, **ein**
Datenmodell und **eine** Suche.

**Die wichtigste Erkenntnis vorweg, weil sie den Zuschnitt bestimmt:** die Frage
„was tut der Prozess" hat zwei Hälften mit völlig verschiedenen Kosten.

- Die **Verhaltenshälfte** braucht keinen Treiber und keine Rechte-Akrobatik.
  Sysmon und ETW sehen `MsMpEng.exe` wie jeden anderen Prozess.
  `/api/sysmon/events?pid=…` filtert bereits auf eine PID
  (`webui/app.py:3355-3380`), `/api/processes/<key>` gibt das Instanz-Dossier
  aus dem Sysmon-Store (`webui/app.py:3892`). Das ist Verkabelung vorhandener
  Daten.
- Die **Innenansicht** — Speicher, Module, Hook-Zustand, Dump — kostet einen
  test-signierten Kernel-Treiber, Secure Boot aus, einen Reboot und x64.

Die View muss beide Hälften zeigen *und* auseinanderhalten, weil ihre
Glaubwürdigkeit und ihr Preis verschieden sind.

## Herkunft

Zwei fremde Projekte sind Vorbild, keines wird gebündelt oder portiert.

- **BYOVDFinder** (https://github.com/ghostbyt3/BYOVDFinder, Apache-2.0) liefert
  die *Idee*: LOLDrivers-Katalog gegen die HVCI-Blocklist rechnen, um die nicht
  blockierten Einträge zu finden. Aus BYOVDFinder kommt **kein Code**. Die
  Logik (Katalog laden, CI-Policy-XML parsen, Hashes und Zertifikate
  abgleichen) wird in `webui/driver_*.py` nachgebaut, weil die Textausgabe von
  `finder.ps1` nichts liefert, in das eine View drillen oder eine Suche greifen
  könnte, und weil die Skripte Internet im Gast voraussetzen, das die Box nicht
  hat. Nennung im README und im Modul-Header.
- **MakeMePPL** (https://github.com/dobin/MakeMePPL, GPL-3.0) wird
  **installiert, nicht einkopiert**. Ein GPL-Treiber im Repo würde TDC
  anstecken; ein per `install-makemeppl.ps1` in die VM gelegtes Binary nicht.
  Verwendet wird ausschließlich die CLI `PplCtl.exe`.

Dass der Ansatz überhaupt trägt, steht im MakeMePPL-GUIDE zwischen den Zeilen
und ist die technische Voraussetzung des ganzen PPL-Teils: der Treiber schreibt
**nur** `PS_PROTECTION`, ausdrücklich **nicht** `SignatureLevel` oder
`SectionSignatureLevel`. Ein per DKOM auf PPL gesetzter Prozess darf deshalb
weiter unsignierte DLLs nachladen — sonst würde BeaconEye (.NET) oder der
Python-Prozess der Web-UI beim nächsten Import sterben. Gleichzeitig greift die
Zugriffsprüfung: PPL-Antimalware darf PPL-Antimalware öffnen, also auch
`MsMpEng.exe` und jeden EDR-Agenten derselben Stufe.

## Architektur ist ein Parameter, keine Ausnahme

Das Projekt behandelt ARM64 heute als Sonderfall, der mit „x64 unter Emulation"
beantwortet wird. Für Kernel-Code trägt diese Antwort nicht — emulieren lässt
sich ein `.sys` nicht. Trotzdem wird in diesem Design **nichts** auf x64
festgeschrieben, was nicht festgeschrieben sein muss:

| Teil | Abhängigkeit von der Architektur |
|---|---|
| Inventar, Katalog, Blocklist | keine. Hashes und Policy-Regeln sind Daten |
| Statische `.sys`-Analyse | keine. Ein x64-Treiber lässt sich auf einer ARM64-Box vollständig lesen — er muss dafür nicht laufen. Die sample-zentrierte Frage aus Abschnitt 3 („würde er auf einem gepatchten Ziel-Host laden") ist auf ARM64 genauso beantwortbar |
| Rizin-Funde und Drill-down | keine. Rizin disassembliert x64 unabhängig vom Wirt |
| Effekt-Diff eines Ladevorgangs | **keine.** `SystemModuleInformation`, Objektverzeichnis, Dienste, Sysmon EID 6, PPL-Bytes sind alle architekturneutral. Was fehlt, ist nicht der Code, sondern das Material: ein Kernel lädt nur Treiber seiner eigenen Architektur, und der LOLDrivers-Katalog ist x64. Lädt auf einer ARM64-Box ein ARM64-Treiber, funktioniert der Diff |
| kd-Sitzung | native `kd.exe` der OS-Architektur, sonst nichts. Ob `-kl` auf ARM64 trägt, ist die erste Aufgabe des Plans |
| LiveKD | x64. Upstream-Grenze, nicht unsere — Sysinternals liefert kein ARM64-LiveKD. Deshalb ist LiveKD die Zugabe und `kd -kl` die Grundlage |
| MakeMePPL / PPL | nativer Treiber. Der Artefakt-Vertrag hat deshalb eine **Architektur-Dimension**: `prebuilt/makemeppl/<arch>/` mit `MakeMePPL.sys`, `PplCtl.exe`, `ppl_test.cer`. Liegt dort ein ARM64-Satz, funktioniert der PPL-Teil auf ARM64 ohne eine Zeile Designänderung |

Die Konsequenz für die UI: es gibt **keine** Meldung „auf dieser Architektur
nicht unterstützt". Es gibt benannte Zustände mit Grund — `kein Artefakt für
arm64`, `Katalog enthält keine arm64-Treiber`, `LiveKD nur für x64` — und jeder
sagt, was fehlt und wer es liefern könnte. Ein Zustand, der eine fehlende Datei
beschreibt, lädt zum Nachliefern ein; einer, der eine Architektur ausschließt,
schließt die Tür zu.

**Was das für MakeMePPL auf ARM64 konkret hieße**, damit niemand es für
Formsache hält: der Treiber schreibt `PS_PROTECTION` an einem Offset, den er
aus einer von KDU übernommenen Tabelle pro NT-Build nimmt — und diese Tabelle
ist x64. Ein ARM64-Satz braucht die ARM64-Offsets, verifiziert pro Build, sonst
schreibt er in fremde Felder. Das ist Arbeit am fremden Projekt, nicht an TDC,
und sie gehört nicht in diesen Plan. TDC hält nur die Tür offen.

## Ziele

### 1. Neuer Tab „DRIVERS"

Position: zwischen `SYSCALLS` und `LitterBox`, also hinter der Kernel-Grenze und
hinter Rizin, auf die beide verlinkt wird. Drei Listen müssen in README
(`### Web UI Tabs`), Tab-Buttons (`index.html:83-99`) und Hilfe-Modal
(`#help-usage` `<h4>`) identisch bleiben, das prüft `tests/test_docs.py:54-65`.

Aufbau:

- **Kopfzeile: die Haltung der Box.** Ein Banner, immer sichtbar, das sagt, in
  welchem Zustand die Maschine gerade ist: Secure Boot, HVCI, MS-Blocklist,
  Test-Signing, Kernel-Debugging, MakeMePPL geladen. Jeder Befund in diesem Tab
  ist nur im Kontext dieser Haltung lesbar (siehe *2. Haltung*).
- **Links: die Treiberliste.** Eine Zeile pro Treiber, aus vier Quellen
  zusammengeführt und mit der Quelle markiert: geladene Kernel-Module, Treiber
  auf Platte, von einem Sample gedroppte `.sys`, hochgeladene Dateien. Spalten:
  Name, Signer, BYOVD-Status (blockiert / erlaubt / unbekannt), Funde-Zähler,
  geladen ja/nein.
- **Rechts: das Dossier.** Pro Treiber oder Prozess, in vier festen Abschnitten:
  *Identität* (Pfad, Hashes, Signatur, Katalogtreffer), *Statisch* (die Funde,
  jeder mit Adresse und „Open in Rizin"), *Dynamisch* (der Effekt-Diff eines
  Ladevorgangs), *Kernel* (was die kd-Sitzung dazu sagt).
- **Unten, faltbar:** `BEFUNDE` (alle Funde des gewählten Objekts, laut zuerst),
  `KATALOG` (Status des LOLDrivers-Katalogs und der Blocklist), `KD` (die
  Debugger-Sitzung).

Für geschützte **Prozesse** zeigt dasselbe Dossier links die Verhaltenshälfte
(Sysmon-Ereignisse der PID, Netz, Pipes, Module) und rechts die Innenansicht,
die hinter „PPL erteilt" aufklappt und bis dahin den Grund nennt, warum sie leer
ist.

### 2. Haltung der Box („Workbench-Modus")

Das ist der Angelpunkt des ganzen Designs und keine Nebensache.

Drei der vier Stücke brauchen Zustände, die eine Detonationskammer eigentlich
nicht haben will:

| Stück | Braucht | Nebenwirkung |
|---|---|---|
| MakeMePPL | Test-Signing an, Secure Boot aus, HVCI aus | Desktop-Wasserzeichen, `CodeIntegrity`-Posture verändert |
| kd-Sitzung | `bcdedit /debug on`, `dbgsettings local`, Secure Boot aus | `KdDebuggerEnabled` ist TRUE und für jedes Sample über `NtQuerySystemInformation(SystemKernelDebuggerInformation)` lesbar |
| Treiber laden | Blocklist ggf. aus, HVCI aus | ein fehlerhafter Treiber bugcheckt die Box |

Ein Sample, das in diesem Zustand detoniert wird, **verhält sich anders** — und
zwar genau die Samples, die interessant sind. Deshalb:

- Die Box hat zwei Haltungen: **Detonation** (nichts davon an, der heutige
  Zustand) und **Workbench** (eine oder mehrere der Zeilen oben).
- Der Wechsel ist explizit, braucht einen Reboot und passiert über ein Skript,
  nie als Nebenwirkung eines Klicks: `scripts/set-workbench-mode.ps1 -On|-Off`.
- `GET /api/posture` liest den Istzustand (nicht die Absicht): `bcdedit /enum`,
  `Get-CimInstance Win32_DeviceGuard`, der Blocklist-Registry-Wert, `sc query`
  für `MakeMePPL`.
- Jeder gespeicherte Befund **dieses Tabs** trägt die Haltung, unter der er
  entstanden ist, als Feld; dazu die Submission einer Detonation. Das bestehende
  Evidence-Modell wird dafür **nicht** umgebaut: `MemoryFinding`
  (`webui/memory_evidence.py:406`), die Netz-Befunde und die Altbestände in
  `webui/memory_results/` bekommen kein neues Pflichtfeld. Eine Haltung an
  *jedem* Befund des Projekts wäre eine Migration quer durch vier Module und
  gehört in ein eigenes Design.
- **Secure Boot ausschalten kann die VM nicht selbst.** Auf der QEMU/UTM-Seite
  ist es bereits erledigt: beide Pfade laden `edk2-aarch64-code.fd`, nicht die
  `secboot`-Variante (`scripts/build-box-macos.sh:172-174`,
  `Vagrantfile.utm:33-44`), Secure Boot wird dort also nicht erzwungen. Auf
  Hyper-V braucht es `Set-VMFirmware -EnableSecureBoot Off` **auf dem Host, bei
  ausgeschalteter VM**; der Vagrant-Hyper-V-Provider kennt dafür keine Option.
  Also ein neues Host-Ziel `workbench-prep` in `Makefile` und `make.ps1`, das
  die VM stoppt, Secure Boot abschaltet und sagt, was danach in der VM zu tun
  ist. Ohne dieses Ziel engagiert die Workbench-Haltung auf Hyper-V nie, und
  zwar still — das ist der Fehlermodus, den es zu vermeiden gilt.
- Die UI zeigt im Detonations-Tab eine Warnung, wenn die Box in der
  Workbench-Haltung steht. **Und `/api/submit` verweigert in dieser Haltung**,
  solange die Anfrage sie nicht ausdrücklich quittiert: ein Feld
  `acknowledge_posture` im Submit-Body, ohne das die Route mit `409` und dem
  Grund antwortet (die Haltung, die Zeilen, die aktiv sind, und was das für das
  Verhalten des Samples bedeutet). Der Browser fragt genau einmal und schickt
  die Quittung mit; eine Detonation über MCP oder `curl` bekommt den Fehler und
  nicht stillschweigend ein verfälschtes Ergebnis. Ein `503` wie beim
  Maintenance-Gate (`webui/app.py:250-261`) wäre die härtere Variante und ist
  bewusst nicht gewählt: es soll möglich bleiben, absichtlich in dieser Haltung
  zu detonieren.
- **Die Submission trägt die Haltung mit**, und damit auch das daraus entstehende
  Verdict. Wer ein altes Ergebnis wieder öffnet, sieht, unter welchen Bedingungen
  es entstanden ist.

**Snapshot.** Ein geladener BYOVD-Treiber kann die Maschine bugchecken. Im Repo
gibt es dafür heute nichts (`grep -i snapshot` über Makefile, beide Vagrantfiles
und `scripts/` ist leer). Das Design verlangt:

- einen dokumentierten Snapshot-Schritt vor dem ersten Ladevorgang, pro
  Plattform (`vagrant snapshot save` für Hyper-V, UTM-Snapshot für QEMU), im
  README und im Banner verlinkt;
- einen Zustand „Treiber ist nicht zurückgekommen": der Ladeversuch wird **vor**
  dem Laden persistiert, nicht danach. Nach einem Bugcheck und Neustart findet
  die UI den offenen Eintrag und zeigt ihn als `bugcheck_suspected`, mit dem
  Pfad zum Crashdump, falls einer liegt.

### 3. Inventar und BYOVD-Abgleich

Zwei Fragen, die oft verwechselt werden, und das Design beantwortet beide
getrennt:

- **Host-zentriert:** „Welcher Treiber aus dem Katalog würde *auf dieser
  Maschine* laden?" Das ist BYOVDFinders Frage. In einer Workbench-Box mit
  abgeschalteter Blocklist lautet die Antwort fast immer „alle", sie ist also
  vor allem eine Kontrollanzeige für die Haltung.
- **Sample-zentriert:** „Ist dieses `.sys` ein bekannter LOLDriver, und würde es
  auf einem *gepatchten Ziel-Host* laden?" Das ist die Frage, die eine
  Analyse-Workbench braucht, und sie wird gegen die **aktuelle veröffentlichte**
  Microsoft-Blocklist gerechnet, nicht gegen die der Box.

Datenquellen:

- **LOLDrivers-Katalog.** JSON von loldrivers.io. Pro Eintrag interessieren
  `Id`, `Tags`, `Category`, `Commands`, `Detection`, und je bekanntem Sample
  `MD5`/`SHA1`/`SHA256`, `Signature`, `Publisher`, `Date`, `Imports`,
  `ExportedFunctions`. Die Importliste des Katalogs ist bereits eine
  Vorab-Antwort auf „welche Primitive bietet der Treiber".

  **Nachtrag, gemessen nach Plan A — und einmal korrigiert:** die Annahme trägt
  nicht, aber anders als zuerst notiert. Im ausgelieferten Katalog tragen
  **0 von 2430** Samples ein `Imports`-Feld auf oberster Ebene — **2305 davon
  aber unter `ResearchEvidence`**, wo `driver_catalog` nicht hineinliest. Es ist
  also eine *Parser*-Lücke, keine Datenlücke; die erste Fassung dieses Nachtrags
  behauptete fälschlich, der Katalog trage keine Importe. Für Plan B bleibt die
  Folge dieselbe, nur mit dem richtigen Grund: die Importe kommen aus der Datei
  selbst, weil das für *diese* Datei verbindlich ist, während die Katalogliste
  ein bekanntes Sample beschreibt — und weil `/api/file/pe` sie je Modul schon
  liefert.

  **Dieselbe Messung beantwortet die Material-Frage von oben mit einer Zahl:**
  unter `ResearchEvidence` steht für 2325 Samples ein `MachineType`, und davon
  sind **2 ARM64**. Auf einer ARM64-Box gibt es aus dem Katalog also praktisch
  nichts zu laden. Das ist genau die Grenze, die *Architektur ist ein Parameter*
  abstrakt benennt — der Code ist architekturneutral, das Material ist es nicht.
- **Blocklist.** Zwei Wege, beide unterstützt: die von Microsoft veröffentlichte
  XML (gepflegte Fassung, host-zentriert nutzbar) und die lokale
  `C:\Windows\System32\CodeIntegrity\driversipolicy.p7b`. Die `.p7b` ist eine
  PKCS#7-Hülle um ein binäres CI-Policy-Blob; sie wird **in Python** gelesen
  (`driver_policy.py`), nicht über Mattifestations `ConvertTo-CIPolicy`, weil
  ein PowerShell-Gist keine Abhängigkeit ist, die TDC in die Box holt.
  Gebraucht werden nur die Deny-Regeln: `Hash`-Regeln (SHA1/SHA256, Authenticode
  und Page-Hash), `FileName`/`FileVersion`-Regeln und `Signer`-Regeln mit
  `CertPublisher`/`TBS`.
- **Geladene Kernel-Module.** `NtQuerySystemInformation(SystemModuleInformation)`
  über ctypes, im Stil von `webui/net_system.py` und `webui/syscall_scan.py`
  (Win32 ausschließlich per ctypes, nie über ein Fremdbinary).
- **Treiber auf Platte.** `System32\drivers\*.sys` plus die Pfade aller
  Kernel-Dienste aus der Registry (`HKLM\SYSTEM\CurrentControlSet\Services`,
  `Type` 1 oder 2).
- **Vom Sample gedroppt.** Sysmon EID 11 (FileCreate) auf `*.sys` und EID 6
  (DriverLoad) während einer Detonation.

Abgleich: Hash zuerst (SHA256, dann SHA1, dann MD5), danach Signer über
`CertPublisher`/`TBS` aus der Authenticode-Kette. Ergebnis pro Treiber ist ein
Tri-State, und `unbekannt` ist ein eigener Zustand, kein „sauber":

- `blocked` — eine Deny-Regel greift, mit Regeltyp und Regel-ID als Beleg;
- `allowed` — im Katalog, keine Deny-Regel greift (das ist der BYOVD-Fall);
- `unknown` — nicht im Katalog; sagt nichts über Verwundbarkeit.

### 4. Statische Treiber-Analyse: `.sys` als eigener PE-Typ

Das ist der Teil, der auf **beiden** Plattformen läuft und auf der ARM64-Box des
Nutzers vollständig testbar ist: ein x64-`.sys` statisch zu lesen braucht keinen
x64-Kernel.

Erkennung: `IMAGE_SUBSYSTEM_NATIVE` (1) und ein Import von `ntoskrnl.exe`,
`hal.dll`, `wdfldr.sys` oder `fltmgr.sys`. WDM, KMDF und Minifilter werden
unterschieden, weil die interessanten Stellen jeweils andere sind.

Die Funde (Arbeitsname `flags`, siehe *Datenmodell*), jeder mit Adresse:

- **`driver_entry`** — `DriverEntry` und die daraus zugewiesenen
  `MajorFunction`-Einträge. Der Einstieg für alles Weitere.
- **`ioctl_dispatch`** — die Zuweisung an
  `MajorFunction[IRP_MJ_DEVICE_CONTROL]` und der Handler dahinter.
- **`ioctl_code`** — jede IOCTL-Konstante im Handler, dekodiert in DeviceType,
  Function, Method (`METHOD_BUFFERED`/`IN_DIRECT`/`OUT_DIRECT`/`NEITHER`) und
  Access (`FILE_ANY_ACCESS`/`READ`/`WRITE`). `METHOD_NEITHER` plus
  `FILE_ANY_ACCESS` ist das klassische Muster eines auswertbaren Treibers.
- **`permissive_device`** — `IoCreateDevice` statt `IoCreateDeviceSecure`, oder
  ein SDDL-String, der `WD` (Everyone) Vollzugriff gibt. MakeMePPL macht das
  selbst und nennt es in seinem GUIDE eine bewusste Privilegiengrenze; genau
  dieses Muster macht fremde Treiber zu BYOVD-Kandidaten.
- **`memory_primitive`** — Importe, die physischen oder fremden Speicher
  erreichbar machen: `MmMapIoSpace`, `MmMapIoSpaceEx`, `MmGetPhysicalAddress`,
  `MmCopyVirtualMemory`, `MmMapLockedPagesSpecifyCache`, `ZwMapViewOfSection`
  auf `\Device\PhysicalMemory`.
- **`process_primitive`** — `PsLookupProcessByProcessId`,
  `ObOpenObjectByPointer`, `KeStackAttachProcess`, `ZwOpenProcess`,
  `ZwTerminateProcess`. Die Bausteine, aus denen ein Treiber einen
  Prozess-Kill-oder-Lese-Dienst für jeden lokalen Nutzer macht.
- **`model_primitive`** — `ZwOpenKey`/`ZwSetValueKey`, `ZwCreateFile` auf
  beliebige Pfade, `ObRegisterCallbacks`, `PsSetCreateProcessNotifyRoutineEx`,
  `CmRegisterCallback`: was der Treiber im System verankert.
- **`no_access_check`** — kein `SeAccessCheck`, kein
  `SeSinglePrivilegeCheck`, kein `IoIsSystemThread` im Dispatch-Pfad, obwohl
  Primitive vorhanden sind. Ein Negativbefund, deshalb mit
  `needs_corroboration`.
- **`signature`** — Signer, Zertifikatskette, Signaturzeitpunkt,
  Gültigkeitsfenster, Widerruf. Eine 2013 ausgestellte, inzwischen
  abgelaufene, aber per Timestamp weiter gültige SHA1-Signatur ist das
  Standardprofil eines LOLDrivers. Wiederverwendet werden
  `_authenticode_verify` (`webui/app.py:12610`) und `_pe_embedded_signature`
  (`:12593`).

Wie die Funde entstehen: in Python, über eine Rizin-Sitzung und ausschließlich
mit Kommandos, die die bestehende Allowlist bereits erlaubt (`ii`, `afl`,
`afij`, `axtj`, `pdfj`, `izj`, `/zj` — siehe `check_console_command`,
`rizin_sessions.py:480`). Es wird **kein** neues Kommando freigeschaltet, und
die Analyse läuft serverseitig, nicht im Browser.

### 5. Rizin für Treiber: das fehlende Fund-Konzept

Rizin hat in TDC heute keinen Begriff von „interessante Stelle": kein Bookmark,
kein Panel, nichts. Das Vokabular existiert dreimal daneben — `findings` in
`webui/memory_evidence.py`, `flags` in `/api/file/pe`, `deviations`/`hits` in
der Syscall-Map. Es kommt **kein viertes** dazu.

- Statische Treiberfunde sind **`flags`**, exakt in der Form von
  `/api/file/pe` (`{type, category, severity, detail, evidence:{why}}`),
  erweitert um ein Feld `address`. Damit erbt der Treiber-Teil Severity-Logik,
  Darstellung und den „why"-Beleg.
- Jeder Fund mit Adresse bekommt im Dossier ein `Open in Rizin`, das die
  bestehende Sitzung öffnet und dort hinspringt. Das Muster existiert:
  `syscallOpenRizin` (`webui/static/js/app.js:29906`).
- Im Rizin-Tab erscheint ein neues, faltbares Panel `BEFUNDE`, das die Funde
  der offenen Datei listet, falls es welche gibt. Es ist eine Anzeige der
  Treiber-Funde, **kein** neues Rizin-Feature: Rizin selbst lernt nichts dazu,
  die Daten kommen aus `/api/drivers/<id>`.
- Treiber-Preset beim Öffnen eines `.sys`: Analyse wie gehabt (`aaa` unter
  20 MiB), danach springt die Sitzung auf `DriverEntry` statt auf den
  Entry-Point.

### 6. Treiber laden und beim Arbeiten zusehen

Nur in der Workbench-Haltung und nur nach Snapshot-Bestätigung. Geladen wird,
was der Kernel laden kann — ein Kernel nimmt nur Treiber seiner eigenen
Architektur. Auf x64 ist das der LOLDrivers-Katalog, auf ARM64 bleibt die Liste
der ladbaren Kandidaten praktisch leer, weil es kaum ARM64-Treiber im Katalog
gibt. Der **Code** dieses Abschnitts ist davon unberührt (siehe *Architektur ist
ein Parameter*): die UI sagt „Katalog enthält keine arm64-Treiber", nicht „auf
dieser Architektur nicht unterstützt", und ein ARM64-Treiber, den jemand
mitbringt, läuft durch denselben Weg.

**Laden:** Kernel-Dienst anlegen (`Type` 1, `Start` 3 Demand) und starten, über
`sc.exe` beziehungsweise `NtLoadDriver`. Immer mit explizitem
`unload`-Gegenstück, immer mit Timeout, immer mit dem vorher persistierten
Vorhaben (siehe *Snapshot*).

**Beobachten** — ausschließlich mit dem, was User-Mode sieht, plus der
kd-Sitzung aus Abschnitt 7. Vorher/nachher, als Diff:

| Was | Wie |
|---|---|
| Kernel-Modulliste | `SystemModuleInformation`: neue Basis, Größe, Pfad |
| Geräte- und Treiberobjekte | Objektverzeichnis durchlaufen (`NtOpenDirectoryObject`/`NtQueryDirectoryObject`) — welches Gerät ist entstanden, und mit welcher DACL |
| Dienste | Registry-Diff der Kernel-Dienste |
| Sysmon | EID 6 (DriverLoad) mit Signatur-Status und Hash; EID 11 für das vorher gedroppte `.sys` |
| IOCTLs | ETW-Datei-I/O auf das neue Geräteobjekt: wer öffnet es, wer schickt was. Grenze: die ETW-Sicht nennt Pfad und Prozess, nicht den IOCTL-Code — der kommt aus der statischen Analyse und, wenn nötig, aus kd |
| Syscall-Map | Diff gegen eine vorherige Messung: hat sich im Stub-Zustand eines beobachteten Prozesses etwas geändert |
| PPL-Zustand | `GetProcessInformation(ProcessProtectionLevelInfo)` über alle Prozesse: hat der Treiber Schutzbits verändert |

Die Befunde eines Ladevorgangs sind **`MemoryFinding`s** in
`webui/memory_evidence.py`, damit sie im einen Verdict landen. Mit einer
Unterscheidung, die im Code stehen muss: hat ein **detoniertes Sample** den
Treiber geladen, ist das starke Evidenz und wird gewertet. Hat der **Analyst**
ihn geladen, wird der Befund gespeichert und angezeigt, aber **nicht** gewertet
— sonst verurteilt die Werkbank das Sample für die Handlung ihres Benutzers.

**Wie die Zuordnung entsteht**, und das ist der heikle Teil: Sysmon EID 6 trägt
`ImageLoaded`, `Hashes`, `Signed`, `Signature` und `SignatureStatus` — aber
**keine `ProcessId` und keine `ProcessGuid`**. Aus dem Ereignis allein lässt
sich ein Ladevorgang niemandem zuordnen. Deshalb:

- **TDCs eigene Ladevorgänge sind autoritativ.** Sie werden vor dem Laden
  persistiert (siehe *Snapshot*) und tragen `actor: analyst`.
- **Eine Zuordnung zum Sample braucht einen positiven Beleg**, nicht die
  Abwesenheit eines anderen: Sysmon EID 13 auf
  `HKLM\SYSTEM\CurrentControlSet\Services\<name>\ImagePath` aus dem
  Prozessbaum des Samples, oder EID 1 eines Laders (`sc.exe`, `NtLoadDriver`)
  in diesem Baum, idealerweise plus EID 11 für das vorher gedroppte `.sys`.
- **Alles andere ist `actor: unattributed`** und wird nicht gewertet. Die
  Umkehrung („nicht von uns, also vom Sample") ist ausdrücklich verboten:
  Windows lädt selbst ständig Treiber, und die Regel würde jedes Sample für
  jeden davon belasten.

**Wie „gespeichert, aber nicht gewertet" technisch aussieht:** über den
bestehenden Suppression-Eimer, nicht über `weight=0`. Ein Befund mit
`actor: analyst` oder `unattributed` landet mit einem neuen Grund
`analyst_action` in `suppressed` und Score `0.0`, genau wie heute ein Befund mit
`baseline: "known"` (`memory_evidence.py:1495`). Das ist die einzige der
vorhandenen Mechaniken, die in der UI und im VERDICT FLOW auch wirklich
„sichtbar, zählt nicht" bedeutet.

**Ein gedroppter Katalogtreffer zählt auch ohne Ladevorgang.** Lädt ein Sample
den Treiber nie, aber legt ein bekanntes LOLDrivers-Sample ab, ist das für sich
Evidenz. Dafür kommt eine neue Art in `KINDS` hinzu:
`byovd_driver_dropped`, Beweisklasse `artifact`, gewertet nur bei positiver
Zuordnung zum Sample. Ohne diese Art fiele der häufigste echte Fall durchs
Raster, weil statische Treiberfunde als `flags` das Evidence-Modell nicht
erreichen.

### 7. Die kd-Sitzung

Ein Kernel-Debugger *in* der Box, nicht vom Host aus. Das geht, und zwar in zwei
Spielarten mit verschiedener Reichweite:

- **`kd -kl`, lokales Kernel-Debugging.** Braucht `bcdedit /debug on` plus
  `bcdedit /dbgsettings local` plus Reboot, Administrator, und **Secure Boot
  aus** (Secure Boot verhindert genau diese Umstellung). **Nicht unter WOW64** —
  auf ARM64 müsste das native `Debuggers\arm64\kd.exe` laufen, nicht das
  emulierte x64. Das wäre die Ausnahme von TDCs „x64 unter Emulation"-Regel und
  muss im Installer stehen. Nur **eine** Sitzung gleichzeitig pro Maschine.

  **Ungeprüfte Annahme, und sie trägt viel:** dass `kd -kl` auf ARM64-Windows
  überhaupt funktioniert. Microsofts Dokumentation sagt zu lokalem
  Kernel-Debugging nichts architekturspezifisches, und das SDK liefert
  `Debuggers\arm64` — bestätigt ist damit nichts. Deshalb ist die **erste
  Aufgabe des Plans** eine Prüfung auf der Box, keine Implementierung:
  `bcdedit /debug on`, `dbgsettings local`, Reboot, `arm64\kd.exe -kl`, ein
  `!drvobj`. Fällt sie negativ aus, dann gilt: kd ist x64-only, **LiveKD wird
  die Grundlage statt die Zugabe**, die ARM64-Zeilen der README-Tabelle werden
  korrigiert, und auf der Entwicklungsmaschine sind nur Inventar, Katalog,
  Blocklist und statische Analyse erreichbar. Das ist verkraftbar, aber es muss
  vor dem Bauen bekannt sein, nicht danach.
- **LiveKD** (Sysinternals) macht aus dem laufenden Kernel einen konsistenten
  Live-Dump und gibt dadurch mehr: Thread-Stacks (`!thread`), ein
  vollständiges `lm k` und `.dump`. Dafür **x64 only** und es lädt seinen
  eigenen Treiber `LIVEKDD.SYS`. TDC installiert Sysinternals-Werkzeuge schon
  über die `sysinternals`-Spielart der Tool-Updates (ETag-Verfolgung), das
  Muster existiert.

Was lokales kd **nicht** kann, und das Design darf es nicht versprechen: keine
Breakpoints, kein `g`/`p`/`t`, keine Register (`r`), **keine Stacks (`k`)**, kein
`.dump`, kein `.crash`. `lm k` listet dort nur den Kernel selbst — deshalb kommt
die Modulliste aus `SystemModuleInformation` und nicht aus dem Debugger.
`DbgPrint`-Ausgaben brauchen `!dbgprint`.

Was es kann, und das ist genau die offene Frage aus Abschnitt 6:

- `!drvobj <name> 7` — die Dispatch-Tabelle des geladenen Treibers, also welche
  IRP-Majors er wirklich bedient;
- `!devobj <addr>` und `!object \Driver` / `\Device` — die Objekte und ihre
  Sicherheitsbeschreibung;
- `dps nt!PspCreateProcessNotifyRoutine L40`,
  `nt!PspCreateThreadNotifyRoutine`, `nt!PspLoadImageNotifyRoutine` — welche
  Callbacks im System hängen und wem sie gehören. Das ist die EDR-Frage, auf
  die User-Mode keine Antwort hat;
- `!fltkd.filters` für Minifilter;
- `dt nt!_EPROCESS <addr> Protection` — der Schutzzustand eines Prozesses aus
  Kernel-Sicht, als unabhängige Gegenprobe zu dem, was MakeMePPL meldet.

**Sitzungsmodell:** eins zu eins nach dem Rizin-Vorbild, weil das Problem
dasselbe ist (ein langlebiger fremder Prozess an einer Pipe, der nie etwas
Gefährliches tun darf). Übernommen werden: ein Prozess pro Sitzung in einem
Job-Objekt (`_Job`, `rizin_sessions.py:741`), NUL-/Prompt-gerahmte Antworten,
ein `_Gate` für Serialisierung, Timeouts pro Kommandoklasse,
Antwortgrößen-Deckel, genau **eine** Sitzung (nicht drei wie bei Rizin, weil der
Kernel nur eine erlaubt), Reaper gegen Leerlauf.

**Kommando-Allowlist, fail-closed, nur Lesen.** Verweigert werden alle
Schreib-, Ausführungs- und Zustandskommandos: `e*`/`ed`/`eb`/`eq` (Speicher
schreiben), `w*`, `.write_cmd`, `bp`/`ba`/`bu`, `g`/`p`/`t`, `.reboot`,
`.crash`, `.dump`, `.shell` und `!!`, `.load`/`.loadby` beliebiger Erweiterungen
(nur eine feste Liste: `kdexts`, `fltkd`), `.restart`, `.kill`, `.attach`.
Erlaubt ist eine *Positivliste* von Lesekommandos und Extensions. Begründung
steht im MakeMePPL-GUIDE indirekt und im kd-Handbuch direkt: Schreiben in den
Kernel bei laufendem System ist ein Bugcheck mit Verzögerung.

**Symbole.** `dps nt!Psp…` braucht `ntoskrnl.pdb`. Die Box hat kein echtes
Internet (Fake-Internet, siehe `2026-11-25-fake-internet-design.md`), also wird
der Symbol-Cache **auf dem Host** gefüllt und wie `prebuilt/` in die VM gelegt;
`_NT_SYMBOL_PATH` zeigt auf diesen lokalen Store, ohne Server-Fallback. Ohne
Symbole bleibt die kd-Sitzung benutzbar, aber die Callback-Fragen fallen weg —
das muss die UI sagen, statt leere Ergebnisse zu zeigen.

### 8. Geschützte Prozesse: PPL erteilen

**Vorab, weil es die Reihenfolge bestimmt:** es gibt derzeit **keinen
Windows-Host zum Bauen** des MakeMePPL-Artefakts. Dieser Abschnitt wird deshalb
vollständig gegen den Artefakt-Vertrag gebaut und bleibt bis auf Weiteres im
Zustand `kein Artefakt für <arch>`: `/api/ppl/status` nennt den erwarteten Pfad
(`prebuilt/makemeppl/<arch>/`), die drei erwarteten Dateien und den
Upstream-Weg, sie zu erzeugen. Alles andere in diesem Tab funktioniert ohne das
Artefakt; nur die Innenansicht geschützter Prozesse bleibt leer, mit genau
diesem Grund. Der Teil wird gebaut und nicht verschoben, weil sonst später die
Naht fehlt, in die er greift — und weil die Tests ihn ohne Treiber prüfen
können.

**Wem.** Nicht dem Flask-Prozess. Die Web-UI dauerhaft auf PPL zu setzen würde
sie selbst gegen jedes Debugging dichtmachen. Stattdessen:

- Die externen Scanner (Aether, Hunt-Sleeping-Beacons, BeaconEye, Process Dump)
  werden pro Lauf erhoben.
- Der **in-process** Leser der Syscall-Map (`Win32Reader` in
  `webui/syscall_scan.py:902`) kann so nicht erhoben werden. Dafür existiert
  aber schon die richtige Naht: `ProcessReader` ist ein injizierbarer Vertrag
  mit sechs Methoden (`syscall_scan.py:80`). Ein neuer `HelperReader`
  implementiert ihn über einen kurzlebigen, erhobenen Hilfsprozess, der liest
  und JSON zurückgibt. Kein Umbau der Messlogik, keine PPL-Web-UI.

**Wie.** Deterministisch, ohne Rennen:

1. Prozess mit `CREATE_SUSPENDED` starten (ctypes `CreateProcessW`, im Stil von
   `net_system.py`);
2. `PplCtl.exe set --pid <pid> --signer am`;
3. `PplCtl.exe query --pid <pid>` und das Ergebnis prüfen — erst wenn `0x31`
   bestätigt ist, geht es weiter;
4. `ResumeThread`;
5. nach dem Lauf `PplCtl.exe clear --pid <pid>`, und das auch im Fehlerfall.

Der Namensfilter (`filter add --name`) wird **nicht** verwendet: er greift erst
rund 100 ms nach Prozesserzeugung durch einen Treiber-Thread und verliert das
Rennen gegen das erste `OpenProcess` des Werkzeugs. Der On-Connect-Broker
entfällt, weil keines der Werkzeuge die Pipe kennt.

**Was es nicht kann**, und das gehört in die UI, nicht in eine Fußnote: bereits
offene Handles werden nicht entzogen; PPL-WinTcb bleibt ungenutzt (es sperrt
Administratoren aus); ein Absturz des Treibers kann Prozesse bis zum Reboot auf
PPL stehen lassen; und PPL ist kein Schutz gegen den Kernel — was in diesem Tab
ohnehin niemand annimmt.

### 9. Datenmodell, Persistenz und Suche

Ein Treiber-Record ist der Dreh- und Angelpunkt und wird über seinen **SHA-256**
identifiziert, nicht über den Pfad:

```
{sha256, md5, sha1, path, name, source: loaded|disk|dropped|uploaded,
 arch, kind: wdm|kmdf|minifilter|unknown, signer, signature: {...},
 catalog: {id, tags, category, link, commands} | null,
 blocklist: {state: blocked|allowed|unknown, rule_type, rule_id, policy_source},
 loaded: {service, device, base, size, started_at} | null,
 flags: [...], posture: {...}, analyzed_at}
```

**Persistenz** nach dem Muster der Syscall-Messungen, also: ein JSON pro Record
in einem `_ResultStore` (`webui/app.py:7137`), Schlüssel `driver_<sha256>`,
atomar geschrieben, LRU-begrenzt; plus ein Eintrag in `scan_history.json` über
`_record_scan("Drivers", …)` mit einem eigenen Zweig in `_normalize_scan`
(`webui/app.py:503`), sonst steht der Verdict auf `unknown`. Ein gespeicherter
Record lässt sich wieder öffnen wie `/api/syscalls/measurement?id=…`.

Der Zweig in `_normalize_scan` liefert **`analyzed`**, nach dem Vorbild von
`capa`, und **nie `detected`**. Eine Treiberuntersuchung ist kein Datei-Urteil:
`blocklist: allowed` auf `detected` abzubilden würde jede BYOVD-Betrachtung als
Treffer in die Score-Historie und die gemeinsame Zeitleiste schreiben. Das
Gewicht trägt stattdessen der Evidence-Befund `byovd_driver_dropped` aus
Abschnitt 6, und der BYOVD-Zustand bleibt im Record und in diesem Tab.

**Rizin öffnet eine Kopie, nicht das Original.** `_readable_roots()`
(`webui/app.py:5515`) deckt `System32\drivers` und beliebige
Kernel-Dienst-Pfade nicht ab, und `/api/rizin/open` verweigert alles außerhalb
mit 403 (`:6880`). Diese Sicherheitsschranke wird **nicht** geweitet — sie gilt
auch für `/api/file/download`, also für andere Tabs. Stattdessen kopiert
`Open in Rizin` den Treiber in das bereits erlaubte `RIZIN_UPLOAD_DIR` und
öffnet die Kopie. Der Record ist über SHA-256 identifiziert, die Kopie ist also
dasselbe Objekt, und `/api/file/pe` liest ohnehin schon ungeschränkt
(`:12533`), sodass die statische Analyse unberührt bleibt.

**Suche** über eine neue LOGS-Quelle. `log_store.SOURCES` ist eine geschlossene
Menge mit einem harten Gate (`log_store.py:198`); dazu kommen:

- `drivers` — ein Ereignis pro Fund, pro Katalogtreffer, pro Ladevorgang, pro
  kd-Abfrage. `fields` trägt `sha256`, `name`, `signer`, `blocklist`,
  `finding`, `severity`, `posture`, `pid` — alles davon ist ohne weitere
  Registrierung als `feld=wert` suchbar, weil die Feldauflösung dynamisch ist.
- Zusätzlich lernt der Collector **Sysmon EID 6** (DriverLoad). Heute liest er
  nur `[3, 22]` (`log_store.py:699`), und die Standard-Sysmon-Ansicht holt
  `[1, 3, 8, 11, 12, 13, 14, 22]` (`app.py:2650`) — EID 6 wird also geschrieben
  und von keiner Ansicht und keiner Suche eingesammelt, obwohl er für diesen
  Tab das zentrale Verhaltensereignis ist.

Die Grenze wird ausgesprochen, statt sie zu verstecken: die LOGS-Quelle ist ein
Ringpuffer, Einträge altern aus. Dauerhaft ist der Record im `_ResultStore`, und
der ist per Schlüssel auffindbar, nicht per Volltext. Wer „für immer suchbar"
will, braucht einen Index — das ist bewusst **nicht** Teil dieses Designs
(siehe *Nicht-Ziele*).

### 10. Routen

| Methode | Route | Zweck |
|---|---|---|
| GET | `/api/posture` | Istzustand der Box: Secure Boot, HVCI, Blocklist, Test-Signing, Debug, MakeMePPL |
| GET | `/api/drivers` | Inventar, filterbar nach Quelle und BYOVD-Status |
| GET | `/api/drivers/<sha256>` | Dossier eines Records |
| POST | `/api/drivers/inventory` | Inventar neu aufbauen |
| POST | `/api/drivers/analyze` | Statische Analyse eines `.sys` (Pfad aus der Allowlist oder Upload) |
| GET | `/api/drivers/catalog` | Katalog- und Blocklist-Status (Quelle, Stand, Zähler) |
| POST | `/api/drivers/catalog/refresh` | Katalog neu einlesen (Host-Quelle, `network`-Flag) |
| POST | `/api/drivers/load` | Treiber laden (Workbench-Haltung, Snapshot-Bestätigung) |
| POST | `/api/drivers/unload` | Dienst stoppen und entfernen |
| GET | `/api/drivers/runs` | Ladevorgänge, inklusive offener und `bugcheck_suspected` |
| GET | `/api/drivers/runs/<id>` | Effekt-Diff eines Ladevorgangs |
| GET | `/api/kd/status` | Ist kd installierbar/installiert, Haltung ok, Symbole vorhanden |
| POST | `/api/kd/open` | Sitzung öffnen |
| POST | `/api/kd/command` | Ein Kommando aus der Allowlist |
| POST | `/api/kd/close` | Sitzung schließen |
| GET | `/api/ppl/status` | Treiber geladen, Signer, unterstützter Build |
| POST | `/api/ppl/scan` | Einen Scanner erhoben gegen eine PID laufen lassen |

Jede Route braucht genau eine Zeile in der README-API-Tabelle, das prüft
`tests/test_docs.py:22-28`. Die Cross-Site- und Maintenance-Gates
(`webui/app.py:181-211`) greifen automatisch.

### 11. MCP

Neue Werkzeuge im Stil von `mcp/server.py`, formatierter Text statt JSON,
Listen gekappt: `tdc_drivers_list`, `tdc_driver_report`, `tdc_driver_analyze`,
`tdc_posture`. Bewusst **kein** MCP-Werkzeug für `load`, `unload` und `kd` — ein
Agent soll keine Treiber in den Kernel laden und keinen Debugger fahren. Die
Menge der `@mcp.tool()`-Funktionen muss der README-Liste und der dort genannten
Anzahl entsprechen (`tests/test_docs.py:36-43`).

### 12. Bereitstellung

Vier Skripte, alle nach dem Hausmuster (Header mit Quelle und Lizenz,
`param`-Block mit `-Force`, `tdc-release.txt`-Marker, ARM64 aus der Registry,
Fehler bei optionalen Werkzeugen mit `exit 0`, nur unter `-Force` mit `exit 1`).
Sie werden vom Glob in Makefile, `make.ps1` und `deploy-utm.py` automatisch
mitgenommen; die Provisioner-Reihenfolge in `Vagrantfile` **und**
`Vagrantfile.utm` **und** `scripts/setup-macos-utm.sh` muss gepflegt werden —
die drei sind heute schon auseinander (dort fehlen `install-brave.ps1`,
`install-aether.ps1`, `install-process-dump.ps1`).

- **`install-debuggers.ps1`** — Debugging Tools for Windows aus dem SDK, still
  (`winsdksetup.exe /features OptionId.WindowsDesktopDebuggers /quiet`), beide
  Architekturen, `kd.exe` nativ passend zur OS-Architektur. Der Download
  während der Provisionierung ist in Ordnung: das Fake-Internet gilt pro
  Detonationssitzung, nicht für die Einrichtung — alle bestehenden Installer
  laden aus dem Netz.
- **`install-loldrivers.ps1`** — Katalog und Blocklist in
  `C:\tools\loldrivers`, mit Stand und Quelle im Marker. Für die Blocklist
  werden **beide** Microsoft-Artefakte unterstützt, weil es zwei verschiedene
  Parser sind: die veröffentlichte `.p7b` aus dem Download-Paket (bevorzugt,
  weil autoritativ und maschinenlesbar) und die in der Learn-Doku gerenderte
  XML-Fassung.
- **`install-makemeppl.ps1`** — erwartet ein auf einem Windows-Host gebautes und
  signiertes `MakeMePPL.sys`, `PplCtl.exe` **und das Test-Zertifikat
  `ppl_test.cer`** in `prebuilt/makemeppl/<arch>/`, passend zur
  OS-Architektur. Das Zertifikat ist nicht optional: ohne Vertrauensstellung in
  `LocalMachine\Root` und `TrustedPublisher` schlägt `sc start` mit einem
  Signaturfehler fehl, ganz unabhängig von `testsigning`. Der Installer
  importiert es in beide Stores und baut nichts in der VM (VS2022 plus WDK ist
  keine Provisioner-Last). Fehlt das Artefakt für die laufende Architektur,
  endet er mit `exit 0` und der Meldung, welche drei Dateien unter welchem Pfad
  erwartet werden — nicht mit „nicht unterstützt". Der Bau selbst bleibt beim
  Upstream-Projekt und seinen eigenen Skripten (`Build.ps1`, `New-TestCert.ps1`,
  `Sign-Driver.ps1`); TDC bekommt dafür **kein** Build-Skript, weil es einen
  Windows-Host mit WDK braucht und auf der Entwicklungsmaschine nicht laufen
  könnte.
- **`set-workbench-mode.ps1`** — `-On`/`-Off`/`-Status`. Setzt `bcdedit /debug`,
  `dbgsettings local`, Test-Signing und die Blocklist-Einstellung, sagt vorher,
  was es tut, und verlangt einen Reboot. Es prüft Secure Boot und verweigert,
  statt die Box in einen halben Zustand zu bringen.

**Host-Seite.** Drei Artefakte müssen auf dem Host entstehen, und dafür gilt das
**committete** Muster von `scripts/fetch-geoip.py` plus `make geoip`
(`Makefile:529`), nicht das gitignorierte `prebuilt/`:

- **`scripts/fetch-symbols.py` plus `make symbols`** — liest PDB-GUID und Age
  aus dem `ntoskrnl.exe` der Box (nicht aus einer Vermutung), holt
  `ntoskrnl.pdb` von `msdl.microsoft.com` und legt einen Symbol-Store an. Es
  gibt auf macOS kein `symchk`, deshalb die Handarbeit. Bewegt ein
  Windows-Update den Kernel, **passt der Store nicht mehr** — dann meldet
  `/api/kd/status` `symbols: stale` mit der erwarteten und der vorhandenen
  Signatur, und die Callback-Fragen aus Abschnitt 7 werden als nicht verfügbar
  ausgewiesen. Kein Fehler, kein leeres Ergebnis: ein benannter Zustand mit dem
  Hinweis, `make symbols` erneut zu laufen.
- **`scripts/fetch-loldrivers.py` plus `make loldrivers`** — Katalog und
  Blocklist-Artefakt auf den Host holen, damit die Box sie nicht selbst holen
  muss.
- **`prebuilt/makemeppl`** bleibt gitignoriert wie `prebuilt/` heute: dort
  liegen fremde Binaries und ein Testzertifikat, die nichts im Repo zu suchen
  haben.

- **`make workbench-prep`** (und das Gegenstück in `make.ps1`) — das Host-Ziel
  aus Abschnitt 2: VM stoppen, auf Hyper-V `Set-VMFirmware -EnableSecureBoot
  Off`, VM starten, und ausgeben, was danach *in* der VM zu tun ist.

### 13. Doku

README: ein Abschnitt `## Drivers` mit der Tab-Zeile in `### Web UI Tabs`, die
API-Zeilen, die ARM64-Tabelle um vier Zeilen erweitert (Treiber-Inventar und
statische Analyse: nativ auf beiden, weil Daten; kd: nativ auf beiden, Vorbehalt
bis die Prüfung aus Abschnitt 7 durch ist; Treiber-Laden: architekturneutral,
begrenzt durch das Material; LiveKD und das MakeMePPL-Artefakt: siehe
*Architektur ist ein Parameter*), ein Screenshot (jedes PNG in `static/` muss
referenziert sein und umgekehrt, `tests/test_docs.py:46-51`), und ein
unmissverständlicher Abschnitt über die Workbench-Haltung mit dem
Snapshot-Schritt und der Quittung an `/api/submit`. Dazu `docs/drivers.md` und
`docs/api-drivers.md` nach dem Muster von `docs/rizin.md`.

### 14. Tests

Pure Logik ohne Windows und ohne Flask, so wie `syscall_*` und `net_*`:

- `driver_policy.py`: `.p7b`-Hülle und CI-Policy-Blob gegen Fixtures; Deny-Regel
  pro Typ; eine Policy ohne Deny-Regeln; eine abgeschnittene Datei.
- `driver_catalog.py`: Hash-Match in allen drei Längen, Signer-Match über TBS,
  `unknown` als eigener Zustand, ein Eintrag ohne bekannte Samples.
- `driver_static.py`: je Fund-Typ ein Fixture; `METHOD_NEITHER`-Dekodierung;
  ein KMDF-Treiber ohne eigene Dispatch-Tabelle; ein `.sys`, das keines ist.
- `driver_effects.py`: Diff aus zwei synthetischen Zustandsaufnahmen; ein
  Ladevorgang, der nie zurückkam.
- `kd_session.py`: die Allowlist gegen eine Angriffsliste (Schreibkommandos,
  `.shell`, `!!`, `.load` fremder Erweiterungen, Kommandoketten mit `;`,
  Unicode-Varianten) — nach dem Vorbild der Rizin-Allowlist-Tests; Timeout und
  Antwortdeckel mit einem Fake-kd, wie `tests/fake_rizin.py`.
- Skript-Tests: die bestehenden Zusicherungen in
  `tests/test_tool_update_scripts.py` gelten für alle neuen Skripte
  automatisch; `set-workbench-mode.ps1` braucht einen eigenen Test, dass es
  ohne `-On` nichts verändert.
- Doku-Tests: Routen, MCP-Zähler, Tab-Listen, Screenshots.

## Nicht-Ziele

- **Kein Exploit-Baukasten.** Die Werkbank sagt, welche Primitive ein Treiber
  anbietet und was beim Laden passiert. Sie schreibt keine Exploits, baut keine
  IOCTL-Ketten und bietet kein „nutze diesen Treiber, um X zu tun".
- **Kein Kernel-Schreiben.** Weder über kd (Allowlist) noch über einen eigenen
  Treiber. MakeMePPL schreibt ein Byte, und das ist fremder, installierter Code.
- **Kein Fork von MakeMePPL.** Keine eigenen Offset-Tabellen, keine eigenen
  Leseprimitive im Kernel.
- **Kein Volltextindex.** Funde sind über die LOGS-Quelle suchbar, solange sie
  im Ringpuffer stehen, und danach über ihren Record auffindbar. SQLite plus FTS
  wäre die erste Datenbank im Projekt und bleibt einem eigenen Design.
- **Keine Remote-kd-Sitzung** vom Host aus (serielle Pipe oder KDNET). Lokal
  reicht für die gestellten Fragen und verlangt keine Host-Komponente.
- **Keine Minifilter- oder Callback-Manipulation.** Nur lesen.
- **Kein Blocklist-Management.** TDC zeigt, was die Blocklist sagt, und ändert
  sie nur über den expliziten Haltungswechsel.

## Anti-Ziele (Misserfolg, auch wenn es technisch läuft)

- **Die Box detoniert still in der Workbench-Haltung.** Wenn ein Sample mit
  `KdDebuggerEnabled=TRUE` und Test-Signing durchläuft und das Ergebnis aussieht
  wie ein normales, ist das Werkzeug schädlich geworden: es produziert
  Befunde, denen niemand ansehen kann, dass sie unter Beobachtung entstanden
  sind.
- **`unknown` liest sich wie „sauber".** Ein Treiber, der nicht im Katalog
  steht, ist nicht harmlos. Wenn die UI das verwischt, ist der BYOVD-Teil
  schlimmer als keiner.
- **Ein Fund ohne Adresse.** Ein Treiberfund, bei dem man nicht hinspringen
  kann, ist eine Behauptung. Dann lieber keinen Fund.
- **Der Verdict eines Samples wird von einer Analystenhandlung verurteilt.**
  Lädt der Benutzer selbst einen Treiber, darf das kein Sample belasten.
- **Die kd-Sitzung verspricht Tiefe, die lokal nicht existiert.** Wer `k` oder
  Breakpoints in der UI angeboten bekommt und ein leeres Ergebnis erhält,
  misstraut danach dem ganzen Tab.
- **Ein vierter Fund-Begriff.** Noch ein Vokabular neben `findings`, `flags` und
  `deviations` macht die Werkbank unlesbar.

## Messungen vom ersten echten Lauf (2026-12-02, UTM-Box auf Apple Silicon)

Nachgetragen, nachdem Plan A auf der laufenden TDC (`192.168.64.4`) gegen echte
Daten lief. Beides korrigiert Annahmen dieses Dokuments.

**1. Secure Boot ist auf der UTM-Box AN.** Dieses Design behauptet unten in den
Rahmenbedingungen, auf der QEMU/UTM-Seite sei Secure Boot erledigt, weil
`Vagrantfile.utm` und `build-box-macos.sh` die Nicht-`secboot`-Firmware laden.
Das gilt nur für eine **von TDC gebaute** Box. Die real benutzte VM ist über
UTMs GUI entstanden und bootet `edk2-aarch64-secure-code.fd`; die Posture
meldet `UEFISecureBootEnabled = 1`. Folge: `bcdedit /debug on` (Plan D) und
Test-Signing (Plan E) werden auf dieser Box **verweigert**, und
`set-workbench-mode.ps1` aus Plan C tut genau richtig, wenn es abbricht. Wer
die Werkbank-Haltung will, muss die Box neu bauen oder ihre Firmware tauschen —
das gehört in Plan C, Abschnitt *Haltung*, als eigener Schritt.

Nebenbei bestätigt: Ruling 16 war richtig. Die Box antwortet deutsch („Das
System kann den angegebenen Pfad nicht finden"); ein `bcdedit`-Parser auf „on"
hätte „Ja" als *aus* gelesen.

**2. Der Inventarlauf hat keine Gesamt-Frist, und das sperrt den Tab.** Erste
Messung auf 325 Treiberdateien, 171 geladenen Modulen und 313 Kernel-Diensten:
die drei Quellen enumerieren sauber und schnell, danach bleibt der Lauf über
**zehn Minuten** in `state: running` mit `signatures: null`. Die Anfrage gibt
nach `DRIVER_INVENTORY_TIMEOUT = 240` korrekt mit 504 auf und der Thread darf
weiterarbeiten — aber der **Thread selbst hat kein Deadline**, nur der
PowerShell-Batch (`DRIVER_VERIFY_TIMEOUT = 180`). Solange er läuft, hält er
`_driver_inventory_running`, und **jedes weitere POST bekommt 409**: der Tab ist
unbenutzbar, ohne dass etwas als Fehler erscheint.

Das ist kein zu kleiner Timeout, das ist eine fehlende Grenze. Die
Beobachtbarkeit, die die Fix-Welle eingebaut hat, hat genau das sichtbar
gemacht — `run.sources` zeigte die drei Quellen fertig, `run.signatures` zeigte
die Phase, in der es steht. Zu klären, bevor Plan C etwas dazulegt:

- Woran der Thread hängt — der Batch über ~500 Pfade, oder das dreifache Lesen
  jeder Datei (Zustand, Digests, TBS; Ruling 13 und ein vertagter Minor aus
  Task 3 nennen es).
- Eine harte Gesamt-Frist für den Thread, nach der er aufgibt, seinen Zustand
  als `failed` publiziert und das Schloss freigibt.
- Ob der Batch stückeln muss, statt ~500 Pfade in einem Aufruf zu prüfen.

**3. Das Haltungs-Banner schlägt falschen Alarm.** Auf der echten Box steht es
rot und behauptet „A sample detonated now behaves differently" — bei *Secure
Boot on, HVCI off, Blocklist on, Test signing off, Kernel debugging off,
MakeMePPL not loaded*. Nichts daran ändert, was ein Sample sieht. Ursache:
`driverPostureStance` (`webui/static/js/app.js:33008-33012`) liefert
`workbench`, sobald **ein** Schalter diesen Zustand hat, und HVCI-aus ist auf
dieser VM der Normalzustand — Abschnitt 2 dieses Designs führt HVCI-aus selbst
als *Voraussetzung zum Laden eines Treibers*, nicht als etwas, das
Sample-Verhalten verändert.

Die fehlende Unterscheidung, und sie gehört in Plan C:

- Schalter, die ändern, **was ein Sample sieht**: Test-Signing an
  (Wasserzeichen, veränderte CI-Posture) und Kernel-Debugging an
  (`KdDebuggerEnabled` ist für jeden Prozess lesbar). Nur hier trägt der Satz
  „behaves differently".
- Schalter, die Werkbank-Arbeit bloß **erlauben**: HVCI aus, Secure Boot aus,
  Blocklist aus, MakeMePPL geladen. Das ist „diese Box *kann* Werkbank", nicht
  „Samples verhalten sich anders".

Ein Banner, das auf einer Box in ihrem Normalzustand rot ist, erzieht zum
Weghören — und damit fällt genau das Anti-Ziel, für das es existiert: dass
niemand still in der Werkbank-Haltung detoniert.

**4. Der erste echte Treffer, und er kommt aus dem Publisher-Abgleich.** Nach
einem Neustart des Web-UI-Dienstes lagen **385 Records** persistiert — der
hängende Lauf hatte also gespeichert, bevor er stehenblieb, und
`signer read: 381 von 385` zeigt, dass der PowerShell-Batch durchlief. Die
Verteilung: 384 `unknown`, **1 `blocked`**, 0 Katalogtreffer; Quellen 171
`loaded` und 214 `disk` (aus 325 Dateien, 171 Modulen und 313 Diensten, über
SHA-256 zusammengeführt); Arten 218 wdm, 125 kmdf, 30 minifilter, 12 unknown.

Der Treffer:

```
mimidrv.sys  blocked  rule=ID_SIGNER_MIMIKATZ_KERNEL_SHA2
             basis=['signer_publisher']  severity=low
```

Das ist mimikatz' Kernel-Treiber, blockiert durch eine **Signer-Regel, die über
den Publisher-Vergleich getroffen hat** — eine der 20 von 198 verengten Regeln,
die vergleichbar wurden. Vor dieser Arbeit hätte die Zeile `unknown` gelesen.
`basis: ['signer_publisher']` beweist, dass es der Publisher war und kein Hash;
`severity: low` ist richtig, weil die Policy den Treiber wirklich abweist.

Dass 384 Zeilen `unknown` sind und **nicht** „clean", ist die ehrliche Antwort
für eine Box, auf der kein LOLDriver aus dem Katalog liegt.

**Was die Diagnose des Hängers noch braucht:** die Records waren gespeichert und
die Signaturen gelesen, trotzdem erreichte der Lauf nie `done`. Der Hänger liegt
also *nach* dem Speichern — der LOGS-Spiegel pro Record, `_record_scan`, das
Publizieren des Endzustands, oder ein Rest an Dateien, der noch lief. Nicht
weiter eingegrenzt.

## Rahmenbedingungen

| Gegeben | Folge |
|---|---|
| Zielplattformen Hyper-V **x64** und QEMU/UTM **ARM64** | Kein Teil wird auf x64 festgeschrieben, der es nicht sein muss — siehe *Architektur ist ein Parameter*. Inventar, Katalog, Blocklist, statische Analyse, Rizin-Funde und der Effekt-Diff sind architekturneutral; nativ gebunden sind nur `kd.exe`, LiveKD (x64, Upstream-Grenze) und das MakeMePPL-Artefakt (Vertrag pro Architektur) |
| `kd -kl` läuft nicht unter WOW64 | Auf ARM64 muss das **native** `arm64\kd.exe` laufen — die einzige Ausnahme von TDCs „x64 unter Emulation"-Regel |
| Secure Boot verhindert `bcdedit /debug on` | Die Workbench-Haltung setzt Secure Boot aus voraus. Hyper-V Gen2 hat es per Default an, `Vagrantfile` setzt es nirgends — das muss dokumentiert und geprüft werden |
| Die Box hat kein echtes Internet (Fake-Internet) | Katalog, Blocklist-XML und Symbole kommen über den Host, wie `prebuilt/` bei Aether |
| Nur eine lokale kd-Sitzung pro Maschine | Das Sitzungsmodell hat `max_sessions=1`, nicht 3 wie bei Rizin |
| Python 3.12, Flask, kein Build-Step, Vanilla JS | Neue Module in `webui/`, Routen in `app.py`, UI in `app.js` und `index.html`, Asset-`?v=` bumpen |
| `webui/app.py` hat 16757 Zeilen, `app.js` 32170 | Logik in `driver_*.py` und `kd_session.py`, in `app.py` nur Routen und Win32-Glue, nach dem Muster von `net_*` und `syscall_*` |
| Win32 ausschließlich per ctypes | Kein Fremdbinary für Modul-, Objekt- oder Prozessabfragen |
| `log_store.SOURCES` ist geschlossen | Die Quelle `drivers` wird dort eingetragen, mit Cap |
| MakeMePPL ist GPL-3.0 | Installiert, nie einkopiert |
| MakeMePPL kennt Offsets nur bis Build 26200 | Unbekannte Builds liefern `STATUS_NOT_SUPPORTED`; die UI zeigt das als eigenen Zustand, nicht als Fehler |

## Ansätze

### Die dynamische Hälfte

**A — Beobachtbarer Effekt aus User-Mode.** Laden, und nur mit dem beobachten,
was User-Mode sieht: Modulliste, Objektverzeichnis, Dienste, Sysmon, ETW,
Syscall-Diff, PPL-Bytes. Kein zusätzlicher Kernel-Code, kein veränderter
Boot-Zustand. Preis: Kernel-Callbacks und IRP-Tabellen bleiben unsichtbar; man
sieht, *dass* sich etwas geändert hat, nicht die interne Registrierung.

**B — A plus lokale kd-Sitzung *(gewählt)*.** Zusätzlich ein Kernel-Debugger in
der Box, nach dem Rizin-Vorbild gekapselt. Liefert Dispatch-Tabellen,
Callback-Arrays und den Schutzzustand aus Kernel-Sicht, also genau die Fragen,
die bei einem EDR zählen. Preis: die Box bootet mit Debugging, das ist ein
anderer, für Samples sichtbarer Zustand; es ist ein zweites großes Subsystem;
und Symbole müssen vorab in die Box.

**C — Eigener Kernel-Helfer, Fork von MakeMePPL *(verworfen)*.** Der Treiber
liefert selbst, was User-Mode nicht sieht. Verworfen wegen Offset-Pflege pro
Windows-Build (MakeMePPL gibt bei unbekannten Builds bewusst
`STATUS_NOT_SUPPORTED` zurück), GPL-3.0 im Repo, und weil ein Fehler in den
Kernel schreibt statt ihn zu lesen. Der Erkenntnisgewinn steht nicht im
Verhältnis zur Wartung.

### Woher die BYOVD-Logik kommt

**A — BYOVDFinder installieren und die Textausgabe parsen.** Billig und
upstream-nah. Verworfen: die Ausgabe ist für Menschen, nicht für eine View; die
Skripte brauchen Internet im Gast; und die Suche könnte nichts greifen.

**B — In Python nachbauen *(gewählt)*.** `driver_catalog.py` und
`driver_policy.py` als reine Logik, in CI auf macOS testbar, mit echten
Datensätzen für die UI und die Suche. Entspricht dem Muster der letzten vier
Features. Preis: die `.p7b`- und CI-Policy-Dekodierung muss selbst geschrieben
werden.

### Wie PPL erteilt wird

**A — Namensfilter.** `filter add --name` schützt jeden neuen passenden Prozess.
Verworfen: die Erteilung passiert erst rund 100 ms nach Prozesserzeugung durch
einen Treiber-Thread und verliert das Rennen gegen das erste `OpenProcess` des
Werkzeugs.

**B — `CREATE_SUSPENDED`, setzen, prüfen, fortsetzen *(gewählt)*.**
Deterministisch, ohne Mitwirkung des Werkzeugs, im ctypes-Stil des Projekts.

**C — On-Connect-Broker.** Verworfen: keines der Werkzeuge kennt die Pipe
`PplGrant`.

### Vom Nutzer entschieden

- Alle vier Stücke in **einem** Design, PPL eingeschlossen.
- Die dynamische Hälfte nach **Weg B**: beobachtbarer Effekt **plus**
  kd-Sitzung.
- Treiber sollen **geladen und analysiert** werden können, nicht nur statisch
  untersucht.
- Funde werden **persistiert und zusätzlich in die Suche gespiegelt** (nicht nur
  Ringpuffer, nicht gleich ein Volltextindex).
- Eine **eigene View**, in der alle Ergebnisse auffindbar sind.
- Zweck der Werkbank: **BYOVD, EDRs und PPL-Prozesse untersuchen** — und
  erfahren, was ein solcher Prozess tut.
- **`/api/submit` verlangt in der Workbench-Haltung eine Quittung** (`409` ohne
  sie), statt nur zu markieren oder hart zu blockieren.
- **Es gibt derzeit keinen Windows-x64-Host zum Bauen** des
  MakeMePPL-Artefakts. Der PPL-Teil wird gegen den Artefakt-Vertrag gebaut und
  bleibt im Zustand „kein Artefakt", sichtbar begründet.
- **Soweit möglich architekturoffen**, ausdrücklich auch für ARM: kein Teil wird
  auf x64 festgeschrieben, der es nicht sein muss; der Artefakt-Vertrag bekommt
  eine Architektur-Dimension; fehlende Dinge werden als fehlende Dateien
  benannt, nicht als nicht unterstützte Architektur (siehe *Architektur ist ein
  Parameter*).

## Gestaltung

Der Tab folgt der Sprache von `SYSCALLS`: links eine Fläche, rechts ein Detail,
unten faltbare Listen, Farben aus den Theme-Variablen, kein eigenes CSS außer
den Statusfarben in **beiden** Stylesheets (`tests/test_tool_updates_ui.py`
verlangt das für Statusbadges, und das Muster gilt hier genauso).

Der BYOVD-Status bekommt drei Farben und ein Wort, nie ein Symbol allein:
`blockiert` (neutral, das ist der gute Fall), `erlaubt` (warnend, das ist der
BYOVD-Fall), `unbekannt` (gedämpft, ausdrücklich nicht grün).

Das Haltungsbanner ist die einzige Stelle im Tab, die rot werden darf, und sie
wird es, wenn die Box in der Workbench-Haltung steht.

Die Treiberliste dämpft beim Filtern, statt Zeilen zu entfernen, damit Positionen
über die Zeit stabil bleiben — dieselbe Entscheidung wie bei der Syscall-Karte.

## Dem Builder überlassen

- Die konkrete Dekodierung des CI-Policy-Blobs in `driver_policy.py` (Format,
  Reihenfolge, Felder) — solange die Deny-Regeltypen aus Abschnitt 3 abgedeckt
  und die Fixtures aussagekräftig sind.
- Die Erkennungsmuster für `DriverEntry` und die Dispatch-Zuweisung: über
  Rizin-Funktionen und Xrefs oder über ein Muster auf den Bytes. Das Ergebnis
  ist vorgegeben, der Weg nicht.
- Rahmung und Prompt-Erkennung der kd-Antworten, Timeout-Werte pro
  Kommandoklasse, Reaper-Intervall.
- Aufteilung der Module: ob `driver_static.py` und `driver_effects.py` getrennt
  bleiben oder zusammenfallen.
- Ob die Verhaltenshälfte des Prozess-Dossiers die bestehenden Sysmon-Routen
  aufruft oder eine eigene Aggregatroute bekommt.
- Die genaue Zusammensetzung des `fields`-Dicts der LOGS-Quelle, solange die in
  Abschnitt 9 genannten Felder vorkommen.
- Reihenfolge der Umsetzung, solange Inventar und statische Analyse vor dem
  Laden und vor kd kommen: das ist der Teil, der auf der
  Entwicklungsmaschine testbar ist.

## Entscheidungen des Assistenten (zur Prüfung)

- **Statische Treiberfunde werden `flags`, nicht `findings`.** Grund: sie sind
  statische PE-Eigenschaften und erben so Form, Severity und „why"-Beleg von
  `/api/file/pe`. Dynamische Befunde eines Ladevorgangs werden dagegen
  `MemoryFinding`s, weil sie in den einen Verdict müssen.
- **Treiberfunde einer Analystenhandlung werden gespeichert, aber nicht
  gewertet.** Nur ein Ladevorgang, den ein detoniertes Sample verursacht hat,
  zählt für dessen Verdict.
- **`unknown` ist ein eigener Zustand** und wird nie grün dargestellt.
- **Keine MCP-Werkzeuge für `load`, `unload` und `kd`.** Ein Agent lädt keine
  Treiber und fährt keinen Kernel-Debugger.
- **Die Web-UI wird nie selbst PPL.** Die Innenansicht läuft über erhobene
  Hilfsprozesse hinter dem bestehenden `ProcessReader`-Vertrag.
- **Lokales kd statt Remote-kd.** Keine Host-Komponente, dafür kein `k`, kein
  `r`, keine Breakpoints — und die UI sagt das, statt es anzubieten.
- **LiveKD ist eine Zugabe für x64**, nicht die Grundlage; die Grundlage ist
  `kd -kl`, weil es auf beiden Architekturen läuft.
- **Der Symbol-Store kommt über den Host**, ohne Server-Fallback in der Box.
- **Ein Treiber-Record wird über SHA-256 identifiziert**, nicht über den Pfad,
  damit dieselbe Datei an zwei Orten ein Objekt bleibt.
- **`set-workbench-mode.ps1` verweigert bei aktivem Secure Boot**, statt die Box
  halb umzustellen.

Aus dem Builder-Check nachgetragen, ebenfalls meine Entscheidungen:

- **Die Haltung hängt an den Befunden dieses Tabs und an der Submission, nicht
  an jedem Befund des Projekts.** Eine projektweite Migration ist ein eigenes
  Design.
- **„Sichtbar, zählt nicht" läuft über den Suppression-Eimer** mit dem neuen
  Grund `analyst_action`, nicht über `weight=0`.
- **Zuordnung nur mit positivem Beleg**; `unattributed` ist ein eigener
  Zustand, und „nicht von uns, also vom Sample" ist verboten.
- **`byovd_driver_dropped`** kommt als neue Evidence-Art dazu, damit ein
  gedroppter Katalogtreffer auch ohne Ladevorgang zählt.
- **`_normalize_scan` liefert `analyzed`**, nie `detected`.
- **Rizin öffnet eine Kopie im erlaubten Upload-Verzeichnis**, die
  Pfad-Schranke `_readable_roots()` bleibt unangetastet.
- **Symbole und Katalog folgen dem `fetch-geoip.py`-Muster** (committet, mit
  `make`-Ziel), nicht dem gitignorierten `prebuilt/`; ein veralteter
  Symbol-Store ist ein benannter Zustand, kein Fehler.
- **Das Test-Zertifikat gehört zum MakeMePPL-Artefakt** und wird vom Installer
  in beide Stores importiert; TDC bekommt kein eigenes Build-Skript dafür.
- **`kd -kl` auf ARM64 ist eine ungeprüfte Annahme** und wird zur ersten
  Aufgabe des Plans, mit dokumentiertem Rückfallweg.
