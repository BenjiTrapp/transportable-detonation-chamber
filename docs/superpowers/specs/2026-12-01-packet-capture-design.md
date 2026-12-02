# Paketmitschnitt (der rote Knopf) – Design

## Wunsch

Im NETWORK-Tab soll ein **großer roter Record-Knopf** stehen, der den **ganzen
Adapter einmal** mitschneidet. Fällt eine Detonation in dieses Fenster, soll sie
**zusätzlich als eigene pcap-Datei** herauskommen, und ihr Zeitfenster im Bericht
der ganzen Aufnahme **markiert** sein. Der Knopf darf auch während einer
isolierten Detonation laufen, um IOCs zu sammeln.

## Warum, und was heute fehlt

**Die Kammer schneidet heute nichts mit.** Die `capture.pcap` einer isolierten
Session ist *erzeugt*, nicht aufgenommen: `net_pcap.CaptureWriter` baut aus dem,
was die Fake-Server geantwortet haben, die Pakete, die so ein Gespräch gehabt
hätte. Das steht als Absicht im Modulkopf — „Nothing behind that function has to
know that the answers came from us, which is the point" — und es ist richtig für
den abgeschotteten Modus. Ein Sniffer existiert nicht: kein Npcap, kein
WinDivert, nichts im Projekt.

Damit bleibt die zweite Betriebsart des Fake-Internet-Designs unerfüllt. Dessen
Zielzeile sagt:

> „Zwei Betriebsarten, **pro Detonation wählbar**: abgeschottet (TDC beantwortet
> alles selbst) und online (die VM redet echt, **TDC schneidet mit**)."

Gebaut ist die erste. `online` „changes nothing: the VM talks to the real
internet, no session starts" — ein Sample, das echt nach draußen telefoniert,
hinterlässt nur Sysmon-Metadaten.

**Und auch im abgeschotteten Modus gibt es echte Lücken**, die die Session in
ihrem eigenen Bericht benennt. Aus dem Lauf vom 30.11.2026
(`0f1d041755844fa28297e5f9adccb807`), Abschnitt *gaps*, wörtlich:

> „UDP is seen only where something listens: a datagram to a port of the fake
> internet that is not bound, or to an outside address the isolation blocks, is
> dropped by Windows before any server here receives it, **so it is not in the
> capture and not counted here**."

> „UDP to the ports other than DNS is received on a socket bound to every
> address, and Windows does not tell it which address a datagram was sent to: in
> the capture every such datagram has the shared address as its destination,
> **which is not the address the sample sent it to**."

Dazu die geblockten Versuche: sie stehen heute nicht als Pakete im Bericht,
sondern werden aus zwei Nebenquellen rekonstruiert — den SYN-SENT-Zeilen der
TCP-Tabelle und dem Audit der Windows Filtering Platform. Im selben Lauf:
**947 Audit-Ereignisse gelesen, 6 als Versuche behalten, 900 lokale
Multicast/Broadcast beiseitegelegt.**

Ein Mitschnitt am Adapter schließt genau diese drei Lücken, und das ist der
IOC-Gewinn, um den es geht:

| Lücke heute | Was der Mitschnitt liefert |
|---|---|
| Verworfene UDP-Datagramme sind in keinem Capture | pktmon erfasst an der NIC, vor dem Filter: das Datagramm ist da, mit Nutzlast |
| Bei UDP außer DNS steht die geteilte Adresse im Capture, nicht die echte | Die **echte Zieladresse** steht im IP-Header jedes Datagramms |
| Geblockte TCP-Versuche kommen aus TCP-Tabelle und Audit, gesampelt | Die **echten SYN-Pakete** mit Headern, Zeiten und Wiederholungen |

> **Nachtrag (Aufgabe 8, auf der VM nachgemessen).** Diese drei Zeilen gelten für
> eine **online**-Detonation, deren Verkehr die Maschine verlässt. Für eine
> *isolierte* Session gelten sie nicht: deren Server liegen auf eigenen Adressen
> dieser Maschine, der Verkehr läuft im Stack zurück und erreicht die Netzkarte
> nie. Zweimal gemessen (Messung 3 und 4): von 44 bzw. 24 Gesprächen der
> erzeugten `capture.pcap` standen **zwei Pakete** (ein SYN und seine
> Wiederholung) bzw. **keines** im Adapter-Mitschnitt, und die markierten
> UDP-Datagramme standen in keinem der beiden darin. `--comp all` ändert das
> nicht.

## Ziele

1. **Ein roter Knopf im NETWORK-Tab**, der eine Aufnahme des Adapters startet und
   stoppt, und der im Blick behält, dass eine läuft.
2. **Eine Aufnahme, alle Netzkarten**: `--comp nics` nimmt jede auf und wählt keine.
   Auf dieser VM ist das Interface 7, dasselbe, auf dem das Fake Internet seine Adressen
   anlegt — aber das ist eine Eigenschaft der Maschine, keine Wahl der Aufnahme. Siehe
   die zurückgezogene Entscheidung 3.
3. **Die Detonation als eigene Datei**: fiel eine in das Fenster, entsteht beim
   Stoppen eine zweite Datei, die nur deren Zeitraum enthält — ein klassisches
   pcap, weil ein Schnitt eines Adapters einen Link-Typ hat und jeder Leser pcap
   nimmt. Die Aufnahme selbst bleibt pcapng, denn das schreibt `etl2pcap`.
4. **Das Fenster im Bericht markiert**: der Bericht der ganzen Aufnahme sagt,
   welcher Abschnitt die Detonation war.
5. **Beide Dateien gehen durch dieselbe Analyse** wie ein Import — kein zweiter
   Weg in dreizehn Modulen.
6. ~~**Während einer isolierten Session erlaubt**, und dann ausdrücklich als
   Gegenprobe: zum ersten Mal lässt sich prüfen, ob das Erzeugte dem Draht
   entspricht.~~ **Zurückgezogen am 02.12.2026, Messung 3 und 4.** Erlaubt
   bleibt es (der Knopf läuft neben einer Session und nimmt auf), die Gegenprobe
   ist es nicht: der Verkehr einer isolierten Session erreicht die Netzkarte
   nicht, mit `--comp nics` so wenig wie mit `--comp all`. Was der Mitschnitt
   neben einer isolierten Session hält, ist der Draht, auf dem die Session nicht
   redet.
7. **Nichts wird installiert.** `pktmon` liegt in Windows.

## Nicht-Ziele

- **Kein Treiber auf einer Malware-Maschine.** Npcap oder WinPcap werden nicht
  installiert. Begründung ist dieselbe wie bei NTSleuths Checksummenprüfung: was
  dort läuft, läuft neben Malware.
- **Kein Mitschnitt vom Host aus.** QEMUs `filter-dump` wäre manipulationssicher,
  verlangt aber eine Änderung der VM-Definition und einen Neustart, gilt nur für
  den UTM-Weg und ist per Knopf nicht steuerbar. Siehe *Ansätze*, Weg C.
- **Kein Ersatz für `CaptureWriter`.** Die erzeugte `capture.pcap` einer
  isolierten Session bleibt, wie sie ist. Der Mitschnitt tritt daneben.
- **Kein Entschlüsseln.** Was über den Draht geht, geht verschlüsselt über den
  Draht. Im abgeschotteten Modus liegt der Klartext weiterhin nur dort, wo TDCs
  eigene CA ihn hat.
- **Keine zweite gleichzeitige Erfassung.** `pktmon` erlaubt eine.

## Anti-Ziele

Dinge, die das Vorhaben zum Fehlschlag machen, auch wenn es technisch läuft:

- **Eine Aufnahme, die nicht sagt, dass sie Lücken hat.** Ein Mitschnitt, dem
  Pakete fehlen (Puffer übergelaufen, Datei am Limit, pktmon vom Sample
  gestoppt), und der sich wie ein vollständiger liest. Das ist dieselbe Regel,
  unter der die Session ihr `incomplete` führt.
- **Eine zweite Datei, die mehr oder weniger enthält als das Fenster, das sie
  behauptet.** Ein Paket außerhalb des Zeitraums in der Detonationsdatei ist eine
  falsche Aussage über die Detonation.
- **Ein Knopf, der die VM lahmlegt.** Eine unbegrenzte Aufnahme auf einer
  Maschine, deren Dienste dauernd reden, füllt `C:\dumps`.
- **Ein Mitschnitt, der heimlich weiterläuft.** Wer die Seite schließt, muss
  darauf vertrauen können, dass der Zustand sichtbar bleibt und das Aufräumen
  greift, wie es die Session schon tut.

## Rahmenbedingungen

- **Python 3.9-kompatibel** (Testvenv 3.9.6, Gast 3.12). Kein `match`, kein
  `X | Y`, kein `dict | dict`.
- **`pktmon` ist die einzige Quelle.** Gemessen auf der VM:
  `C:\WINDOWS\system32\PktMon.exe` ist da, `etl2pcap` kann nach **pcapng**,
  `dumpcap`/`tshark`/Npcap sind **nicht** da. `pktmon status` meldet eine einzige
  Sitzung („Paketmonitor wird nicht ausgeführt"), es gibt ein `start` und ein
  `stop` — also **eine Erfassung gleichzeitig**.
- **Die Kommandozeile, wie sie die VM ausgibt:**
  `pktmon start --capture [--comp {all|nics|id…}] [--type {all|flow|drop}]
  [--pkt-size <bytes>] [--flags <mask>] [--file-name <name>] [--file-size <size>]
  [--log-mode <mode>]`. `--pkt-size 0` protokolliert das ganze Paket
  (Standard 128 Byte), `--comp nics` beschränkt auf die Netzkarten.
- **Systemaufrufe gehen über `net_system.SystemOps`**, die Naht, die schon
  `add_address`, `add_firewall_rule`, `install_ca`, `syn_sent` und
  `default_routes` kapselt, mit `FakeSystemOps` für die Tests und
  `WindowsSystemOps` für die Maschine.
- **Die Analyse liest pcapng schon.** `net_flows` hat seinen **eigenen**
  Blockleser (`_ng_records`, „yield `(ts, frame, linktype)` per packet block"),
  geschrieben, weil dpkts Leser den Link-Typ falsch liest. `dpkt` kann pcap und
  pcapng schreiben.
- **Artefakte liegen unter `C:\dumps\network`** (`net_runner.ARTIFACT_ROOT`), und
  es werden `NETWORK_KEEP = 20` Ordner behalten, „newest first; a capture can be
  large".
- **Eine Einreichung hat ein `submitted_at`**, also einen klaren Fensteranfang.
- **Die Import-Route existiert**: `POST /api/network/import` nimmt `file`, `mode`
  (`online`/`isolated`), `process`, `sha256`, bis 256 MB, und legt den Bericht ab.

## Ansätze

### Weg A — eine Aufnahme, danach geschnitten *(gewählt)*

Der Knopf startet **eine** pktmon-Erfassung auf den Netzkarten, ganze Pakete, in
eine `.etl` mit Größenlimit. Beim Stoppen wird sie mit `pktmon etl2pcap` zu
`adapter.pcapng` gewandelt. Fiel eine Detonation in das Fenster, wird ihr
Zeitraum mit `net_flows`' eigenem Leser gelesen und mit `dpkt` als
`detonation-<sha256>.pcapng` geschrieben. Beide gehen durch dieselbe Analyse wie
ein Import; der Bericht der ganzen Aufnahme trägt das Fenster.

- **Dafür:** erfüllt „einmal der ganze Adapter plus die Detonation als eigene
  Datei" ohne Lücke; respektiert pktmons einzige Sitzung; installiert nichts; die
  zweite Datei ist nachweislich eine Teilmenge der ersten.
- **Dagegen:** die zweite Datei entsteht erst beim Stoppen, nicht währenddessen.

### Weg B — zwei Aufnahmen hintereinander *(verworfen)*

Beim Start der Detonation die laufende Erfassung stoppen und eine eigene starten,
danach zurück. Das wäre nötig, weil pktmon nur eine gleichzeitig erlaubt.

- **Verworfen, weil es die Anforderung bricht:** „eine Aufnahme des ganzen
  Adapters" wäre in drei Stücken, und an jeder Umschaltung fehlen Pakete.

### Weg C — vom Host aus, über QEMU *(verworfen, aber notiert)*

UTM/QEMU schneidet den Gast-Adapter von außen mit (`-object filter-dump`). Das
Sample kann den Mitschnitt nicht sehen und nicht abschalten, und man bekommt
auch, was der Gast-Stack verwirft.

- **Verworfen für dieses Vorhaben:** verlangt eine Änderung der VM-Definition und
  einen Neustart, ist per Knopf nicht steuerbar, und gilt nur für den UTM-Weg,
  nicht für Hyper-V.
- **Notiert**, weil es die eine Schwäche von A behebt: ein Sample mit
  Administratorrechten kann `pktmon stop` aufrufen. Das ist dieselbe akzeptierte
  Schwäche, die die Isolation schon hat („Ein Sample mit Admin-Rechten kann sie
  entfernen; das ist eine akzeptierte Schwäche und muss sichtbar sein, nicht
  wegerklärt"), und sie wird genauso behandelt: **sichtbar gemacht, nicht
  wegerklärt**.

**Entschieden hat der Nutzer Weg A.**

## Was der Nutzer entschieden hat

- **Ein Knopf, groß und rot, im NETWORK-Tab.**
- **Der ganze Adapter, einmal.** Nicht nach Prozess gefiltert.
- **Die Detonation zusätzlich als eigene Datei** — nicht statt des Fensters,
  sondern **beides**: eigene pcap *und* markiertes Fenster im Bericht.
- **Auch während einer isolierten Detonation erlaubt**, „um IOCs zu sammeln".

## Was der Assistent entschieden hat

Jede dieser Entscheidungen ist meine, nicht eine, die der Nutzer getroffen hat:

1. **`pktmon`, nicht Npcap.** Grund: es ist da, es braucht keinen Treiber auf
   einer Malware-Maschine, und `etl2pcap` liefert pcapng, das die Analyse liest.
2. **`--pkt-size 0` und `--comp nics`.** Ganze Pakete, weil eine auf 128 Byte
   gekürzte Nutzlast für IOCs wertlos ist; nur Netzkarten, weil jede weitere
   Komponente dasselbe Paket ein zweites Mal liefert.
3. ~~**Der Adapter ist der mit der Standardroute**, gelesen über
   `SystemOps.default_routes`.~~ **Zurückgezogen am 01.12.2026, beim Bau von Aufgabe 3.**
   `pktmon start --capture --comp nics` nimmt **jede** Netzkarte auf und bekommt keinen
   Adapter übergeben — die Erfassung wählt also keinen, und eine Angabe, welcher es sei,
   behauptete eine Entscheidung, die nicht getroffen wird. Der Aufnehmer nennt darum
   keinen Adapter, und Ziel 2 heißt genauer: **jede Netzkarte dieser Maschine**, was auf
   dieser VM die mit der Standardroute und sonst nichts ist. Aufgabe 8 hat gemessen, ob das
   auch den Verkehr zwischen zwei eigenen Adressen einschließt: **nein**, und mit
   `--comp all` ebenso nicht — siehe Messung 3. Ziel 6 trägt damit nicht.
4. **Das Fenster einer Einreichung reicht von ihrem `submitted_at` bis zur
   nächsten Einreichung oder zum Stopp der Aufnahme, je was zuerst kommt.**

   Ein Prüfer hat gezeigt, dass die naheliegende Fassung nicht geht: der Server
   weiß nicht, wann eine Detonation *endet*. `_record_submission` schreibt einen
   `timestamp` beim Absenden und nie ein Ende; die „Stufen" sind eine Schleife im
   Browser (`pollDetonationResults`), die aufhört, wenn die Seite zufrieden ist,
   und ein **online**-Lauf startet gar keine Session. Die vorhandene
   Detonations-Fensterkonstante ist `_AGENT_PID_WINDOW = 6 * 3600` — sechs
   Stunden, als Schnitt unbrauchbar.

   Drei Formen waren möglich: bis die Sample-PID weg ist (präzise, schneidet aber
   zu früh bei einem Sample, das sofort endet und Kinder hinterlässt); ein Ende
   serverseitig mitschreiben (berührt `/api/submit`, `_record_submission` und die
   Einreichungsdatei, also Arbeit außerhalb der Netzwerkmodule); oder die
   gewählte.

   Die gewählte ist die, deren Behauptung ohne weitere Zustandshaltung **wahr**
   ist: *„der Verkehr ab dieser Einreichung bis zur nächsten / bis zum Ende der
   Aufnahme"*. Der Bericht und der Dateiname sagen das so, und nicht „die
   Detonation" — das Anti-Ziel verlangt, dass eine Datei nicht mehr behauptet,
   als sie hält. Dazu ein Vorlauf von 2 Sekunden, damit der SYN einer Verbindung,
   die knapp vor dem Absenden begann, nicht fehlt; der Vorlauf steht im Bericht.

4b. **Jede Einreichung im Fenster bekommt ihre eigene Datei und ihren eigenen
   markierten Abschnitt**, nicht nur die erste. Der Knopf nimmt lange auf, und
   Samples werden hintereinander eingereicht; „nur die erste" verliert
   stillschweigend eine Detonation, von der der Betreiber glaubt, sie sei
   aufgenommen. Weil die Fenster nach 4 aneinander grenzen, sind sie
   disjunkt — kein Paket liegt in zwei Dateien.
5. **Grenzen:** `--file-size` begrenzt die `.etl`; eine Aufnahme hat eine harte
   Obergrenze an Zeit, und ein Wächter beendet sie, wie der Reaper der Session.
   Die Ordner werden wie die der Session gepflegt (`NETWORK_KEEP`-Muster).

   **Nachtrag (02.12.2026, Aufgabe 8, auf der VM nachgemessen).** `--file-size`
   *begrenzt* die `.etl` nicht: `--file-size 4` ließ 7.327.450 Byte,
   `--file-size 1` ließ 1.837.886 — jeweils rund das 1,8-Fache. Die Zahl ist
   eine Angabe an pktmon und keine Obergrenze der Datei; was an ihr geschieht,
   steht in Messung 1 und im Nachtrag zu Entscheidung 11. Was eine Aufnahme
   wirklich begrenzt, ist die Zeit (`CAP_S`) und das Byte-Budget der Ordner
   (Entscheidung 12).
6. **Die Aufnahme ist einer, der Zustand ist sichtbar.** Eine zweite Aufnahme
   wird mit 409 abgelehnt, nach dem Muster von `/api/network/session`.
7. **Aufräumen beim Start der Web-UI**, wie die Session es tut: eine `.etl`, die
   ein Absturz hinterlassen hat, und eine pktmon-Sitzung, die noch läuft, werden
   erkannt und beendet.
8. **Der Bericht der Aufnahme bekommt `mode: "online"`** per Vorgabe, weil der
   Adapter-Mitschnitt zeigt, was wirklich über den Draht ging; lief eine
   isolierte Session dabei, steht das als eigener Hinweis darin, nicht als Modus.
9. **TDCs eigener Verkehr wird beiseitegelegt**, mit `own_hosts` und der
   Zuordnung, die die Session schon benutzt — nicht wie ein nackter Import, der
   `analyze_pcap` ohne `attribute`, `classify` und `own_hosts` aufruft. Grund:
   der Browser des Betreibers sitzt auf dem Host und redet über denselben
   Adapter, und **das `POST /api/submit` trägt die Bytes des Samples über den
   Draht**. Ohne Beiseitelegen erschiene das Sample selbst als „Datei, die über
   den Draht ging" — eine falsche Aussage über das Sample.
10. **Der Bericht einer Aufnahme verdrängt den einer Session nicht.**
   `_net_report_for_sample` nimmt den *neuesten* Bericht einer SHA256 und speist
   damit `results["network"]` und über `memory_evidence.score` das Verdict.
   Ungebremst schöbe jede Aufnahme den Bericht einer isolierten Session aus den
   Ergebnissen — mit der Zuordnung, den geblockten Versuchen und den
   `incomplete`-Gründen, die nur dort stehen. Eine Aufnahme wird daher als
   eigene Art Bericht abgelegt und von dieser Auswahl ausgenommen; sichtbar ist
   sie im NETWORK-Tab und über ihre eigene Liste.
11. ~~**`--log-mode` ist nicht zirkulär.**~~ **Zurückgezogen am 02.12.2026,
   Messung 1** — die Überschrift ist falsch, nicht nur ihre Begründung. Was sie
   wollte, steht weiter: zirkulär überschreibt die *ältesten*
   Pakete: läge eine Einreichung früh im Fenster, verlöre ihre Datei genau das,
   worum es ging, und die Aufnahme läse sich wie eine vollständige. Das ist das
   erste Anti-Ziel wörtlich. ~~Am Limit wird gestoppt, und dass gestoppt wurde,
   steht im Bericht.~~

   **Nachtrag (Aufgabe 8, auf der VM nachgemessen).** Beide Hälften dieser
   Entscheidung halten nicht. `--log-mode` *nicht* anzugeben **wählt** zirkulär:
   `pktmon start` druckt „Protokollierungsmodus: Circular" bei jedem Start, auch
   bei dem des Aufnehmers, und `pktmon start help` sagt „Standard ist
   kreisförmig". Am Limit wird also nicht gestoppt, sondern es gehen die
   ältesten Pakete — und mit kleiner Grenze kam eine belastete Erfassung zweimal
   mit **null Paketen** heraus, während mit großer Grenze dieselbe Last
   vollständig durchkam. Was bleibt: `--log-mode circular` wird
   weiter nicht geschrieben (es wäre dieselbe Wahl, nur ausgesprochen), `SIZE_MB`
   ist groß gesetzt, und die Sätze, die „stoppt am Limit" behauptet haben, sagen
   jetzt, was gemessen wurde (`net_record.ETL_AT_LIMIT`,
   `net_system.SystemOps.capture_start`). Den Modus zu wechseln
   (`--log-mode multi-file` schreibt mehrere Dateien, die dieser Aufnehmer nicht
   kennt) ist eine Entscheidung für eine eigene Aufgabe, keine Messung.
12. **Platz:** ein eigener, kleinerer Behalte-Zähler und ein Byte-Budget, nicht
   die `NETWORK_KEEP = 20` Ordner der Session. Ein Session-Ordner hält eine
   *erzeugte* Capture mit eigenen Obergrenzen; ein Aufnahme-Ordner hält eine
   `.etl`, die gewandelte `adapter.pcapng` und die Dateien der Einreichungen.
   Die Zahlen setzt Messung 1 und hat sie gesetzt: `SIZE_MB = 10240`,
   `KEEP = 5`, `BUDGET_BYTES = 24 GiB` — letzteres für alle behaltenen Ordner
   zusammen, den neuesten eingeschlossen, wie `_prune` rechnet.
13. **Die Dateien verlassen die VM über eine enge Route**, die nur die Dateien
   *einer* Aufnahme an ihrer Id ausliefert — und keinen Pfad annimmt, den der
   Client schickt. Grund: so wird kein Text des Clients hier zu einem Pfad. Die
   Route kennt allein die Namen, die diese Aufnahme selbst geschrieben hat, und
   setzt keinen davon an einen Ordner. Dazu kommt, was der Operator davon hat:
   er bekommt die Datei, die die Aufnahme selbst nennt, aus dem Panel heraus,
   ohne einen Pfad zu kennen oder zu tippen — und sie ist dafür gedacht, in
   Wireshark geöffnet zu werden. Das ist der ganze Wert ihrer Enge, und keine
   der beiden Hälften hängt davon ab, was auf dieser Maschine sonst über einen
   Pfad lesbar ist (siehe den Nachtrag).

   **Nachtrag (Task 7, auf der VM nachgemessen).** Der Ordner ist über seinen
   Pfad längst lesbar:
   `GET /api/file/download?path=C:\dumps\network\rec-…\adapter.pcapng` antwortet
   mit HTTP 200 und der ganzen `adapter.pcapng` (1.134.840 Bytes). Denn
   `_readable_roots()` hält `PROCESSDUMP_DIR` (`C:\dumps`), und
   `C:\dumps\network` liegt darin — die Dateien einer Aufnahme und die einer
   Session also ebenso. Die Route oben nimmt `C:\dumps\network` nicht in diese
   Liste auf, wie entschieden; eine Tür schließt sie damit nicht. Ob `C:\dumps`
   auf einer Maschine, die Malware ausführt, überhaupt lesbar sein soll, ist
   eine Frage von `_readable_roots()` und keiner Route dieses Branches; sie
   liegt beim Review des ganzen Branches.

## Was offen bleibt und zum Builder gehört

- Die genaue Form des Zustands im Knopf (die Stufen, die er anzeigt), nach dem
  Muster, das `CUT THE NETWORK` schon hat.
- Wie der Zeitschnitt mit einem pcapng umgeht, dessen Blöcke mehrere Interfaces
  haben: welche Interface-Beschreibungen die zweite Datei behält.
- Ob die zweite Datei pcap oder pcapng wird. pcapng behält den Link-Typ je
  Interface; pcap ist einfacher zu schreiben. Der Builder entscheidet und schreibt
  die Begründung dazu.
- Welche Zahlen der Bericht über die Vollständigkeit der Aufnahme führt
  (verworfene Pakete meldet pktmon selbst über `--type drop` und seine Zähler).
- Die Zeitgrenze einer Aufnahme. Sie darf nicht unter der `HARD_CAP_S = 1800`
  einer Session liegen, sonst endet die Aufnahme mitten in einer Session.

  **Nachtrag (Aufgabe 8, gemessen).** `CAP_S = 2 * HARD_CAP_S` = 3600 s steht
  weiter, und Messung 1 spricht dagegen: bei 142,8 MB/min sind das 8,57·10⁹ B
  `.etl` und ebenso viel Wandlung — **17,3·10⁹ B an Dateien**, und ein Ordner
  wird mehr, weil `recording.json` und je Einreichung ein Schnitt dazukommen
  (beim größten gemessenen Anteil 22,7·10⁹ B). Geändert wird die
  Zahl hier nicht — die Beziehung ist von einem Test festgehalten und in drei
  Dokumenten als *Luft* beschrieben, nicht als Versprechen —, aber gesagt: wer
  eine ganze Stunde auf dem stärksten gemessenen Draht aufnimmt, schreibt
  17,3·10⁹ B an Dateien und beim größten gemessenen Schnittanteil 22,7·10⁹ B an
  Ordner. `SIZE_MB` (10 GiB für die `.etl` allein) liegt darüber, und
  `BUDGET_BYTES` (24 GiB für alle Ordner) hält genau einen solchen Ordner.
- ~~Ob `--comp nics` den Verkehr zu den eigenen `198.18`-Adressen der Maschine
  sieht (beide Enden lokal).~~ **Gemessen (Aufgabe 8):** nein — und `--comp all`
  auch nicht. Siehe Messung 3; `nics` bleibt, Ziel 6 fällt weg.

## Was nachgemessen wurde

Alle vier Zahlen sind am 02.12.2026 auf der Projekt-VM (192.168.64.4, deutsches
Windows, Build 26200.9974, ARM64, Web-UI auf Port 9000) mit
`scripts/measure-recording.py` gemessen. Jede Messung steht mit dem, was lief,
daneben; die Rohwerte liegen in den Lauf-Ordnern unter
`.superpowers/measure/recording/` und im Bericht
`.superpowers/sdd/2026-12-01-packet-capture/task-8-report.md`.

1. **Wie groß eine Minute Aufnahme auf dieser Kammer wird — es hängt am Draht,
   über zwei Größenordnungen.** Gemessen mit `--comp nics --pkt-size 0`; alle
   Byte-Angaben dezimal (MB = 10⁶, GB = 10⁹), GiB nur, wo eine Konstante als
   Zweierpotenz geschrieben ist:

   | Draht | `.etl` je Minute | `adapter.pcapng` je Minute | Ordner je Minute | Verhältnis | Pakete/s |
   |---|---|---|---|---|---|
   | ruhig (41,6 s über den Knopf, 702.042 B `.etl`, Ordner 2.751.340 B) | **1,01 MB** | — | **3,97 MB** | — | — |
   | ruhig (Task 7, `rec-…025657Z`: 12,25 s, 398.460 B / 1.241.328 B / Ordner 1.640.436 B, keine Einreichung) | **1,95 MB** | **6,08 MB** | **8,03 MB** | **3,12×** | **220** |
   | ruhig (Task 7, `rec-…025848Z`: 14,12 s, 363.748 B / 1.134.840 B / Ordner 1.973.638 B, ein Fenster von 473.772 B) | **1,55 MB** | **4,82 MB** | **8,39 MB** | **3,12×** | **170** |
   | über den Knopf, Phase-2-Probe isoliert daneben (60,5 s: 9.032.738 B / 19.713.464 B / Ordner 28.984.727 B) | **8,96 MB** | **19,56 MB** | **28,75 MB** | **2,18×** | 267 |
   | über den Knopf, dasselbe noch einmal, lauterer Draht (60,1 s: 44.194.493 B / 52.259.000 B / Ordner 105.447.848 B) | **44,12 MB** | **52,17 MB** | **105,27 MB** | **1,18×** | 684 |
   | 4 Host-Threads holen die Seite (44,1 s: 34.744.957 B / 59.725.208 B) | 47,2 MB | 81,2 MB | ~128 MB | 1,72× | 1066 |
   | das Panel des Betreibers pollt `/api/firewall/connections?max=5000` (22,9 s: 54.519.390 B / 55.300.280 B) | **142,8 MB** | **144,9 MB** | **287,7 MB** | **1,01×** | 1804 |

   **Fünf der sieben Ordnerzahlen sind aus den Bytes des Ordners gelesen** — die
   fünf `rec-`-Ordner —, und bei ihnen geht die Rechnung auf: 398.460 +
   1.241.328 + 648 B `recording.json` = 1.640.436, und 363.748 + 1.134.840 +
   473.772 + 1.278 = 1.973.638. Die beiden Zeilen mit **rohem pktmon** (`~128`
   und `287,7 MB`) haben keinen Ordner, den man lesen könnte: ihre Zelle ist die
   **Summe der beiden Dateien**, und das ist eine *Untergrenze* für einen Ordner
   dieses Drahts — ein Ordner trägt zusätzlich `recording.json` und je
   Einreichung einen Schnitt. Dass das kein Wortklauberei ist, zeigt dieselbe
   Tabelle: der größte gemessene Schnitt war **24,0 % seines Ordners**. Die
   Untergrenze ist darum als solche in `BUDGET_BYTES` eingerechnet (unten).

   Die Paketzahlen der beiden Task-7-Zeilen sind nachgemessen
   (`net_flows.read_packets` auf den Dateien, die noch auf der VM liegen):
   `rec-…025657Z` hält **2.701** Pakete, `rec-…025848Z` **2.393**, und das
   Fenster von 473.772 B darin **1.045**. Die Zahl 2.701 gehört also zu der
   Aufnahme **ohne** Einreichung — „1.045 von 2.701", wie es die Aufgabenstellung
   notierte, kreuzte die beiden Aufnahmen.

   **Zwei Aufnahmen gleicher Länge mit derselben Detonation unterscheiden sich im
   Ordnerwachstum um das 3,7-Fache** (105,27 gegen 28,75 MB/min; in der `.etl`
   allein sind es 4,9×). Keine Zahl hier ist „eine Minute"; sie sind die Spanne,
   in der eine Minute gemessen wurde. Zwei Dinge, die niemand erwartet hatte.
   Erstens: **das Verhältnis ist keine Konstante** (die 3× aus Task 7 sind
   zweimal 3,12× — ein Draht, nicht die Regel). Die `.etl`
   ist komprimiert, das pcapng nicht — je besser der Verkehr komprimiert, desto
   größer das Verhältnis. Ein Ordner ist damit **2,4- bis 5,4-mal** so groß wie
   seine `.etl` (gemessen 2,39× / 3,21× / 3,92× / 4,12× / 5,43× über die fünf
   Aufnahmen), und das obere Ende kommt vom Schnitt: er ist eine zweite Kopie
   des Teils der Aufnahme, den sein Fenster abdeckt. Bei `rec-…025848Z` waren das
   473.772 von 1.134.840 Byte, 24 % des Ordners — bei der ersten Minute über den
   Knopf 238.525 B und 0,8 %, bei der zweiten 8.994.355 B und 8,5 %. Nur die
   473.772 sind die eigene Größe einer Schnittdatei; die beiden Zahlen über den
   Knopf sind, was der Ordner über seine zwei Mitschnitte hinaus hält, also je
   ein Fenster samt `recording.json` von etwa einem Kilobyte (28.984.727 −
   9.032.738 − 19.713.464 = 238.525, die 8.994.355 ebenso). Das erste dieser
   Fenster hält 582 der 16.163 Pakete jener Aufnahme, **3,6 %** — ein Anteil der
   Pakete und keiner dieser Byte.
   Zweitens: **der stärkste gemessene
   Draht ist TDCs eigener.** Die Request-Zeilen im Mitschnitt nennen ihn: `GET
   /api/firewall/connections?max=5000&since=…` im Sekundentakt, User-Agent
   „Mozilla/5.0 (Macintosh…)" — der offene FIREWALL-Tab des Betreibers auf dem
   Host, über genau den Adapter, der aufgenommen wird (Entscheidung 9). Wer den
   roten Knopf drückt, hat die Seite offen; 143 MB/min ist damit der Fall, für
   den die Zahlen da sind, und nicht der Ausnahmefall.

   Dazu eine Messung, die Entscheidung 11 den Boden wegzieht: **was `--file-size`
   tut, ist nicht, was die Entscheidung annahm — und es ist aus der Zahl nicht
   vorhersagbar.** `pktmon start` druckt selbst „Protokollierungsmodus:
   Circular", und `pktmon start help` sagt „Standard ist kreisförmig" — wer
   `--log-mode` nicht angibt, *bekommt* zirkulär, und was geht, sind die
   **ältesten** Pakete. Eine Grenze ist die Zahl auch nicht: `--file-size 4`
   ließ 7.327.450 Byte, `--file-size 1` ließ 1.837.886 — je rund das 1,8-Fache.
   Gemessen, während dieser Host die Seite der Web-UI zog, um den Draht zu
   belasten:

   | `--file-size` | Last in der Zeit | `.etl` | Pakete | in der Datei | erstes Paket nach dem Start |
   |---|---|---|---|---|---|
   | 16 | 54,5 MB | **3.397 B** | **0** | — | — |
   | 16 | 41,5 MB | **3.409 B** | **0** | — | — |
   | 32 | 219,2 MB in 34,5 s (6,35 MB/s) | 3.117.502 B | 7.471 | 19,3 s von 34,5 s | **12,3 s** |
   | 64 | 212,8 MB in 38,1 s (5,58 MB/s) | 8.516.339 B | 15.445 | 20,5 s von 38,1 s | **11,9 s** |
   | 512 | 30,0 MB in 53,2 s (0,56 MB/s) | 34.744.957 B | 47.019 | 44,1 s von 53,2 s | 0,8 s |
   | 512 (über den Knopf) | der Draht wie gemessen | 9.032.738 B | 16.163 | 60,46 s von 60,49 s | 0,55 s |

   **Zwischen den Zeilen ändern sich zwei Dinge auf einmal**, die Grenze und die
   Last: die beiden Läufe, denen die ältesten 12 s fehlen, trugen 6,35 und
   5,58 MB/s, der vollständige 512er nur 0,56 MB/s. Welches von beiden es tat,
   ist hier **nicht** entschieden, und ein Lauf, der das trennt (eine kleine
   Grenze bei kleiner Last, eine große bei großer), fiel dem WinRM-Fehler zum
   Opfer. Was bleibt, ist bescheiden und gemessen: vollständig kam heraus, was
   eine Grenze von 512 oder mehr hatte; leer kam heraus, was 16 hatte.

   Gesetzt (`webui/net_record.py`, mit der Messung im Kommentar):

   - `SIZE_MB = 10240` (10 GiB = 10,74·10⁹ B) — groß, weil jede Erfassung, die
     vollständig herauskam, 512 oder mehr hatte und beide leeren 16; und über den
     8,57·10⁹ B, die 142,8 MB/min in einem ganzen `CAP_S` schreiben. Es ist keine
     Aussage über die Dateigröße (pktmon ging gemessen 1,8× über seine Grenze),
     nur eine Grenze, die dieser Draht in dieser Zeit nicht erreicht. Die Datei
     wird nicht reserviert: `--file-size 10240` ergab nach 2 s 27.536 Byte, und
     C:\ hatte **101,42·10⁹ B (94,46 GiB) frei** (`Get-PSDrive C`, 02.12.2026).
   - `KEEP = 5` — unverändert, aber nicht als Platzgrenze: die fünf gemessenen
     Ordner reichen von 1.640.436 B (ruhige 12,25 s) bis 105.447.848 B (eine
     laute Minute über den Knopf), und eine Stunde des stärksten Drahts erreicht
     ~23·10⁹ B — vier Größenordnungen, die kein Ordnerzähler begrenzt.
   - `BUDGET_BYTES = 24 GiB` (25,77·10⁹ B) für **alle behaltenen Ordner
     zusammen, den neuesten eingeschlossen** — so rechnet `_prune`: die gerade
     entstandene Aufnahme wird dem Budget zuerst angerechnet
     (`used = _folder_bytes(current)`) und nur nie *entfernt*.

     Abgeleitet so, dass die Schwäche des Eingangswerts in der Zahl steckt. Die
     287,7 MB/min des stärksten Drahts sind die **Summe zweier Dateien** einer
     rohen Erfassung ohne Ordner, also eine Untergrenze; der größte gemessene
     Schnitt war 24,0 % seines Ordners. Rechnet man diesen Anteil ein — ein
     Ordner von 1,32× seiner Dateien —, ist eine ganze Aufnahme über
     `HARD_CAP_S` **11,36·10⁹ B**, und **zwei davon passen nebeneinander**, mit
     13 % Luft: die Aufnahme vor dieser wird nicht weggeräumt, weil sie lang war.
     20 GiB verfehlten das um 5,5 %, 8 GiB (die allein von der Untergrenze
     ausgingen) um weit mehr. Eine ganze `CAP_S`-Aufnahme dieses Drahts bei
     demselben Anteil (22,72·10⁹ B) passt ebenso. Was es **nicht** begrenzt:
     einen Ordner, der größer ist als das ganze Budget, wie ihn ein
     Fenster über die ganze Aufnahme erzeugt (142,8 + 2 × 144,9 MB/min, also
     25,96·10⁹ B für eine Stunde — 0,7 % über diesem Budget). Dann geht jeder
     ältere Ordner und die Platte hält diesen einen, denn `_prune` entfernt den
     neuesten nie. 24 GiB sind 25,4 % der gemessenen freien Platte.

2. **Was `pktmon start` und `stop` kosten.** Auf dem Gast gemessen (Stopwatch um
   den Aufruf): `pktmon start` **100–342 ms** (sechs Läufe: 100, 107, 139, 164,
   190, 342), `pktmon stop` **655–2.249 ms**, `pktmon etl2pcap` **276 ms** für
   eine 0,7-MB-`.etl` bis **7.464 ms** für 34,7 MB (~215 ms je MB).

   Über den Knopf, also was der Betreiber wartet: `POST /api/network/recording`
   antwortet nach **0,64** bzw. **1,61 s**, `phase` liest `running` nach **2,65**
   bzw. **3,26 s**. `DELETE` antwortet sofort (0,20 s und weniger); die Phasen
   des Stopps, durch Pollen von `GET` im Viertelsekundentakt
   auseinandergehalten, in den beiden Läufen über den Knopf:

   | Aufnahme | Erfassung gestoppt | `.etl` gemessen | gewandelt | Schnitte | `idle` |
   |---|---|---|---|---|---|
   | 60,5 s, 9,0 MB `.etl`, 16.163 Pakete | 1,84 s | 1,84 s | 2,39 s | 2,39 s | **5,55 s** |
   | 60,1 s, 44,2 MB `.etl`, 41.115 Pakete | 3,44 s | 3,44 s | 4,21 s | 4,51 s | **24,59 s** |

   **Der Stopp kostet nicht „eine Zahl", er wächst mit dem Mitschnitt.** pktmon
   selbst bleibt klein (1,8–3,4 s für den Stopp, **0,55 und 0,77 s** für die
   Wandlung von 9 bzw. 44 MB — jede Differenz zweier Marken trägt ±0,25 s, eine
   Pollperiode); was den Unterschied macht, ist die Analyse der beiden Captures
   durch dreizehn Module: 3,2 s bei 16.163 Paketen, 20,1 s bei 41.115. Wer eine
   laute Minute aufnimmt, wartet eine halbe Minute auf ihren Stopp.

3. **Die Gegenprobe geht nicht auf — und `--comp all` hilft nicht.** Das ist die
   Messung, die Ziel 6 entscheidet, und sie entscheidet dagegen.

   Zuerst die Frage der zurückgezogenen Entscheidung 3: sieht die Erfassung ein
   Paket, dessen beide Enden Adressen dieser Maschine sind? Zweimal je Selektor
   gemessen, mit einer Gegenkontrolle außerhalb der Maschine in derselben Datei
   (eine Namensauflösung, die den Rechner verlässt, steht in beiden Mitschnitten):
   **weder `nics` noch `all` sieht ihn.** Ein Gespräch zur eigenen Adresse
   (`http://192.168.64.4:9000/…` vom Gast, HTTP 200) und ein Datagramm dorthin
   stehen in keinem der vier Mitschnitte; `local_pair_packets` ist überall 0.
   `--comp all` kostet dabei: es protokolliert **jedes Paket viermal** (ein
   gesendetes Datagramm, vier Frames) und schreibt Frames **ohne
   Ethernet-Header** in eine Datei, deren einziges Interface LINKTYPE_ETHERNET
   (1) sagt — 73 bis 103 von ~7.000–8.000 —, die `net_flows` dann 14 Byte
   versetzt liest. Also bleibt **`--comp nics`**, und zwar gemessen.

   Dann die Gegenprobe selbst, in den beiden Aufnahmen über den Knopf, je mit
   der Phase-2-Probe isoliert daneben. **Erster Lauf:** die erzeugte
   `capture.pcap` der Session hält **44 Gespräche / 286 Pakete**, alle
   `192.168.64.4:<port> ↔ 198.18.1.x:<port>`. Der Adapter-Mitschnitt derselben
   Minute (16.163 Pakete) hält davon **zwei Pakete**: das SYN von
   `192.168.64.4:54437 → 198.18.1.1:80` und seine Wiederholung eine Sekunde
   später (`flags=0x02`, 66 Byte, Ethernet-Frame) — und von den anderen 43
   Gesprächen **nichts**. **Zweiter Lauf:** 24 Gespräche in der erzeugten
   Capture, im Mitschnitt (41.115 Pakete) **null** davon, **null** Pakete mit
   einem `198.18`-Ende, keines der markierten Datagramme. Der Grund ist der der
   ersten Messung: die Server des Fake Internet liegen auf eigenen Adressen
   dieser Maschine, der Verkehr läuft im Stack zurück und erreicht die Netzkarte
   nie; die beiden SYN des ersten Laufs sind das, was hinausging, bevor die Route
   zur frisch gesetzten 198.18.1.1 stand, und im zweiten ging nicht einmal das
   hinaus.

   **Ziel 6 trägt damit nicht.** Für eine isolierte Session ist der
   Adapter-Mitschnitt keine Gegenprobe der erzeugten `capture.pcap`, und mit
   `pktmon` ist auf dieser Maschine auch keine zu bekommen. Was der Knopf
   liefert, liefert er für **online**-Detonationen, wo der Verkehr die Maschine
   wirklich verlässt; neben einer isolierten Session nimmt er den Draht auf, auf
   dem die Session nicht redet. Der Bericht sagt das von sich aus nicht — das ist
   die eine Lücke, die diese Messung offenlässt (siehe den Bericht zu Aufgabe 8).

4. **Die verworfenen UDP-Datagramme tauchen nicht auf.** Dieselben Aufnahmen,
   markierte Datagramme während ihrer Minute, jedes mit einem eindeutigen Text in
   der Nutzlast (erster Lauf an `198.18.1.1`, zweiter an `198.18.0.1` und
   `198.18.1.1`):

   | Datagramm | in `capture.pcap` | im Adapter-Mitschnitt |
   |---|---|---|
   | an `:49999`, nichts gebunden (`net_catchall.UDP_GAP`) | nein | **nein** (beide Läufe) |
   | an `:69`, gebunden, nicht DNS (`net_listen.UDP_ADDRESS_NOTE`) | ja, 1× (mit der geteilten Adresse als Ziel) | **nein** (beide Läufe) |

   Beide Lücken der Tabelle oben bleiben also offen: das verworfene Datagramm
   ist in keiner Datei, und die echte Zieladresse des Nicht-DNS-Datagramms ist
   nirgends nachzulesen. Der Grund ist derselbe wie bei 3. Damit ist auch der
   Satz „Auch während einer isolierten Detonation erlaubt, um IOCs zu sammeln"
   nicht falsch — der Knopf läuft und nimmt auf —, aber die IOCs, um die es dabei
   ging, kommen so nicht dazu.
