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
6. **Während einer isolierten Session erlaubt**, und dann ausdrücklich als
   Gegenprobe: zum ersten Mal lässt sich prüfen, ob das Erzeugte dem Draht
   entspricht.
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
   dieser VM die mit der Standardroute und sonst nichts ist. Aufgabe 8 misst, ob das auch
   den Verkehr zwischen zwei eigenen Adressen einschließt; nur dann trägt Ziel 6.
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
11. **`--log-mode` ist nicht zirkulär.** Zirkulär überschreibt die *ältesten*
   Pakete: läge eine Einreichung früh im Fenster, verlöre ihre Datei genau das,
   worum es ging, und die Aufnahme läse sich wie eine vollständige. Das ist das
   erste Anti-Ziel wörtlich. Am Limit wird gestoppt, und dass gestoppt wurde,
   steht im Bericht.
12. **Platz:** ein eigener, kleinerer Behalte-Zähler und ein Byte-Budget, nicht
   die `NETWORK_KEEP = 20` Ordner der Session. Ein Session-Ordner hält eine
   *erzeugte* Capture mit eigenen Obergrenzen; ein Aufnahme-Ordner hält eine
   `.etl`, die gewandelte `adapter.pcapng` und die Dateien der Einreichungen, von
   einer Größe, die noch niemand gemessen hat. Die Zahl setzt Messung 1.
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
- Ob `--comp nics` den Verkehr zu den eigenen `198.18`-Adressen der Maschine
  sieht (beide Enden lokal). Sieht er ihn nicht, braucht Ziel 6 `--comp all`
  oder fällt weg — das entscheidet Messung 3, nicht eine Annahme.

## Was nachgemessen werden muss, bevor es als fertig gilt

Keine dieser Zahlen ist heute bekannt:

1. **Wie groß eine Minute Aufnahme auf dieser Kammer wird.** Die Dienste reden
   dauernd: in einem Lauf waren von 75 Ereignissen 40 Windows-Hausarbeit.
2. **Was `pktmon start` und `stop` kosten** (die Session misst ihre eigenen
   Schritte genauso: 108–151 ms für eine Adresse, 135 ms für eine Entfernung).
3. **Ob die Gegenprobe aufgeht:** enthält der Adapter-Mitschnitt einer isolierten
   Session dieselben Gespräche wie die erzeugte `capture.pcap`? Das ist Ziel 6,
   und es ist die erste Gelegenheit, `CaptureWriter` am Draht zu prüfen.
4. **Ob die verworfenen UDP-Datagramme wirklich auftauchen** — der Grund, aus dem
   der Knopf im abgeschotteten Modus laufen darf.
