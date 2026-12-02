# Rizin-Emulation: der VM-Durchgang, gemessen

Stand 26.11.2026. Task 15 des Plans `2026-11-20-rizin-emulation.md` („Check it on
the VM") und der offene Punkt des Abschlussreviews zu
`2026-11-23-rizin-decompiler-breakpoints.md`.

Die Ledger beider Arbeiten wurden mit ihren Worktrees gelöscht, bevor dieser
Durchgang stattfand; was hier steht, ist darum neu gemessen und nicht aus
Notizen übernommen.

## Wie gemessen wurde

UTM-VM `192.168.64.4`, mains Stand deployt (`app.js?v=165`, `style.css?v=97`),
Neustart nur der Web-UI. Gefahren mit einem echten Chromium (Playwright,
`chrome-headless-shell`) bei exakt 1920×1080, 1280×900 und 1020×900, in
Cyberpunk **und** Telemetry, gegen `C:\Users\Public\Downloads\beaconsim.exe`
(`aaa` analysiert, 119 Funktionen). Gemessen wurden gerenderte Werte
(`getBoundingClientRect`, `getComputedStyle`), keine CSS-Quelltexte.

Die Emulation startet auf `0x1400016b0`; fünf Schritte weiter schreibt
`0x1400016c1` (`mov dword [rax], 0x00`) vier Bytes nach `0x14002f054` in `.data`
— dieselbe Stelle, auf der der Screenshot zu Spec-Abschnitt 11 aufgebaut ist.

## Was die sechs Punkte ergaben

| Punkt | Erwartung der Notiz | Gemessen |
|---|---|---|
| Lauf-Zeile bei 1280 px | 80 px, zwei Reihen | **66 px, zwei Reihen**, nichts abgeschnitten, 6 px unter der Werkzeugleiste |
| Register-Raster bei 1020 px, Cyberpunk | zwei Spalten? | **zwei Spalten** (3 bei 1280, 4 bei 1920; in Telemetry gleich) |
| Randspalte mit offenem GRAPH | 4,5ch/Zeile | Zelle **24,44 px** = 2ch + 10 px − 10 px → **14 px netto**, 190 Zellen, bei jeder Breite gleich |
| Export → Submit im echten Browser | DataTransfer/File | **funktioniert**, braucht aber einen **zweiten** Klick |
| Warnzeichen in der Bytes-Zelle | neu, ungeprüft | **erscheint** — und nannte in einem Fall die falsche Ursache (behoben, siehe unten) |
| Screenshot für Spec 11 | auf der VM aufnehmen | **ersetzt** |

### Die Lauf-Zeile

Im vollen Zustand — nach `TO CALL` auf einen Aufruf, den die Tabelle nicht kennt
— stehen in der ersten Reihe die Knöpfe, der PC, die zwei geänderten Register
und der Grund („Ran to the next call and stopped before it"), in der zweiten der
Assistenten-Satz mit dem `rax =`-Feld. `flex-wrap: wrap` greift, `scrollWidth`
gleich `clientWidth` (nichts horizontal abgeschnitten), und die Oberkante liegt
6 px unter der Unterkante der Werkzeugleiste. Im knappen Zustand ist die Zeile
38 px hoch (eine Reihe), bei 1020 px 52 px.

Die 80 px der Notiz lassen sich nicht reproduzieren; 66 px sind der gemessene
Wert. Die Aussage, die der Punkt prüfen sollte — bleibt lesbar, frisst die
Werkzeugleiste nicht — hält.

### Die Randspalte, in beiden Ansichten

`.rizin-gutter` (DISASSEMBLY) und `.rizin-dec-gutter` (DECOMPILER) sind dieselbe
Zelle: `width: 2ch; padding-left: 10px; margin-left: -10px`. Der Rahmen misst
24,44 px, der negative Rand zieht die Polsterung zurück, netto bleiben 14 px.

**Die schmale Variante rendert sie.** Unter 1400 px werden die Code-Hälften zu
Reitern (`#rizin-center.rizin-narrow`); dort tragen **53 von 63** C-Zeilen ein
blasses `○` — bei 1280 px und bei 1020 px, in beiden Themes, mit denselben
Werten wie bei 1920 px. Der Code beginnt mit und ohne Randspalte an derselben
x-Position (229 px bei 1280 px): die Zelle kostet keinen Einzug. Damit ist der
Punkt beantwortet, den das Abschlussreview offen ließ.

Die zehn Zeilen ohne `○` sind die ohne eigene Adresse (Klammern, Leerzeilen);
die Signaturzeile trägt eines, weil rz-ghidra ihr die Eintrittsadresse gibt.

### Export und die Übergabe an Submit

Export legt die gepatchte Kopie an und meldet
`200b246f702b12f7_beaconsim.patched.exe · 1 bytes patched` samt
„Every patch was placed in the file." Die Übergabe ist ein **zweiter** Knopf,
„To the Submit tab" (`data-rizin-act="detonate"`). Erst er baut die Datei: danach
hält `#file-input` eine echte `File` (188.928 Bytes,
`application/octet-stream`), `#submit-result` sagt „Patched copy from the RIZIN
tab: 1 byte patched. Nothing has been submitted yet.", und der Reiter wechselt
auf Submit. Nichts wird abgeschickt.

Wer den Punkt nachstellt, darf den zweiten Klick nicht vergessen — ein Test, der
nur Export drückt, sieht eine leere `#submit-result` und hält das für einen
Fehler.

### Das Warnzeichen

Ein Hand-Patch auf `0x14002f054`, wohin der Lauf gerade geschrieben hat, ergibt
in PATCHES die Zeile `1 B · ⚠00 → 90`, Titel: „written over bytes a run wrote:
the bytes on the left are the run's, which need not be the file's, and the
export's note says what the file holds". Genau die gemeinte Warnung.

Ein **zweiter** Hand-Patch auf dieselbe Adresse trug denselben Satz, obwohl das
Byte links (`90`) vom ersten Hand-Patch kam — das war der geparkte Rest (a).

## Was daraus folgte

1. **Der Screenshot für Spec 11 ist ersetzt.** `static/rizin_emulation.png` zeigt jetzt eine Aufnahme
   von der VM (1920×960, Cyberpunk): wiedergeöffnete Sitzung, `Restore the run` aktiv, die Begründung
   vollständig lesbar („Held back, not applied: 1 saved patch over bytes an emulation run wrote
   (0x14002f054). The file's own bytes there are still encrypted, and a patch written into them would
   be decrypted over by the next run."), und alle drei PATCHES-Gruppen im Bild, WAITING · 1 mit
   seiner Erklärung und seinem ✕. Dafür wurde das Dock auf 535 px gezogen; der Code-Bereich ist
   darum knapper als in der alten, lokal aufgenommenen Fassung.
2. **Der geparkte Rest (a) war echt und ist behoben.** Gemessen: ein zweiter Hand-Patch auf dieselbe
   Adresse trug dasselbe ⚠ und denselben Satz „written over bytes a run wrote: the bytes on the left
   are the run's" — obwohl das überschriebene Byte (`90`) vom **ersten Hand-Patch** stammte. Das
   stand so in der Zeile und im WAITING-Eintrag.

   Der Fehler lag nicht im Wortlaut allein: `over_run` beantwortete zwei verschiedene Fragen. Es
   entscheidet, ob ein Patch beim nächsten Öffnen zurückgehalten wird — und das muss es weiter tun,
   denn die Datei-Bytes dort sind die verschlüsselten, wer auch immer seither darüber geschrieben
   hat. Es sollte aber auch sagen, wessen Bytes links stehen, und das ist eine andere Frage. Darum
   trägt eine Zeile jetzt zwei Flaggen: `over_run` wie bisher (Reichweite eines fremden Schreibens,
   entscheidet das Zurückhalten) und `before_run` (wer die überschriebenen Bytes **zuletzt**
   geschrieben hat, benennt die Ursache). Die Zeile nennt bei `before_run: false` einen früheren
   eigenen Patch als Ursache, das ⚠ bleibt.

   Ruling 73: wer zuletzt schrieb, entscheidet den Wortlaut; die Reichweite entscheidet das
   Verhalten. Eine Flagge für beides war der Fehler.

## Was offen bleibt

Nichts aus Task 15. Der WAITING-Eintrag nennt als Grund weiter einen Lauf („set over bytes an
emulation run wrote") — das ist dort richtig, weil es die Begründung des Zurückhaltens ist und nicht
die Herkunft der Bytes links.

## Was der Durchgang nebenbei zeigte

- **Eine Sitzung übernimmt den gespeicherten Projektzustand.** Beim Öffnen sagt
  die EMULATION-Karte „Restored from the saved project."; ein früherer Lauf kann
  den PC außerhalb des Images hinterlassen (gesehen: `0x2be4a`, dazu „Stopped:
  an invalid memory access, or the PC is in memory that cannot be executed").
  Die Ansichten antworten dann 400 und der DECOMPILER sagt
  „No function at 0x2be4a" — sauber, aber wer in diesem Zustand messen will,
  misst nichts: ohne Funktion gibt es keine Randspalte. Erst auf eine Funktion
  springen, dann messen.
- **Der Export-Knopf ist deaktiviert, solange nichts von Hand gesetzt ist.** Das
  ist richtig, kostet einen automatisierten Durchgang aber einen Timeout, wenn
  er darauf klickt.
- **Beide Themes verhalten sich in der Fläche gleich.** Keine der gemessenen
  Größen unterscheidet sich zwischen Cyberpunk und Telemetry.

## Hinterlassener Zustand

Die VM steht wieder so da, wie sie vorgefunden wurde: `SET BY HAND · 0`, keine
WAITING-Gruppe (der Hand-Patch wurde zurückgenommen, der wartende über
`rizinDropWaiting` entfernt). Was ein Lauf schreibt, endet mit der Sitzung. Die
gepatchte Kopie liegt in `C:\Windows\Temp\rizin_uploads` (die neuesten 40
bleiben dort ohnehin).
