# VirtualBox als dritter Provider – Design

## Wunsch

Neben Hyper-V (Windows) und UTM/QEMU (Apple Silicon) soll **VirtualBox** nutzbar
sein, damit die Kammer auch auf einem Linux-Host hochkommt — konkret auf einem
Arch-Rechner, x86_64. **Sonst identischer Aufbau:** dieselbe Box-Familie,
dieselben Provisioner, dieselben Ports, dieselben Make-Ziele.

## Warum, und was heute fehlt

Es gibt zwei Pfade: `Vagrantfile` (Provider `hyperv`, Gast x64) und
`Vagrantfile.utm` (Provider `qemu`, Gast ARM64). Ein Linux-Host hat keinen von
beiden.

Das Makefile tut so, als hätte er einen: alles außer `Darwin` wird
`PLATFORM := linux` mit `VAGRANT_FILE := Vagrantfile` — die richtige Datei — und
`PROVIDER := hyperv`, was auf Linux nur scheitern kann. Der Kopf der Datei
verspricht dazu „Linux: Vagrant + Hyper-V or libvirt“.

Was den Umbau klein hält: oberhalb des Hypervisors ist schon alles
providerneutral. Die Box, der Hostname, der WinRM-Communicator, die sechs
Port-Forwards, die vier File-Provisioner und die 20 Shell-Provisioner gelten für
jeden x64-Gast; ein Shared Folder wird nicht benutzt. Und die Box, die der
Hyper-V-Pfad ohnehin zieht, bringt den Provider mit (am 2026-12-09 über die
Box-API geprüft — `gusztavvargadr/windows-11` 2607.1.0 führt `vmware_desktop`
amd64/arm64, **`virtualbox` amd64/arm64**, `hyperv` amd64, `libvirt` amd64). Auf
Linux muss also keine Box gebaut werden, anders als auf dem Mac.

Was der Host braucht (am 2026-12-09 geprüft): `virtualbox` 7.2.22 und
`virtualbox-host-dkms` liegen in Arch `extra`, dazu die Kernel-Headers des
laufenden Kernels; die vorgebauten `virtualbox-host-modules-arch` gibt es nicht
mehr. **Vagrant ist nicht mehr in den Arch-Repos**, nur noch im AUR (2.4.9-1).

## Ziele

1. `make up` auf Linux x86_64 bringt dieselbe VM hoch wie `make up` auf Windows
   mit Hyper-V — dieselbe Box, dieselben 20 Provisioner, dieselben Dienste.
2. Der Hyper-V- und der UTM-Pfad verhalten sich unverändert. Ihre Tests bleiben
   unangetastet.
3. VirtualBox ist auch auf anderen Hosts wählbar (Windows, Intel-Mac) — über
   einen Override, nicht über eine zweite Datei.
4. Jedes künftige Install-Skript landet automatisch im VirtualBox-Pfad: eine
   Provisioner-Liste, nicht drei.
5. `scripts/check-prerequisites.sh` sagt auf Linux, was fehlt, statt abzubrechen.
6. Die Doku sagt, was ein Linux-Host braucht und was VirtualBox gegenüber
   Hyper-V kostet.

## Nicht-Ziele

- **Keine Tarnung gegen VM-Erkennung.** Kein DMI-/CPUID-Maskieren, kein
  Entfernen von Treibern. Was die VM erkennbar macht, wird dokumentiert, nicht
  behandelt. *Korrigiert bei der Umsetzung, und noch einmal vor dem Merge:* Die
  Box **hat** Guest Additions. `guest_additions_mode = "disable"` im
  Packer-Template heißt nur, dass Packer keine ISO einhängt; das Chef-Rezept der
  Box (`recipes/initialize.rb`, `if vbox?`) installiert sie unter VirtualBox, und
  die Box-Seite nennt 7.2.22 für 2611.0.0. Der DRIVERS-Tab meldet den Gast
  trotzdem **nicht**: die einzige VirtualBox-Regel der
  Blockliste ist der Publisher `innotek GmbH` (Builds von 2007/08), keine
  Dateinamen-Regel nennt einen VirtualBox-Treiber, und der Katalog vergleicht nur
  Digests. Erkennbar bleibt die VM über die MAC-Präfix `08:00:27` und die
  Firmware-Strings `innotek GmbH` / `VirtualBox`.
- Kein libvirt/KVM-Pfad, obwohl Arch ihn bequem hergibt.
- Kein zweites NIC (Host-only, Bridged). NAT bleibt, die Port-Forwards sind der
  Weg hinein.
- Kein VirtualBox auf Apple Silicon: für Windows-11-Gäste gibt es dort kein
  unterstütztes Release. UTM bleibt der Mac-Pfad.
- Kein Umbau der zwei laufenden Dateien, keine gemeinsame Provisioner-Datei
  (Ansatz 3).
- Keine neue Doku-Seite.
- Kein neues Make-Ziel.

## Anti-Ziele

- **Ein Verhalten des Hyper-V- oder des UTM-Pfads, das sich ändert.** Muss ein
  bestehender Test dieser Pfade angepasst werden, war der Weg falsch.
- Ein Shared Folder in eine Maschine, die Malware ausführt.
- Ein Port, der die Web-UI ans LAN hängt: sie hat keinen Login, und
  `/api/submit` führt Dateien aus.
- Ein `--fix`, das ungefragt als root Pakete installiert oder errät, welcher
  Kernel-Headers-Zweig gemeint ist.

## Rahmenbedingungen

- **Vagrant wertet nur den Provider-Block aus, mit dem gestartet wird.** Zwei
  Blöcke in einer Datei sind deshalb risikofrei; der Hyper-V-Block bleibt Wort
  für Wort stehen.
- **Hyper-V kennt kein Port-Forwarding.** Die sechs `forwarded_port`-Zeilen sind
  dort Dekoration. Unter VirtualBox binden sie wirklich — und Vagrant bindet
  ohne `host_ip` auf alle Interfaces.
- **`vagrant rdp`** nimmt bei Host `127.0.0.1` den Forward mit Gast-Port 3389
  (geprüft in Vagrants `plugins/commands/rdp/command.rb`: ohne
  `rdp_info`-Capability — und die hat der VirtualBox-Provider nicht — sucht es
  `config.rdp.search_port` in den Forwards). Der x64-Vagrantfile hat den Forward
  heute nicht; `Vagrantfile.utm` mappt 3389 → 53389.
- **VBoxManage-Flags** (geprüft in `VBoxManageModifyVM.cpp`, VirtualBox 7.x):
  `--clipboard-mode`, `--drag-and-drop` (alias `--draganddrop`),
  `--nested-hw-virt` (in v7.0.0 und v7.1.0 nachgesehen). *Bei der Umsetzung
  gestrichen:* `--clipboard-file-transfers`, das es nur in den Windows- und
  Linux-Builds ab 7.1 gibt. Ein falsch geschriebenes
  Flag bricht `vagrant up` ab, deshalb steht keins im Vagrantfile, das nicht in
  dieser Tabelle steht.
- **Windows 11s TPM- und Secure-Boot-Pflicht** greift bei der *Installation*.
  Die Box ist installiert, der Start braucht beides nicht. Falls eine künftige
  Box es doch verlangt: `--tpm-type 2.0`.
- **make.ps1s Dev-Ziele** (`deploy`, `restart`, `logs`, `services`) sprechen
  PS-Remoting gegen `-VMIp`. Das setzt eine routbare Gast-IP voraus: Hyper-V
  liefert eine, VirtualBox-NAT nicht.
- **Tests, die der Umbau nicht brechen darf:** die
  `("Vagrantfile", "Vagrantfile.utm")`-Parität an sechs Stellen in
  `tests/test_tool_update_scripts.py` und `tests/test_driver_scripts.py`; der
  README unter 500 Zeilen mit neun Abschnitten in fester Reihenfolge; genau eine
  `**Next:**`-Zeile je Doku-Seite als deren letzte; „Set it up“ im Index mit
  genau `setup.md`, `installation.md`, `configuration.md`; jede Überschrift des
  alten READMEs lebt irgendwo weiter; jedes in `installation.md` genannte
  Make-Ziel existiert im Makefile **und** in make.ps1s `ValidateSet`.

## Ansätze

1. **Zweiter Provider-Block im bestehenden `Vagrantfile` (gewählt).** Hyper-V
   und VirtualBox teilen Box, Gast, Communicator, Ports und alle Provisioner;
   nur der Provider-Block unterscheidet sich. Die Parity-Tests laufen
   unverändert weiter, und jedes neue Tool deckt den VirtualBox-Pfad mit ab.
   Preis: zwei Provider-Blöcke in einer Datei.
2. **Drittes File `Vagrantfile.vbox`.** Das Muster, das UTM nutzt; jede Datei für
   sich lesbar. Preis: die 20er-Liste ein drittes Mal, sechs Test-Stellen und
   jedes neue Tool müssen die dritte Kopie mitdenken. Das Auseinanderlaufen
   sieht man am UTM-File heute schon.
3. **Provisioner-Liste in eine gemeinsame `.rb`,** drei dünne Vagrantfiles
   darüber. Beseitigt die Doppelung für alle Pfade, rührt dafür die zwei
   funktionierenden Dateien und die Tests an, die sie nach
   `scripts/install-*.ps1` abgrasen. Mehr Umbau als bestellt.

## Was der Nutzer entschieden hat

- **Ansatz 1.**
- Zielhost: ein Arch-Rechner, x86_64. Sonst identischer Aufbau.
- VirtualBox kommt **neben** Hyper-V und UTM, ersetzt also keinen der beiden.
- Keine Tarnungsarbeit; was die VM erkennbar macht, wird nur dokumentiert.
- „passe die scripte an dafür“: Makefile, make.ps1 und
  `scripts/check-prerequisites.sh` gehören zum Umbau.

## Was der Assistent entschieden hat

**Der Provider-Block** in `Vagrantfile`, neben dem von Hyper-V:

- `vb.name = "DetonationChamber"`, `vb.cpus = 4` — dieselben Werte wie
  `hv.vmname` und `hv.cpus`.
- `vb.memory = 8192`. VirtualBox hat keinen dynamischen Speicher, also wird aus
  Hyper-Vs Paar 4096/8192 die Obergrenze — dasselbe, was der UTM-Pfad gibt
  (`qe.memory = "8G"`), und dasselbe, was die Doku als Hostbedarf nennt.
- `vb.linked_clone = true` — wie `hv.linked_clone`.
- `vb.gui` aus `ENV["TDC_VBOX_GUI"] == "1"`, Standard aus. Headless ist der
  Normalfall (der Weg hinein ist WinRM, RDP und die Web-UI), aber auf einem
  Linux-Desktop will man den ersten Boot sehen können, ohne die Datei zu
  editieren. Es bleibt der einzige Env-Schalter; Speicher und Kerne stehen wie
  in den anderen zwei Blöcken fest.
- `vb.customize` auf `--clipboard-mode disabled`,
  `--drag-and-drop disabled`: eine
  Detonationskammer teilt keine Ablage und keinen Dateitransfer mit dem Host.
  VirtualBox hat diese Werte schon als Standard; sie stehen trotzdem da, weil
  eine Box sie anders mitbringen kann.
- `vb.customize` auf `--nested-hw-virt off` — das Gegenstück zu
  `hv.enable_virtualization_extensions = false`.
- Keine Platten-, Audio- oder Netzwerkänderung: NAT bleibt, die Plattengröße der
  Box bleibt.

**Außerhalb der Provider-Blöcke**, und damit für beide x64-Pfade:

- **`host_ip: "127.0.0.1"` an allen Service-Forwards.** Unter Hyper-V ändert das
  nichts (dort gibt es kein Forwarding), unter VirtualBox ist es die eine
  sicherheitsrelevante Zeile des Umbaus: ohne sie hängen 5000, 8000, 8080, 1337,
  9000 und 8888 am LAN, und die Web-UI hat keinen Login.
- **Ein Forward 3389 → 53389 mit `id: "rdp"`**, damit `make rdp` ein Ziel hat.
  53389 ist der Port, den `Vagrantfile.utm` schon nimmt — danach sagen alle drei
  Pfade dasselbe.
- **Kein `auto_correct`** auf den Service-Ports: ein stillschweigend
  verschobener Port macht `make open` zur Lüge. Eine Kollision soll laut
  scheitern und steht in `troubleshooting.md`. (Den WinRM-Forward legt Vagrant
  für VirtualBox selbst, mit Korrektur.)
- **Der Kommentar über dem abgeschalteten Shared Folder wird umgeschrieben.** Er
  sagt heute „Hyper-V doesn't support vboxsf“ — ein Workaround. Unter VirtualBox
  ist es eine Regel: das Repository wird nicht in eine Maschine gemountet, die
  Malware ausführt.

**Makefile:** `PROVIDER` und `VAGRANT_FILE` werden mit `?=` gesetzt, damit ein
Host sie überschreiben kann (`PROVIDER=virtualbox VAGRANT_FILE=Vagrantfile make up`
auf einem Intel-Mac). Der Linux-Zweig bekommt `virtualbox`. Der Kopfkommentar
sagt, was gilt. `make help` druckt Provider und Plattform schon.

**make.ps1:** ein Parameter `-Provider` mit `ValidateSet('hyperv','virtualbox')`,
Standard `hyperv`, von `up` benutzt und in der Hilfe gedruckt. Die Dev-Ziele
bleiben, wie sie sind, und die Grenze wird benannt statt verdeckt: sie brauchen
eine routbare Gast-IP, die VirtualBox-NAT nicht hat — auf Windows mit VirtualBox
gehen Deploys über die Makefile-Ziele (Git Bash, WSL) oder über ein Netz, das
der Nutzer selbst hinzufügt. Ein Host-only-Adapter oder ein `--vm-port` für
`deploy-utm.py` wäre die Lösung und ist hier nicht im Umfang.

**`scripts/check-prerequisites.sh`:** Das Skript bricht heute auf allem außer
Darwin ab. Es bekommt oben eine Weiche; der Darwin-Zweig bleibt Zeile für Zeile,
wie er ist. Der Linux-Zweig prüft VirtualBox (`VBoxManage --version`), das
geladene Kernel-Modul `vboxdrv`, die Mitgliedschaft in `vboxusers`, Vagrant,
Platte ≥ 30 GB (x64-Gast, nicht 80), RAM (16 GB empfohlen, 8 GB Minimum) und
dieselben Projektdateien, nur mit `Vagrantfile` statt `Vagrantfile.utm`. Die Box
ist **kein** Fehler: `vagrant up` zieht sie selbst, also eine Notiz. Ist Secure
Boot an und das Modul nicht geladen, wird genau das gesagt — ein unsigniertes
`vboxdrv` lädt dort nicht. `--fix` **druckt** auf Linux die Befehle statt sie
auszuführen: welches Headers-Paket gilt, hängt am laufenden Kernel
(`linux-headers`, `linux-lts-headers`, `linux-zen-headers`), `vboxusers` wirkt
erst nach erneuter Anmeldung, und Vagrant kommt aus dem AUR. Die Zusammenfassung
am Ende nennt nicht mehr `build-box-macos.sh`, wenn der Host Linux ist.

**Doku** (keine neue Seite):

- `docs/setup.md`: dritte Zeile in der Plattform-Tabelle (Linux x86_64 /
  VirtualBox / x86_64 / `Vagrantfile` / nativ), ein Abschnitt „Linux Host
  (VirtualBox)“ mit den Arch-Paketen, `vboxusers`, Modul und Secure Boot, dem
  AUR-Hinweis für Vagrant, und dem, was die VM erkennbar macht. Im
  Windows-Abschnitt ein Satz, dass VirtualBox dort über `-Provider virtualbox`
  geht, mit der benannten Grenze. Die vorhandenen Überschriften bleiben, weil
  ein Test jede alte README-Überschrift sucht.
- `docs/installation.md`: eine Linux-Zeile im „Option B“-Block. Die
  Make-Tabelle bleibt unverändert, weil kein Ziel hinzukommt.
- `docs/troubleshooting.md`: belegter Host-Port, `vboxdrv` nicht geladen, Secure
  Boot, und wohin `vagrant rdp` zeigt.
- `README.md`: der Abschnitt „Platform support“ nennt drei Hosts statt zwei,
  dazu ein VirtualBox-Badge. Unter 500 Zeilen, neun Abschnitte in Reihenfolge.

**Tests:** eine neue Datei `tests/test_providers.py`, weil der Stoff über
Vagrantfile, Makefile, make.ps1, Prerequisites-Skript und vier Doku-Seiten
reicht und in keine der bestehenden Dateien gehört. Sie hält fest: beide
Provider-Blöcke stehen in `Vagrantfile` und die Hyper-V-Werte sind unverändert;
jeder Service-Port bindet auf `127.0.0.1`; 3389 ist mit `id: "rdp"` auf denselben
Host-Port wie im UTM-File gelegt; der VirtualBox-Block setzt Namen, Speicher,
Kerne, Linked Clone und die drei `modifyvm`-Werte, und benutzt kein Flag
außerhalb der geprüften Liste; der Linux-Zweig des Makefiles wählt `Vagrantfile`
und `virtualbox`, beide überschreibbar; make.ps1 nimmt `-Provider virtualbox`
und gibt ihn an `vagrant up`; `check-prerequisites.sh` bricht auf Linux nicht
mehr ab und nennt dort VBoxManage, `vboxdrv`, `vboxusers` und Vagrant, während
der Darwin-Zweig seine QEMU-Punkte behält; die Doku-Seiten und der README nennen
den Linux-Pfad. Dass die sechs Parity-Stellen **nicht** angefasst werden, ist
der Beweis, dass Ansatz 1 gehalten hat.

## Was offen bleibt und zum Builder gehört

- Wortlaut und Testnamen, die Reihenfolge innerhalb der neuen Doku-Abschnitte,
  und ob `troubleshooting.md` einen eigenen Abschnitt bekommt oder Einträge in
  bestehenden.
- Die genauen `pacman`-Zeilen, die `--fix` druckt (inklusive der Frage, ob es den
  laufenden Kernel nennt, statt die drei Varianten aufzuzählen).
- Ob der Linux-Zweig des Prerequisites-Skripts auf Nicht-Arch-Distributionen
  die Paketnamen weglässt und nur die Programme prüft.

## Was nachgemessen wurde

| Behauptung | Quelle, am 2026-12-09 |
|---|---|
| Die Box hat einen `virtualbox`-Provider für amd64 | Box-API, `gusztavvargadr/windows-11` 2607.1.0 |
| `virtualbox` 7.2.22 und `virtualbox-host-dkms` in Arch `extra`, `virtualbox-host-modules-arch` weg | archlinux.org Paket-API |
| Vagrant nur im AUR (2.4.9-1) | archlinux.org Paket-API (leer), AUR-RPC |
| `--clipboard-mode`, `--drag-and-drop`, `--nested-hw-virt` seit 7.0; `--clipboard-file-transfers` erst ab 7.1 und nur für win/linux | `VBoxManageModifyVM.cpp` und `Config.kmk`, v7.0.0/v7.0.6/v7.1.0/v7.2.22 (Review) |
| `vagrant rdp` sucht bei 127.0.0.1 den Forward auf 3389 | Vagrant, `plugins/commands/rdp/command.rb` |
| Der Linux-Zweig des Makefiles setzt heute `hyperv` | `Makefile`, Zeilen 48–53 |
| Die sechs Parity-Stellen über beide Vagrantfiles | `tests/test_tool_update_scripts.py`, `tests/test_driver_scripts.py` |
| README < 500 Zeilen, neun Abschnitte, Doku-Kette und Index getestet | `tests/test_docs.py` |
| Box mit Guest Additions (Packer hängt keine ISO ein, Chef installiert sie) | `gusztavvargadr/packer`, `src/windows/source.virtualbox.pkr.hcl`, `src/windows/chef/cookbooks/gusztavvargadr_packer_windows/recipes/initialize.rb`, `docs/site/images/windows-11/25h2-enterprise/index.md` (vor dem Merge) |
| Blocklisten-Regel nur für Publisher `innotek GmbH`, keine vbox-Dateinamen-Regel | `prebuilt/loldrivers/policy.xml` (bei der Umsetzung) |
| Vagrant treibt VirtualBox 7.1 ab 2.4.2, 7.2 ab 2.4.9 | `plugins/providers/virtualbox/driver/meta.rb`, Tags v2.4.1–v2.4.9 (bei der Umsetzung) |
| KVM hält VT-x ab Kernel 6.12; VirtualBox 7.2.2 teilt es ab Kernel 6.16 | VirtualBox-Changelog 7.2.2, GitHub-Issues #139/#188 (bei der Umsetzung) |
