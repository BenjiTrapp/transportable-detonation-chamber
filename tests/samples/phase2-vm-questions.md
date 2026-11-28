# VM questions collected from the ledger (German) and task reports

## Goal minimum (must be measured)
- DHCP round trip (read_addressing/restore_addressing via a session) leaves the lease intact
- after a session AND after a forced abort (Web UI killed mid-session, restarted via deploy path): no 198.18 address, no isolation rule TDC-NET-ISOLATE, no session CA in LocalMachine Root
- web UI :9000 and WinRM :5985 reachable throughout
- an isolated session yields a report with HTTP, HTTPS and DNS events and a capture.pcap readable by analyze_pcap

## Ledger excerpts

--- progress.md lines 80,85
Ruling 87: dass nichts auf Windows lief, ist erwartet und kein Mangel — der
  Entwurf ist absichtlich host-pruefbar. Die eine VM-Pruefung, die noetig
  bleibt: read_addressing/restore_addressing als Rundreise darf eine
  DHCP-Lease nicht anfassen. Gehoert in die Endverifikation, nicht in Task 1.
  Kosten bei Irrtum: ein Adapter, der nach einer Session anders konfiguriert
  ist als vorher — genau der Fehler, der diese VM schon einmal gekostet hat.

--- progress.md lines 113,117
Task 1: minor (deferred): _rule_spec akzeptiert remote_port/local_port ohne
  protocol tcp/udp — New-NetFirewallRule lehnt das erst auf der VM ab.
Task 1: minor (deferred): best-effort ipconfig /renew laeuft durch den
  90-s-Timeout von run_powershell; ohne DHCP-Server blockiert der Stop-Pfad
  bis zu 90 s.

--- progress.md lines 290,296
  Gruppenrichtlinie, die die Firewall abschaltet oder AllowLocalFirewallRules
  auf False setzt, meldet effective=True, waehrend die Regel nichts beisst.
Task 3: minor (deferred): Get-NetConnectionProfile laeuft direkt nachdem der
  Adapter statisch gesetzt wurde, wo Windows das Netz noch identifiziert —
  auf Maschinen mit abgeschaltetem Profil kann das zu unnoetigen
  Verweigerungen fuehren. Auf der VM zu pruefen.
Ruling 99: ein stop() waehrend start() noch in _begin ist, und zwei

--- progress.md lines 515,523

NICHT VERGESSEN, am Ende der Phase:
  1. Netzwerk-Baseline auf der VM neu aufnehmen (Schluesselschema 3 aus Phase 1).
  2. Die acht Netzwerk-Gewichte an echten Laeufen kalibrieren — umgesetzt wie
     vorgeschlagen, nie gemessen (Spec-Nachtrag bei der Gewichtstabelle).
  3. Die Windows-Seite von net_system.py ist NIE gelaufen: read_addressing /
     restore_addressing als Rundreise darf eine DHCP-Lease nicht anfassen,
     und die PowerShell-Operationen (profile, firewall, certutil) sind
     ungetestet. Gehoert in die Endverifikation auf der VM.

--- progress.md lines 900,927
  Verbindungsversuch gelesen.
Ruling 141: ob eine von der Firewall geblockte Verbindung ueberhaupt als
  SYN_SENT-Zeile erscheint, ist unbelegt — blockt WFP im ALE-Connect, scheitert
  connect() womoeglich, bevor ein SYN existiert, und Review Focus 1 saehe
  nichts. Entscheidung: der SYN_SENT-Weg bleibt (billig, und fuer 198.18-Ports
  ohne Listener ist er der einzige), Task 11 fragt ihn etwa alle 200 ms ab, und
  ein LEERES blocked_attempts darf im Report nie als "keine festen IPs" stehen,
  sondern als "keine gesehen" mit der Quelle und ihrer unbelegten Sichtbarkeit.
  Auf die VM-Liste am Ende: (a) erscheint ein geblockter connect als SYN_SENT,
  (b) wie lange wiederholt Windows einen abgewiesenen SYN an eine lokale
  198.18-Adresse. Faellt (a) negativ aus, ist der Weg ueber das
  WFP-Audit-Ereignis 5157 (Prozess, Ziel, Port) ein Folge-Task.
  Kosten bei Irrtum: Review Focus 1 bliebe auf der VM blind — deshalb die
  ehrliche Formulierung im Report. Geht in Task 11s Dispatch.
Review Task 9 (Opus, ses_de3201f6bffezZGa6Tjxi3e5wr): Spec ✅, 0 Critical,
  0 Important, 5 Minor — Approved ohne Fix-Runde. Gegenproben: die ctypes-Seite
  gegen die Microsoft-Doku (TCP_TABLE_OWNER_PID_ALL 5, AF_INET 2, 24-Byte-Zeile,
  Port im unteren Halbwort in Netzordnung, 122-Wiederholung) und mit einer von
  Hand im Windows-Layout gebauten Tabelle (7 Zeilen, Muell im oberen Halbwort,
  pid 0xFFFFFFF0, wachsende Tabelle zwischen Aufrufen) — alles exakt
  zurueckgelesen; EIN Parser fuer tcp_owner und syn_sent. Echte Klienten auf
  4444/7443/9001/6667/31337, 196 MB auf einer Verbindung bei 9,3 MB Spitze,
  NTPv4-Antwort, die ein Klient annimmt (LI 0, Modus 4, Stratum 1, origin =
  transmit des Klienten).
  Doku-Befund zu Ruling 141: ALE_AUTH_CONNECT_V4 greift bei connect(), BEVOR
  ein SYN auf die Leitung geht; ob die Zeile trotzdem SYN_SENT zeigt, ist nicht
  dokumentiert. Bleibt VM-Frage (a); 5157 ist der dokumentierte Rueckfall.
Task 9: minor (deferred): eine einzelne Nachricht ergibt framing "unknown" statt

--- progress.md lines 1160,1166
  eine fehlende Regel. Fake so streng wie Windows. Kosten bei Irrtum: keiner.
Ruling 156 (Minor 1): Nicht-DNS-UDP mit der geteilten Adresse als Ziel bleibt
  in Phase 2 eine BENANNTE Luecke (Report und session.log), kein stiller
  Fehler. WSARecvMsg ueber ctypes (IP_PKTINFO) ist ein Folge-Task, weil er
  ohne VM nicht pruefbar ist. Auf die VM-Liste. Kosten bei Irrtum: ein
  UDP-C2-Name verliert im pcap die Verbindung zu seiner Adresse.
Task 11b: minor (deferred): ein gescheiterter aktiver Dial laesst den

--- progress.md lines 1179,1184
VM-LISTE ERGAENZT: 0.0.0.0 und skipassource-Adressen (getsockname), 127.0.0.1:53
  bindbar, welche UDP-Ports W32Time/NetBT/IKEEXT/SSDP halten (NTP antwortet auf
  einem Standard-Gast wohl nie), Rueckgabe der Regelabfrage bei fehlender Regel,
  Rebind nach nie lesendem Klienten, Quelladresse von UDP an die eigene
  198.18-Adresse, aktiver FTP-Dial unter der Regel.
Task 11b: fix round 1/5 (I1-I3 + Ruling 156 addressed; commits 21bf911..a149a7f)

--- progress.md lines 1412,1415
VM-LISTE ERGAENZT: Sysmon EID 3 fuer lokale 198.18-Verbindungen und fuer UDP an
  den lokalen DNS; Schreibverzoegerung von EID 3 gegen die Lesung beim Stop;
  Initiated/SourcePort/DestinationIp der Sample-Zeile; zwei Tabellenzeilen je
  lokaler Verbindung waehrend des accept.

--- progress.md lines 1422,1423
VM-LISTE ERGAENZT: wevtutil qe ohne Treffer → Exit 0? /rd:false mit Zeitfilter;
  BOM in UTF-16-stderr.

--- task-11b-report.md: Windows facts
## Windows facts relied on (none measured on the VM)

1. **Listening on 0.0.0.0 receives connections to the secondary 198.18 addresses.** This is the spec's claim (Approach A).
   The accepted socket's `getsockname()` gives the 198.18 address the guest dialled, and that address is checked
   against the range and passed to the servers. *Unverified here; host tests use 127.0.0.0/8.*
2. **Socket options.**
   - Windows gets `SO_EXCLUSIVEADDRUSE` and never `SO_REUSEADDR`. With `SO_REUSEADDR`, another socket can take over
     a bound port. A socket without either can be taken over too: a sample with `SO_REUSEADDR` would get our
     connections. `SO_EXCLUSIVEADDRUSE` also turns "held by someone else (specific or wildcard)" into a failed bind,
     which is reported.
   - POSIX gets `SO_REUSEADDR` on TCP only, for back-to-back sessions with ports in TIME_WAIT.
   - Source: learn.microsoft.com, "Using SO_REUSEADDR and SO_EXCLUSIVEADDRUSE", fetched for this task.
   - **Known risk from that page:** "if a listening socket with SO_EXCLUSIVEADDRUSE set accepts a connection and is
     then subsequently closed, another socket (also with SO_EXCLUSIVEADDRUSE) cannot bind to the same port ... until
     the original connection becomes inactive". A second session started right after a first may then fail to bind
     ports whose connections are still closing. That failure is reported, not silent.
   - *VM check:* back-to-back sessions, and whether prebound ports bind the second time.
3. **Ports the machine serves are never bound:** WinRM 5985/5986, SMB/RPC 135/139/445, RDP 3389, and the web UI
   (`WEBUI_PORT`, default 9000).
   - A SYN-SENT row to 198.18.x:5985 would otherwise make an on-demand wildcard listener. Whether http.sys's 5985
     would make that bind fail is not documented to my knowledge, so the port is excluded outright.
   - Port 9001 (Tor) stays prebound, as in Task 8's list.
4. **Port 53 on 127.0.0.1 next to the DNS Client service.**
   - Dnscache is a resolver and does not listen on UDP 53 by default.
   - Internet Connection Sharing, Hyper-V/WSL NAT (HNS) or a local DNS server can hold 53, wildcard or on another
     address. With `SO_EXCLUSIVEADDRUSE` our specific bind then fails (wildcard holder) or succeeds (holder on another
     specific address).
   - A failure is logged and named in `failed`, and the session runs with nothing answering DNS.
   - *Unverified on the VM.*
5. **FTP passive ports 50000-50999 lie inside Windows' dynamic range (49152-65535).**
   - An outgoing connection on such a local port holds it specifically, so our exclusive wildcard bind fails.
     `listen_passive` then returns False and FtpServer answers 425 (Ruling 134). The client does not retry another
     port.
   - Passive ports are never port-mapped, because the 227 names them.
   - At most 64 passive listeners are open at once. Each serves one connection, or is closed after 60 s.
6. **The isolation-rule check uses `Get-NetFirewallRule -Name TDC-NET-ISOLATE`** (persistent store), through the
   existing `-EncodedCommand` script.
   - A rule removed or disabled by `netsh advfirewall` / `Remove-NetFirewallRule` / `Disable-NetFirewallRule` reads as
     False.
   - A GPO-store rule is not looked at.
   - Each poll starts PowerShell (about 0.3-1 s of CPU), which is why it runs every 5 s.
   - *The script change itself was not run on Windows.*
7. **UDP local address.** Python on Windows has no `recvmsg`, so a datagram's destination address is unknown on a
   wildcard socket.
   - Non-DNS UDP is recorded as sent to the shared address, and `UDP_ADDRESS_NOTE` says so in the report.
   - Datagrams whose source is not loopback, the accept range or the guest's address are dropped and counted
     (`from_outside`), so a LAN host is not answered.
   - The source address Windows picks when the guest sends to its own 198.18 address is assumed to be on the machine.
     *Unverified.*
8. **Active FTP dial.**
   - The dial goes from the endpoint's 198.18 address to the guest's own address, so it is local traffic. I rely on
     the isolation rule (outbound block of remote addresses outside 198.18/15) not applying to it, because Windows
     Firewall does not filter loopback-path traffic. *Unverified.*
   - Its own SYN-SENT row is skipped by `own_pids` and `guest_ips`.
9. **The SYN-SENT visibility questions of Ruling 141 (a)/(b) are unchanged:** polled at 200 ms, not measured.


--- task-15-report.md: Windows facts
## Windows facts unverified

- `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` + `QueryFullProcessImageNameW` on the sample's process from an
  elevated TDC (expected to work; protected processes may refuse → pid kept, process "").
- That a sample's connection to a secondary 198.18 address shows up in `GetExtendedTcpTable` as a row with the guest
  address as local end while our thread runs (both ends are local; two rows expected per Task 1 / Ruling 88).
- That Sysmon logs EID 3 for this local traffic at all (configs often exclude loopback/local or whole images), that
  `Initiated` is "true" on the sample's record, and the field names (`SourcePort`, `DestinationIp`, ...,
  `DestinationHostname`). `TimeCreated/@SystemTime` filtering in wevtutil XPath with millisecond ISO strings.
- Sysmon's `UtcTime` vs the capture's timestamps within 5 s (both wall clock on the same machine).

---

# Fix report, round 1 (Critical 1, Important 1-3 / Ruling 164)

Commits:
- 196a9e5 fix(net): connections that reuse one four-tuple each get their own owner, a UDP lookup to port 53 is never correlated to the DNS Client, and a Sysmon read cut at its cap leaves the connections past its end uncorrelated with that reason
- 8016a92 fix(net): the Sysmon reader raises when wevtutil fails, reads oldest first, and says where it was cut when it reaches its cap


--- task-16-report.md: Windows facts
## Windows facts unverified

- The LISTEN rows of 9000, 8000, 8080, 1337 and 8888 name the owning service's pid in `GetExtendedTcpTable` from an
  elevated TDC. Also unverified: that the Detonator API, LitterBox and theZoo listen on 0.0.0.0 or 127.0.0.1 with
  those ports, which is what the app's defaults and the install scripts say.
- Sysmon's EID 8 carries `source_pid`, `target_pid` and a timestamp as `_read_sysmon_events` parses them, and the
  sample's ProcessCreate `Hashes` contains `SHA256=<HEX>` when the Sysmon config hashes SHA256.
- That NCSI, Windows Update and Defender connections are attributed by the table to svchost or MsMpEng. If they are
  unattributed, a housekeeping name without a process is "unattributed" (by the rule above) and counts toward the
  incomplete reason.


--- task-19-report.md: Windows facts
## Windows facts unverified

- `firewall_rule_state` on a fresh boot before the adapter has a connection profile: assumed to answer
  present/absent; if it raises, recovery removes the rule blind (harmless).
- That `restore_addressing` with the note's DHCP state right after boot (adapter static from the dead session) gets
  the lease back as at a stop.
- That the background thread at web UI start runs while the scheduled task's process has the rights a session has
  (it is the same process, so assumed yes).

