# ============================================================================
# Transportable Detonation Chamber - Makefile
# Cross-platform management for the Vagrant VM and Web UI
#
# macOS/Linux: Use this Makefile directly (make <target>)
# Windows:     Use make.ps1 instead (.\make.ps1 <target>) or install GNU Make 4+
#
# Usage:
#   make help         Show all available targets
#   make prerequisites Check system requirements
#   make build        Full Mac setup: prerequisites + build VM (recommended)
#   make install      Install dependencies locally (no VM needed)
#   make run          Run the Web UI locally
#   make up           Build and start the VM
#   make halt         Stop the VM gracefully
#   make destroy      Delete the VM completely
#   make ssh          SSH into the VM
#   make status       Show VM and service status
#   make deploy       Sync webui files to the running VM
#   make open         Open the Web UI in your browser
#   make restart      Restart the Web UI service
#   make logs         Tail Web UI logs from the VM
#   make test         Submit a test sample and verify pipeline
#   make docs         Build the offline wiki (webui/static/wiki.html)
#   make site         Build the documentation website (site/)
#   make site-serve   Serve the built website locally
#   make clean        Destroy VM and remove local Vagrant artifacts
#
# Prerequisites:
#   macOS:  Run 'make prerequisites-fix' to install automatically
#   Linux:  Vagrant + VirtualBox >= 7 ('make prerequisites' says what is missing)
#
# Provider: macOS picks Vagrantfile.utm + qemu, Linux Vagrantfile + virtualbox.
#   Both can be overridden, e.g. on an Intel Mac:
#     make up PROVIDER=virtualbox VAGRANT_FILE=Vagrantfile
#
# Deploy modes:
#   Dev targets (deploy, restart, logs, services, status) auto-detect whether
#   the VM is Vagrant-managed or a UTM VM reached over WinRM. On Apple Silicon
#   the UTM path is used automatically. Override / configure with:
#     make deploy DEPLOY_MODE=utm UTM_VM_IP=192.168.64.4 UTM_USER=vagrant UTM_PASS=vagrant
# ============================================================================

.DEFAULT_GOAL := help

UNAME_S := $(shell uname -s)
ifeq ($(UNAME_S),Darwin)
    PLATFORM       := macos
    VAGRANT_FILE   ?= Vagrantfile.utm
    PROVIDER       ?= qemu
    OPEN_CMD       := open
else
    PLATFORM       := linux
    VAGRANT_FILE   ?= Vagrantfile
    PROVIDER       ?= virtualbox
    OPEN_CMD       := xdg-open
endif

VM_IP          ?= 127.0.0.1
WEBUI_URL      := http://$(VM_IP):9000

# The documentation website: the build folder (git-ignored) and the port the
# local preview listens on.
SITE_DIR       ?= site
SITE_PORT      ?= 8099

export VAGRANT_VAGRANTFILE := $(VAGRANT_FILE)

# --- Deploy mode (Vagrant vs UTM/WinRM) --------------------------------------
# The macOS Apple Silicon path runs the VM under UTM (managed over WinRM), not
# Vagrant, so `vagrant upload`/`vagrant winrm` do not apply there. DEPLOY_MODE
# auto-detects: a running Vagrant VM => vagrant, otherwise => utm.
#   Override with:  make deploy DEPLOY_MODE=utm
#   UTM connection: UTM_VM_IP / UTM_USER / UTM_PASS
DEPLOY_MODE    ?= auto
UTM_VM_IP      ?= 192.168.64.4
UTM_USER       ?= vagrant
UTM_PASS       ?= vagrant
UTM_VM         ?= Transportable Detonation Chamber
# The VirtualBox VM workbench-prep acts on: vb.name in the Vagrantfile
VBOX_VM        ?= DetonationChamber
UTM_DEPLOY     := python3 scripts/deploy-utm.py --vm-ip $(UTM_VM_IP) --vm-user $(UTM_USER) --vm-pass $(UTM_PASS)

# Shell snippet that echoes the effective mode ("vagrant" or "utm").
DETECT_MODE    = if [ "$(DEPLOY_MODE)" != "auto" ]; then echo "$(DEPLOY_MODE)"; \
	elif vagrant status 2>/dev/null | grep -qi 'running'; then echo vagrant; \
	else echo utm; fi

# ============================================================================

.PHONY: help
help:
	@echo ""
	@echo "  Transportable Detonation Chamber"
	@echo "  ================================"
	@echo "  Platform: $(PLATFORM)  Provider: $(PROVIDER)  VM: $(VM_IP)"
	@echo ""
	@echo "  Setup:"
	@echo "    make setup           Full Mac setup: UTM + provisioning (recommended)"
	@echo "    make prerequisites   Check/install all prerequisites"
	@echo "    make build           Mac VM build via Vagrant/QEMU (experimental)"
	@echo ""
	@echo "  Tests:"
	@echo "    make unit-test       Unit tests (no VM needed); make test submits a sample to the VM"
	@echo ""
	@echo "  Documentation:"
	@echo "    make docs            Build the offline wiki -> webui/static/wiki.html"
	@echo "    make site            Build the documentation website -> $(SITE_DIR)/ (builds the wiki too)"
	@echo "    make site-serve      Build it and serve it on http://localhost:$(SITE_PORT)/"
	@echo ""
	@echo "  MCP:"
	@echo "    make mcp-setup       Create mcp/.venv for the MCP server (Claude Code etc.)"
	@echo ""
	@echo "  Local (no VM required):"
	@echo "    make install         Install Python venv + dependencies"
	@echo "    make run             Run the Web UI locally (port 9000)"
	@echo "    make uninstall       Remove local venv"
	@echo ""
	@echo "  VM Lifecycle:"
	@echo "    make up              Build and start the VM"
	@echo "    make halt            Stop the VM gracefully"
	@echo "    make destroy         Destroy the VM (irreversible)"
	@echo "    make reload          Restart the VM (halt + up)"
	@echo "    make provision       Re-run all provisioning scripts"
	@echo "    make provision-webui Re-run webui provisioner only"
	@echo ""
	@echo "  Development:"
	@echo "    make deploy          Sync webui files (HTML/CSS/JS) to VM"
	@echo "    make deploy-app      Sync Flask app.py backend to VM"
	@echo "    make restart         Restart the Web UI service"
	@echo "    make deploy-restart  Deploy files then restart (combo)"
	@echo "    make open            Open Web UI in browser"
	@echo "    make logs            Show recent Web UI logs"
	@echo "    make sysmon-config   Re-apply the Sysmon config in the running VM (sysmon -c, no reinstall)"
	@echo "    make ppl-spike       Measure in the VM whether a PPL grant through kd carries (workbench posture)"
	@echo "    make geoip           Refresh the offline IP-to-country/ASN index (needs internet; adds a blob to git history, refresh rarely)"
	@echo "    make loldrivers      Fetch the DRIVERS tab's catalog + driver blocklist into prebuilt/loldrivers (needs internet)"
	@echo "    make workbench-prep  The host's step before the workbench posture (UTM: steps by hand; Hyper-V: make.ps1)"
	@echo ""
	@echo "  Interaction:"
	@echo "    make ssh             SSH into the VM"
	@echo "    make rdp             Connect via RDP"
	@echo "    make status          Show VM status + service health"
	@echo "    make services        List all service states"
	@echo "    make alerts          Show recent detection alerts"
	@echo "    make test            Submit test sample to verify pipeline (ACK=1: acknowledge the workbench posture)"
	@echo "    make submit FILE=x   Submit a file for detonation (ACK=1: acknowledge the workbench posture)"
	@echo ""
	@echo "  Cleanup:"
	@echo "    make clean           Destroy VM + remove .vagrant"
	@echo "    make clean-all       Also remove cached Vagrant boxes"
	@echo "    make uninstall       Remove local venv"
	@echo ""
	@echo "  Windows users: use .\\make.ps1 <target> instead"
	@echo ""

# --- Local Install (no VM required) ---

.PHONY: prerequisites
prerequisites:
	@echo "[prerequisites] Checking system requirements..."
	@bash scripts/check-prerequisites.sh

.PHONY: prerequisites-fix
prerequisites-fix:
	@echo "[prerequisites] Checking and fixing system requirements..."
	@bash scripts/check-prerequisites.sh --fix

# --- Mac UTM Setup (recommended for Apple Silicon) ---

.PHONY: setup
setup:
ifeq ($(PLATFORM),macos)
	@bash scripts/setup-macos-utm.sh
else
	@echo "[setup] The UTM setup is for macOS Apple Silicon only."
	@echo "  On Windows use: .\\make.ps1 up"
	@echo "  On Linux use:   make up"
endif

# --- Mac VM Build (Vagrant/QEMU, experimental) ---

.PHONY: build
build:
ifeq ($(PLATFORM),macos)
	@echo ""
	@echo "============================================"
	@echo "  Detonation Chamber - Mac VM Build"
	@echo "============================================"
	@echo ""
	@echo "[build] Step 1/4: Checking prerequisites..."
	@bash scripts/check-prerequisites.sh || { echo ""; echo "[build] Prerequisites not met. Run 'make prerequisites-fix' first."; exit 1; }
	@echo ""
	@echo "[build] Step 2/4: Verifying Vagrant box..."
	@if vagrant box list 2>/dev/null | grep -q "win11-arm"; then \
		echo "[build] win11-arm box found."; \
	else \
		echo "[build] ERROR: win11-arm box not found."; \
		echo ""; \
		echo "  You need a Windows 11 ARM64 Vagrant box before building."; \
		echo "  Options:"; \
		echo ""; \
		echo "  A) Import from a .box file:"; \
		echo "     vagrant box add win11-arm /path/to/windows11-arm.box --provider qemu"; \
		echo ""; \
		echo "  B) Build from ISO using Packer:"; \
		echo "     Run 'make prerequisites-fix' to set up the Packer template,"; \
		echo "     then follow the instructions to build and import."; \
		echo ""; \
		echo "  C) Create manually in UTM and package:"; \
		echo "     See Vagrantfile.utm header comments for instructions."; \
		echo ""; \
		exit 1; \
	fi
	@echo ""
	@echo "[build] Step 3/4: Starting VM with QEMU provider..."
	@echo "  Vagrantfile: $(VAGRANT_FILE)"
	@echo "  Provider:    $(PROVIDER)"
	@echo "  Memory:      8 GB"
	@echo "  CPUs:        4 cores"
	@echo "  Disk:        80 GB"
	@echo ""
	@echo "  This will take 30-45 minutes on first run."
	@echo "  The VM will download tools, compile code, and configure services."
	@echo ""
	vagrant up --provider=$(PROVIDER)
	@echo ""
	@echo "[build] Step 4/4: Verifying services..."
	@sleep 10
	@echo ""
	@curl -sf $(WEBUI_URL)/api/status | python3 -m json.tool && echo "[build] Web UI: ONLINE" || echo "[build] Web UI: OFFLINE (may need more time to start)"
	@echo ""
	@echo "============================================"
	@echo "  Build complete!"
	@echo "  Open: $(WEBUI_URL)"
	@echo "  RDP:  make rdp"
	@echo "  Halt: make halt"
	@echo "============================================"
	@echo ""
else
	@echo "[build] This target is for macOS. On Windows use: .\\make.ps1 up"
	@echo "  (The Windows Hyper-V setup uses 'make up' or '.\\make.ps1 up' directly)"
endif

VENV_DIR := webui/.venv
PYTHON   := $(VENV_DIR)/bin/python
PIP      := $(VENV_DIR)/bin/pip

.PHONY: install
install: $(VENV_DIR)/bin/activate
	@echo ""
	@echo "[install] Done. Run 'make run' to start the Web UI locally."
	@echo "  The UI will be available at http://localhost:9000"
	@echo "  Note: Backend services (Rustinel, Fibratus, etc.) won't be available"
	@echo "  locally — the UI will show them as offline. Use 'make up' for full VM."
	@echo ""

# The interpreter the venv is built on has to meet the floor docs/setup.md states
# (Python 3.10+), and a bare `python3` does not have to be it: on macOS it is the
# system 3.9, and a venv built on that mixes real failures with phantom ones.
# Measured on 03.12.2026 on a 3.9 venv: eight tests failed, and exactly one of them
# was the venv's - tests/test_driver_record.py, because typing.get_type_hints cannot
# evaluate `X | None` before 3.10. The other seven were defects of the code and of
# two tests, and the phantom is what made all eight look like somebody else's. So an
# interpreter that meets the floor is chosen, in the order below - a preference and
# not "the newest": with 3.13 and 3.14 on the machine and no 3.12 it takes 3.13.
#
# 3.12 comes first and is not an accident: it is what the CI workflows pin and
# what the guest runs, so a suite that passes here predicts the one that gates a
# pull request. A newer interpreter is taken only when 3.12 is not on the machine;
# it meets the floor, and nothing else here is run on it - except mcp-setup below,
# which prefers 3.13 for its own venv.
$(VENV_DIR)/bin/activate: webui/requirements.txt
	@echo "[install] Creating Python virtual environment..."
	@PY=$$(for p in python3.12 python3.13 python3.14 python3.11 python3.10 python3 python; do \
		command -v $$p >/dev/null 2>&1 && $$p -c 'import sys; sys.exit(sys.version_info < (3, 10))' && { echo $$p; break; }; done); \
	[ -n "$$PY" ] || { echo "[install] no Python >= 3.10 on PATH: this project needs 3.10+ (docs/setup.md), and the tests are run on it"; exit 1; }; \
	echo "[install] using $$PY ($$($$PY -V 2>&1))"; \
	$$PY -m venv $(VENV_DIR)
	@echo "[install] Installing dependencies..."
	$(PIP) install --upgrade pip -q
	$(PIP) install -r webui/requirements.txt -q
	@touch $(VENV_DIR)/bin/activate

.PHONY: run
run:
	@if [ ! -f "$(VENV_DIR)/bin/activate" ]; then \
		echo "Error: Virtual environment not found. Run 'make install' first."; \
		exit 1; \
	fi
	@echo "[run] Starting Detonation Chamber Web UI on http://localhost:9000"
	@echo "[run] Press Ctrl+C to stop"
	@echo ""
	cd webui && ../$(PYTHON) app.py

.PHONY: run-debug
run-debug:
	@if [ ! -f "$(VENV_DIR)/bin/activate" ]; then \
		echo "Error: Virtual environment not found. Run 'make install' first."; \
		exit 1; \
	fi
	@echo "[run-debug] Starting in debug mode (auto-reload on file changes)..."
	cd webui && FLASK_DEBUG=1 ../$(PYTHON) app.py

.PHONY: uninstall
uninstall:
	@echo "[uninstall] Removing virtual environment..."
	rm -rf $(VENV_DIR)
	@echo "[uninstall] Done."

# --- VM Lifecycle ---

.PHONY: up
up:
	vagrant up --provider=$(PROVIDER)

.PHONY: halt
halt:
	vagrant halt

.PHONY: destroy
destroy:
	vagrant destroy -f

.PHONY: reload
reload:
	vagrant reload

.PHONY: provision
provision:
	vagrant provision

.PHONY: provision-webui
provision-webui:
	vagrant provision --provision-with webui,configure

# --- Development ---

.PHONY: deploy
deploy:
	@mode=$$( $(DETECT_MODE) ); echo "[deploy] mode=$$mode"; \
	if [ "$$mode" = "utm" ]; then \
		$(UTM_DEPLOY) --action deploy; \
	else \
		echo "[deploy] Uploading webui files to Vagrant VM..."; \
		vagrant upload webui/templates/index.html C:\\DetonationChamberUI\\templates\\index.html; \
		vagrant upload webui/static/css/style.css C:\\DetonationChamberUI\\static\\css\\style.css; \
		vagrant upload webui/static/css/theme-layout.css C:\\DetonationChamberUI\\static\\css\\theme-layout.css; \
		vagrant upload webui/static/css/theme-cyberpunk.css C:\\DetonationChamberUI\\static\\css\\theme-cyberpunk.css; \
		vagrant upload webui/static/js/app.js C:\\DetonationChamberUI\\static\\js\\app.js; \
		vagrant upload webui/app.py C:\\DetonationChamberUI\\app.py; \
		vagrant upload webui/memory_evidence.py C:\\DetonationChamberUI\\memory_evidence.py; \
		vagrant upload webui/net_analyze.py C:\\DetonationChamberUI\\net_analyze.py; \
		vagrant upload webui/net_baseline.py C:\\DetonationChamberUI\\net_baseline.py; \
		vagrant upload webui/net_behavior.py C:\\DetonationChamberUI\\net_behavior.py; \
		vagrant upload webui/net_ca.py C:\\DetonationChamberUI\\net_ca.py; \
		vagrant upload webui/net_decode.py C:\\DetonationChamberUI\\net_decode.py; \
		vagrant upload webui/net_divert.py C:\\DetonationChamberUI\\net_divert.py; \
		vagrant upload webui/net_dns.py C:\\DetonationChamberUI\\net_dns.py; \
		vagrant upload webui/net_events.py C:\\DetonationChamberUI\\net_events.py; \
		vagrant upload webui/net_evidence.py C:\\DetonationChamberUI\\net_evidence.py; \
		vagrant upload webui/net_flows.py C:\\DetonationChamberUI\\net_flows.py; \
		vagrant upload webui/net_http.py C:\\DetonationChamberUI\\net_http.py; \
		vagrant upload webui/net_mail_ftp.py C:\\DetonationChamberUI\\net_mail_ftp.py; \
		vagrant upload webui/net_pcap.py C:\\DetonationChamberUI\\net_pcap.py; \
		vagrant upload webui/net_raw.py C:\\DetonationChamberUI\\net_raw.py; \
		vagrant upload webui/net_resolve.py C:\\DetonationChamberUI\\net_resolve.py; \
		vagrant upload webui/net_rules.py C:\\DetonationChamberUI\\net_rules.py; \
		vagrant upload webui/net_answers.py C:\\DetonationChamberUI\\net_answers.py; \
		vagrant upload webui/net_servers.py C:\\DetonationChamberUI\\net_servers.py; \
		vagrant upload webui/net_mail.py C:\\DetonationChamberUI\\net_mail.py; \
		vagrant upload webui/net_catchall.py C:\\DetonationChamberUI\\net_catchall.py; \
		vagrant upload webui/net_session.py C:\\DetonationChamberUI\\net_session.py; \
		vagrant upload webui/net_runner.py C:\\DetonationChamberUI\\net_runner.py; \
		vagrant upload webui/net_listen.py C:\\DetonationChamberUI\\net_listen.py; \
		vagrant upload webui/net_system.py C:\\DetonationChamberUI\\net_system.py; \
		vagrant upload webui/net_tls.py C:\\DetonationChamberUI\\net_tls.py; \
		vagrant upload webui/net_cut.py C:\\DetonationChamberUI\\net_cut.py; \
		vagrant upload webui/net_record.py C:\\DetonationChamberUI\\net_record.py; \
		vagrant winrm -c "New-Item -ItemType Directory -Path C:\\DetonationChamberUI\\rules\\network -Force | Out-Null"; \
		vagrant upload rules/network/default.yaml C:\\DetonationChamberUI\\rules\\network\\default.yaml; \
		vagrant upload webui/syscall_baseline.py C:\\DetonationChamberUI\\syscall_baseline.py; \
		vagrant upload webui/syscall_scan.py C:\\DetonationChamberUI\\syscall_scan.py; \
		vagrant upload webui/syscall_rules.py C:\\DetonationChamberUI\\syscall_rules.py; \
		vagrant upload webui/syscall_signatures.json C:\\DetonationChamberUI\\syscall_signatures.json; \
		vagrant upload webui/win32_to_nt.py C:\\DetonationChamberUI\\win32_to_nt.py; \
		vagrant upload webui/win32_to_nt.json C:\\DetonationChamberUI\\win32_to_nt.json; \
		vagrant upload webui/binary_graph.py C:\\DetonationChamberUI\\binary_graph.py; \
		vagrant upload webui/binary_graph_query.py C:\\DetonationChamberUI\\binary_graph_query.py; \
		vagrant upload webui/minidump_analysis.py C:\\DetonationChamberUI\\minidump_analysis.py; \
		vagrant upload webui/pipe_analysis.py C:\\DetonationChamberUI\\pipe_analysis.py; \
		vagrant upload webui/pipe_signatures.json C:\\DetonationChamberUI\\pipe_signatures.json; \
		vagrant upload webui/pipe_backends.py C:\\DetonationChamberUI\\pipe_backends.py; \
		vagrant upload webui/pipe_proxy.py C:\\DetonationChamberUI\\pipe_proxy.py; \
		vagrant upload webui/log_search.py C:\\DetonationChamberUI\\log_search.py; \
		vagrant upload webui/log_store.py C:\\DetonationChamberUI\\log_store.py; \
		vagrant upload webui/dashboards.py C:\\DetonationChamberUI\\dashboards.py; \
		vagrant upload webui/run_trees.py C:\\DetonationChamberUI\\run_trees.py; \
		vagrant upload webui/win_procs.py C:\\DetonationChamberUI\\win_procs.py; \
		vagrant upload webui/ppl_kd.py C:\\DetonationChamberUI\\ppl_kd.py; \
		vagrant upload webui/ppl_helper.py C:\\DetonationChamberUI\\ppl_helper.py; \
		vagrant upload webui/rizin_sessions.py C:\\DetonationChamberUI\\rizin_sessions.py; \
		vagrant upload webui/rizin_emulation.py C:\\DetonationChamberUI\\rizin_emulation.py; \
		vagrant upload webui/tool_updates.py C:\\DetonationChamberUI\\tool_updates.py; \
		vagrant upload webui/firewall.py C:\\DetonationChamberUI\\firewall.py; \
		vagrant upload webui/firewall_fetch.py C:\\DetonationChamberUI\\firewall_fetch.py; \
		vagrant upload webui/firewall_rules.py C:\\DetonationChamberUI\\firewall_rules.py; \
		vagrant upload webui/firewall_rules.ps1 C:\\DetonationChamberUI\\firewall_rules.ps1; \
		vagrant upload webui/firewall_store.py C:\\DetonationChamberUI\\firewall_store.py; \
		vagrant upload webui/geoip.py C:\\DetonationChamberUI\\geoip.py; \
		vagrant upload webui/driver_policy.py C:\\DetonationChamberUI\\driver_policy.py; \
		vagrant upload webui/driver_catalog.py C:\\DetonationChamberUI\\driver_catalog.py; \
		vagrant upload webui/driver_inventory.py C:\\DetonationChamberUI\\driver_inventory.py; \
		vagrant upload webui/driver_record.py C:\\DetonationChamberUI\\driver_record.py; \
		vagrant upload webui/edr_agents.py C:\\DetonationChamberUI\\edr_agents.py; \
		vagrant upload webui/kd_session.py C:\\DetonationChamberUI\\kd_session.py; \
		vagrant upload webui/kd_probe.py C:\\DetonationChamberUI\\kd_probe.py; \
		vagrant upload webui/ppl_grant.py C:\\DetonationChamberUI\\ppl_grant.py; \
		vagrant upload webui/edr_system.py C:\\DetonationChamberUI\\edr_system.py; \
		vagrant upload webui/driver_static.py C:\\DetonationChamberUI\\driver_static.py; \
		vagrant upload webui/driver_code.py C:\\DetonationChamberUI\\driver_code.py; \
		vagrant upload webui/driver_posture.py C:\\DetonationChamberUI\\driver_posture.py; \
		vagrant winrm -c "New-Item -ItemType Directory -Force -Path C:\\DetonationChamberUI\\data,C:\\DetonationChamberUI\\static\\data | Out-Null" >/dev/null; \
		for f in webui/data/* webui/static/data/*; do \
			vagrant upload $$f C:\\DetonationChamberUI\\$$(printf '%s' "$${f#webui/}" | tr / '\\'); \
		done; \
		vagrant upload webui/static/icon.png C:\\DetonationChamberUI\\static\\icon.png || true; \
		if [ -f webui/static/wiki.html ]; then \
			vagrant upload webui/static/wiki.html C:\\DetonationChamberUI\\static\\wiki.html || echo "[deploy] the wiki did not upload; the rest is synced"; \
		else echo "[deploy] no webui/static/wiki.html - build the wiki with: make docs"; fi; \
		for f in scripts/install-*.ps1 scripts/configure-logging.ps1 scripts/tdc-unisolate.ps1 scripts/build-binary-graph.ps1 scripts/set-workbench-mode.ps1; do \
			vagrant upload $$f C:\\tdc\\scripts\\$$(basename $$f); \
		done; \
		echo "[deploy] Done."; \
	fi

# deploy-app is kept for compatibility; both modes now sync app.py in `deploy`.
.PHONY: deploy-app
deploy-app:
	@mode=$$( $(DETECT_MODE) ); \
	if [ "$$mode" = "utm" ]; then \
		$(UTM_DEPLOY) --action deploy; \
	else \
		vagrant upload webui/app.py C:\\DetonationChamberUI\\app.py; \
		vagrant upload webui/memory_evidence.py C:\\DetonationChamberUI\\memory_evidence.py; \
		vagrant upload webui/net_analyze.py C:\\DetonationChamberUI\\net_analyze.py; \
		vagrant upload webui/net_baseline.py C:\\DetonationChamberUI\\net_baseline.py; \
		vagrant upload webui/net_behavior.py C:\\DetonationChamberUI\\net_behavior.py; \
		vagrant upload webui/net_ca.py C:\\DetonationChamberUI\\net_ca.py; \
		vagrant upload webui/net_decode.py C:\\DetonationChamberUI\\net_decode.py; \
		vagrant upload webui/net_divert.py C:\\DetonationChamberUI\\net_divert.py; \
		vagrant upload webui/net_dns.py C:\\DetonationChamberUI\\net_dns.py; \
		vagrant upload webui/net_events.py C:\\DetonationChamberUI\\net_events.py; \
		vagrant upload webui/net_evidence.py C:\\DetonationChamberUI\\net_evidence.py; \
		vagrant upload webui/net_flows.py C:\\DetonationChamberUI\\net_flows.py; \
		vagrant upload webui/net_http.py C:\\DetonationChamberUI\\net_http.py; \
		vagrant upload webui/net_mail_ftp.py C:\\DetonationChamberUI\\net_mail_ftp.py; \
		vagrant upload webui/net_pcap.py C:\\DetonationChamberUI\\net_pcap.py; \
		vagrant upload webui/net_raw.py C:\\DetonationChamberUI\\net_raw.py; \
		vagrant upload webui/net_resolve.py C:\\DetonationChamberUI\\net_resolve.py; \
		vagrant upload webui/net_rules.py C:\\DetonationChamberUI\\net_rules.py; \
		vagrant upload webui/net_answers.py C:\\DetonationChamberUI\\net_answers.py; \
		vagrant upload webui/net_servers.py C:\\DetonationChamberUI\\net_servers.py; \
		vagrant upload webui/net_mail.py C:\\DetonationChamberUI\\net_mail.py; \
		vagrant upload webui/net_catchall.py C:\\DetonationChamberUI\\net_catchall.py; \
		vagrant upload webui/net_session.py C:\\DetonationChamberUI\\net_session.py; \
		vagrant upload webui/net_runner.py C:\\DetonationChamberUI\\net_runner.py; \
		vagrant upload webui/net_listen.py C:\\DetonationChamberUI\\net_listen.py; \
		vagrant upload webui/net_system.py C:\\DetonationChamberUI\\net_system.py; \
		vagrant upload webui/net_tls.py C:\\DetonationChamberUI\\net_tls.py; \
		vagrant upload webui/net_cut.py C:\\DetonationChamberUI\\net_cut.py; \
		vagrant upload webui/net_record.py C:\\DetonationChamberUI\\net_record.py; \
		vagrant winrm -c "New-Item -ItemType Directory -Path C:\\DetonationChamberUI\\rules\\network -Force | Out-Null"; \
		vagrant upload rules/network/default.yaml C:\\DetonationChamberUI\\rules\\network\\default.yaml; \
		vagrant upload webui/syscall_baseline.py C:\\DetonationChamberUI\\syscall_baseline.py; \
		vagrant upload webui/syscall_scan.py C:\\DetonationChamberUI\\syscall_scan.py; \
		vagrant upload webui/syscall_rules.py C:\\DetonationChamberUI\\syscall_rules.py; \
		vagrant upload webui/syscall_signatures.json C:\\DetonationChamberUI\\syscall_signatures.json; \
		vagrant upload webui/win32_to_nt.py C:\\DetonationChamberUI\\win32_to_nt.py; \
		vagrant upload webui/win32_to_nt.json C:\\DetonationChamberUI\\win32_to_nt.json; \
		vagrant upload webui/binary_graph.py C:\\DetonationChamberUI\\binary_graph.py; \
		vagrant upload webui/binary_graph_query.py C:\\DetonationChamberUI\\binary_graph_query.py; \
		vagrant upload webui/minidump_analysis.py C:\\DetonationChamberUI\\minidump_analysis.py; \
		vagrant upload webui/pipe_analysis.py C:\\DetonationChamberUI\\pipe_analysis.py; \
		vagrant upload webui/pipe_signatures.json C:\\DetonationChamberUI\\pipe_signatures.json; \
		vagrant upload webui/pipe_backends.py C:\\DetonationChamberUI\\pipe_backends.py; \
		vagrant upload webui/pipe_proxy.py C:\\DetonationChamberUI\\pipe_proxy.py; \
		vagrant upload webui/log_search.py C:\\DetonationChamberUI\\log_search.py; \
		vagrant upload webui/log_store.py C:\\DetonationChamberUI\\log_store.py; \
		vagrant upload webui/dashboards.py C:\\DetonationChamberUI\\dashboards.py; \
		vagrant upload webui/run_trees.py C:\\DetonationChamberUI\\run_trees.py; \
		vagrant upload webui/win_procs.py C:\\DetonationChamberUI\\win_procs.py; \
		vagrant upload webui/ppl_kd.py C:\\DetonationChamberUI\\ppl_kd.py; \
		vagrant upload webui/ppl_helper.py C:\\DetonationChamberUI\\ppl_helper.py; \
		vagrant upload webui/rizin_sessions.py C:\\DetonationChamberUI\\rizin_sessions.py; \
		vagrant upload webui/rizin_emulation.py C:\\DetonationChamberUI\\rizin_emulation.py; \
		vagrant upload webui/tool_updates.py C:\\DetonationChamberUI\\tool_updates.py; \
		vagrant upload webui/firewall.py C:\\DetonationChamberUI\\firewall.py; \
		vagrant upload webui/firewall_fetch.py C:\\DetonationChamberUI\\firewall_fetch.py; \
		vagrant upload webui/firewall_rules.py C:\\DetonationChamberUI\\firewall_rules.py; \
		vagrant upload webui/firewall_rules.ps1 C:\\DetonationChamberUI\\firewall_rules.ps1; \
		vagrant upload webui/firewall_store.py C:\\DetonationChamberUI\\firewall_store.py; \
		vagrant upload webui/geoip.py C:\\DetonationChamberUI\\geoip.py; \
		vagrant upload webui/driver_policy.py C:\\DetonationChamberUI\\driver_policy.py; \
		vagrant upload webui/driver_catalog.py C:\\DetonationChamberUI\\driver_catalog.py; \
		vagrant upload webui/driver_inventory.py C:\\DetonationChamberUI\\driver_inventory.py; \
		vagrant upload webui/driver_record.py C:\\DetonationChamberUI\\driver_record.py; \
		vagrant upload webui/edr_agents.py C:\\DetonationChamberUI\\edr_agents.py; \
		vagrant upload webui/kd_session.py C:\\DetonationChamberUI\\kd_session.py; \
		vagrant upload webui/kd_probe.py C:\\DetonationChamberUI\\kd_probe.py; \
		vagrant upload webui/ppl_grant.py C:\\DetonationChamberUI\\ppl_grant.py; \
		vagrant upload webui/edr_system.py C:\\DetonationChamberUI\\edr_system.py; \
		vagrant upload webui/driver_static.py C:\\DetonationChamberUI\\driver_static.py; \
		vagrant upload webui/driver_code.py C:\\DetonationChamberUI\\driver_code.py; \
		vagrant upload webui/driver_posture.py C:\\DetonationChamberUI\\driver_posture.py; \
		vagrant winrm -c "New-Item -ItemType Directory -Force -Path C:\\DetonationChamberUI\\data,C:\\DetonationChamberUI\\static\\data | Out-Null" >/dev/null; \
		for f in webui/data/* webui/static/data/*; do \
			vagrant upload $$f C:\\DetonationChamberUI\\$$(printf '%s' "$${f#webui/}" | tr / '\\'); \
		done; \
		vagrant upload scripts/tdc-unisolate.ps1 C:\\tdc\\scripts\\tdc-unisolate.ps1; \
		echo "[deploy-app] app.py, modules, FIREWALL data and tdc-unisolate.ps1 synced."; \
	fi

.PHONY: restart
restart:
	@mode=$$( $(DETECT_MODE) ); echo "[restart] mode=$$mode"; \
	if [ "$$mode" = "utm" ]; then \
		$(UTM_DEPLOY) --action restart; \
	else \
		vagrant winrm -c "Get-CimInstance Win32_Process -Filter 'Name LIKE ''python%'' AND CommandLine LIKE ''% app.py%''' | Invoke-CimMethod -MethodName Terminate | Out-Null; Start-Sleep 2; Start-ScheduledTask -TaskName DetonationChamberUI; Start-Sleep 3; Write-Host ('Web UI: ' + (Get-ScheduledTask -TaskName DetonationChamberUI).State)"; \
	fi

.PHONY: deploy-restart
deploy-restart: deploy restart

.PHONY: open
open:
	$(OPEN_CMD) $(WEBUI_URL)

.PHONY: logs
logs:
	@mode=$$( $(DETECT_MODE) ); \
	if [ "$$mode" = "utm" ]; then \
		$(UTM_DEPLOY) --action logs; \
	else \
		vagrant winrm -c "if (Test-Path C:\\DetonationChamberUI\\webui.log) { Get-Content C:\\DetonationChamberUI\\webui.log -Tail 50 } else { Write-Host 'No log file'; Get-ScheduledTask -TaskName DetonationChamberUI | Format-List State,LastRunTime,LastTaskResult }"; \
	fi

# The TDC post-processing of the Sysmon config (pipe events, the FIREWALL tab's
# connections, the web UI's own queries left out of ProcessCreate) for a VM that
# runs already: install-sysmon.ps1 -ConfigOnly rewrites the config in place and
# applies it with sysmon -c, without reinstalling Sysmon or provisioning again.
.PHONY: ppl-spike
ppl-spike:  ## Run the PPL spike in the VM (workbench posture; see docs/kernel-views.md)
	@mode=$$( $(DETECT_MODE) ); echo "[ppl-spike] mode=$$mode"; \
	if [ "$$mode" = "utm" ]; then \
		$(UTM_DEPLOY) --action ppl-spike; \
	else \
		vagrant upload scripts/spike-ppl-kd.py C:\\tdc\\scripts\\spike-ppl-kd.py && \
		vagrant winrm -c "& C:\\DetonationChamberUI\\venv\\Scripts\\python.exe C:\\tdc\\scripts\\spike-ppl-kd.py; exit \$$LASTEXITCODE"; \
	fi

.PHONY: sysmon-config
sysmon-config:
	@mode=$$( $(DETECT_MODE) ); echo "[sysmon-config] mode=$$mode"; \
	if [ "$$mode" = "utm" ]; then \
		$(UTM_DEPLOY) --action sysmon-config; \
	else \
		vagrant upload scripts/install-sysmon.ps1 C:\\tdc\\scripts\\install-sysmon.ps1 && \
		vagrant winrm -c "powershell -NoProfile -ExecutionPolicy Bypass -File C:\\tdc\\scripts\\install-sysmon.ps1 -ConfigOnly; exit \$$LASTEXITCODE"; \
	fi

# --- Interaction ---

.PHONY: ssh
ssh:
	vagrant ssh

.PHONY: rdp
rdp:
	vagrant rdp

.PHONY: status
status:
	@mode=$$( $(DETECT_MODE) ); \
	if [ "$$mode" = "utm" ]; then \
		echo "--- UTM VM ($(UTM_VM_IP)) ---"; \
	else \
		echo "--- Vagrant VM ---"; vagrant status; \
	fi
	@echo ""
	@echo "--- Web UI Health ---"
	@curl -sf $(WEBUI_URL)/api/status | python3 -m json.tool && echo "Status: ONLINE" || echo "Status: OFFLINE"

.PHONY: mcp-setup
mcp-setup:
	@test -d mcp/.venv || { \
		PY=$$(for p in python3.13 python3.12 python3.11 python3.10 python3; do \
			command -v $$p >/dev/null 2>&1 && $$p -c 'import sys; sys.exit(sys.version_info < (3, 10))' && { echo $$p; break; }; done); \
		[ -n "$$PY" ] || { echo "[mcp] needs Python >= 3.10 (brew install python@3.12)"; exit 1; }; \
		echo "[mcp] creating mcp/.venv with $$PY"; $$PY -m venv mcp/.venv; }
	@mcp/.venv/bin/pip install -q -r mcp/requirements.txt
	@echo "[mcp] ready - .mcp.json starts it as: mcp/.venv/bin/python mcp/server.py; set TDC_URL there"

.PHONY: services
services:
	@mode=$$( $(DETECT_MODE) ); \
	if [ "$$mode" = "utm" ]; then \
		$(UTM_DEPLOY) --action services; \
	else \
		vagrant winrm -c "Write-Host ''; Write-Host '  SERVICE               STATE'; Write-Host '  -------               -----'; @('DetonationChamberUI','Rustinel','DetonatorAgent','LitterBox','Fibratus','theZoo-WebUI') | ForEach-Object { $$st = Get-ScheduledTask -TaskName $$_ -EA SilentlyContinue; if($$st){Write-Host ('  '+$$_.PadRight(22)+$$st.State)}else{Write-Host ('  '+$$_.PadRight(22)+'NOT FOUND')}}; $$sysmon = Get-Service Sysmon64 -EA SilentlyContinue; if(-not $$sysmon){$$sysmon = Get-Service Sysmon64a -EA SilentlyContinue}; Write-Host ('  Sysmon'.PadRight(24)+$$(if($$sysmon){$$sysmon.Status}else{'NOT FOUND'})); Write-Host ''" ; \
	fi

.PHONY: alerts
alerts:
	@curl -sf $(WEBUI_URL)/api/alerts | python3 -c "import json,sys;a=json.load(sys.stdin);print(f'Total: {len(a)} alerts');[print(f\"{x.get('timestamp','')} [{x.get('severity','')}] {x.get('rule_name','')}\") for x in a[-10:]]" 2>/dev/null || echo "Failed to fetch alerts (is VM running?)"

.PHONY: geoip
geoip:  ## Refresh the offline IP-to-country/ASN index (needs internet)
	@echo "[geoip] each refresh adds a new few-MB blob to git history: refresh rarely"
	python3 scripts/fetch-geoip.py

# The two data files of the DRIVERS tab. They land in prebuilt/loldrivers, which
# `make provision` (Vagrant's file provisioner) and
# `scripts/deploy-utm.py --install install-loldrivers.ps1` carry into the VM -
# the guided UTM setup does not, and install-loldrivers.ps1 then downloads them
# inside the VM. The script prefers the host's copy wherever it arrives and
# downloads the same two sources itself where there is none. Not committed: the
# catalog is tens of MB, and the blocklist is Microsoft's to publish.
.PHONY: loldrivers
loldrivers:  ## Fetch the LOLDrivers catalog and Microsoft's driver blocklist (needs internet)
	@echo "[loldrivers] into prebuilt/loldrivers; run 'make provision' afterwards to carry it up"
	python3 scripts/fetch-loldrivers.py

# The step before `set-workbench-mode.ps1 -On` in the guest, which refuses while
# Secure Boot is on. On macOS (UTM) the script only reads the VM's bundle and
# prints what to do by hand (the TPM 2.0 device that brings the Secure Boot
# firmware is switched off in UTM's editor); it writes nothing. The script's exit 2
# (a step by hand is needed) is a successful read, so the recipe maps it to 0;
# 1 (no bundle, or one that could not be read) stays a failure. Under VirtualBox
# (PROVIDER=virtualbox, the Linux default) the script shuts the VM down over ACPI,
# turns Secure Boot off in its UEFI variable store and starts it again; on
# VirtualBox 7.0, which has no switch for it, it prints the step by hand (exit 2,
# mapped to 0 as above). Hyper-V is
# `.\make.ps1 workbench-prep [-VMName <name>]`, which turns Secure Boot off in the firmware.
.PHONY: workbench-prep
workbench-prep:  ## Prepare the host for the workbench posture (UTM: what to do by hand; VirtualBox: Secure Boot off; Hyper-V: make.ps1)
	@if [ "$(UNAME_S)" = "Darwin" ] && [ "$(PROVIDER)" != "virtualbox" ]; then \
		echo "[workbench-prep] reads the UTM bundle of $(UTM_VM) (UTM_VM=<name> names another VM)"; \
		python3 scripts/workbench-prep-utm.py --vm-name "$(UTM_VM)"; rc=$$?; \
		if [ $$rc -eq 2 ]; then rc=0; fi; exit $$rc; \
	elif [ "$(PROVIDER)" = "virtualbox" ]; then \
		bash scripts/workbench-prep-vbox.sh --vm-name "$(VBOX_VM)"; rc=$$?; \
		if [ $$rc -eq 2 ]; then rc=0; fi; exit $$rc; \
	else \
		echo "[workbench-prep] Hyper-V is '.\make.ps1 workbench-prep' (Windows host); nothing to do here"; \
	fi

# An existing venv is not re-made by the target above - its stamp is newer than
# requirements.txt - so the floor is read off the venv that is actually there, right
# before the tests run. That is the machine the check is for: this repository's own
# author ran a 3.9 venv for weeks and read seven real failures and one phantom out of
# it, and the phantom was the one that made the seven look like somebody else's.
.PHONY: venv-floor
venv-floor: $(VENV_DIR)/bin/activate
	@[ -x $(VENV_DIR)/bin/python ] || { \
		echo "[venv] $(VENV_DIR)/bin/python is not there or not runnable, so its version was never read. Make it: make uninstall && make install"; \
		exit 1; }
	@$(VENV_DIR)/bin/python -c 'import sys; sys.exit(sys.version_info < (3, 10))' || { \
		echo "[venv] $(VENV_DIR) runs $$($(VENV_DIR)/bin/python -V 2>&1), below the 3.10+ this project needs (docs/setup.md)."; \
		echo "[venv] Tests on it fail for reasons that are not the code's. Rebuild it: make uninstall && make install"; \
		exit 1; }
	@if [ -x mcp/.venv/bin/python ]; then \
		mcp/.venv/bin/python -c 'import sys; sys.exit(sys.version_info < (3, 10))' || { \
			echo "[venv] mcp/.venv runs $$(mcp/.venv/bin/python -V 2>&1), below the 3.10+ this project needs."; \
			echo "[venv] unit-test runs tests/test_mcp.py on it. Rebuild it: rm -rf mcp/.venv && make mcp-setup"; \
			exit 1; }; fi

# The x86_64 workbench VM: the one way to the upstream MakeMePPL artifact on an Apple Silicon
# host, and therefore to the inside view of a protected process. It runs under emulation (an
# order of magnitude slower) and is a workbench, NOT a detonation chamber. Installing Windows
# in it is the caller's, and has not been tried end to end - see docs/kernel-views.md.
.PHONY: workbench-vm
workbench-vm:  ## Create an emulated x86_64 Windows workbench VM (macOS; ISO=path/to/windows-x64.iso)
	@test -n "$(ISO)" || (echo "[workbench-vm] ISO=path/to/windows-x64.iso is needed" && exit 2)
	bash scripts/create-workbench-vm-macos.sh --iso "$(ISO)"

# The kernel's own PDB for the KERNEL views. The signature is read out of the box's
# ntoskrnl.exe, so that file has to be on the host first; only the VM knows which kernel is
# running. The store lands in prebuilt/symbols and goes into the VM with prebuilt/ (the Vagrant
# paths put it at C:\vagrant\prebuilt), where the web UI hands that directory to kd as
# _NT_SYMBOL_PATH, with no server fallback. A Windows update moves the kernel and the store
# stops matching: /api/kd/status then says `symbols: stale` and this is run again.
#
# It runs $(PYTHON), not a bare `python3`: pefile is declared in webui/requirements.txt and
# lives in the venv. On a fresh clone the bare interpreter has no pefile, and a missing
# dependency would otherwise have been reported as "this kernel carries no CodeView record" -
# a statement about the user's file that nothing read.
.PHONY: symbols
symbols: venv-floor  ## Fetch the box kernel's PDB into prebuilt/symbols (needs internet; KERNEL=path/to/ntoskrnl.exe)
	@test -n "$(KERNEL)" || (echo "[symbols] KERNEL=path/to/ntoskrnl.exe is needed: copy it off the box first" && exit 2)
	$(PYTHON) scripts/fetch-symbols.py --kernel "$(KERNEL)" --out prebuilt/symbols

.PHONY: unit-test
unit-test: venv-floor
	@$(VENV_DIR)/bin/pip install -q -r requirements-dev.txt
	@echo "[unit-test] web UI, frontend, docs"
	@$(VENV_DIR)/bin/python -m pytest
	@if [ -x mcp/.venv/bin/python ]; then \
		mcp/.venv/bin/pip install -q -r requirements-dev.txt; \
		echo "[unit-test] MCP server"; \
		mcp/.venv/bin/python -m pytest tests/test_mcp.py; \
	else echo "[unit-test] MCP tests skipped (run make mcp-setup)"; fi

# --- Documentation ---
# Built on the host, never on the VM: the generator is plain Python 3 (standard
# library only) and the three deploy paths carry the finished file up. It stops
# with a message when scripts/wiki/mermaid.min.js is missing or its checksum
# does not match, so a wiki whose diagrams are dead text is never written.

.PHONY: docs
docs:
	@echo "[docs] Building the offline wiki from docs/ ..."
	@PY=$$(for p in python3 python; do \
		command -v $$p >/dev/null 2>&1 && $$p -c 'import sys; sys.exit(sys.version_info < (3, 9))' && { echo $$p; break; }; done); \
	[ -n "$$PY" ] || { echo "[docs] no Python on PATH: the generator needs Python >= 3.9 as python3 or python (standard library only, no packages)"; exit 1; }; \
	$$PY scripts/build-wiki.py -o webui/static/wiki.html

.PHONY: site
# The website is the second output of the same generator: one folder per page,
# published on GitHub Pages. It depends on `docs`, because the download the
# header offers is webui/static/wiki.html - git-ignored, and not there at all
# in a fresh clone, so a site built without it would promise a file that is not
# published. The wiki takes half a second, so this costs nothing.
site: docs
	@echo "[site] Building the documentation website from docs/ and README.md ..."
	@PY=$$(for p in python3 python; do \
		command -v $$p >/dev/null 2>&1 && $$p -c 'import sys; sys.exit(sys.version_info < (3, 9))' && { echo $$p; break; }; done); \
	[ -n "$$PY" ] || { echo "[site] no Python on PATH: the generator needs Python >= 3.9 as python3 or python (standard library only, no packages)"; exit 1; }; \
	$$PY scripts/build-wiki.py --site $(SITE_DIR) -o webui/static/wiki.html

.PHONY: site-serve
# A look at what would be published, before it is: the site has to open from a
# plain folder too, so this is the same server a reader gets, without Pages.
site-serve: site
	@PY=$$(for p in python3 python; do \
		command -v $$p >/dev/null 2>&1 && $$p -c 'import sys; sys.exit(sys.version_info < (3, 9))' && { echo $$p; break; }; done); \
	[ -n "$$PY" ] || { echo "[site-serve] no Python on PATH: the preview needs Python >= 3.9 as python3 or python"; exit 1; }; \
	echo "[site-serve] http://localhost:$(SITE_PORT)/ - Ctrl-C stops it"; \
	cd $(SITE_DIR) && $$PY -m http.server $(SITE_PORT)

# A submission's answer is printed whatever its status: the 409 of a box in the workbench posture names what a
# sample would see, and `curl -f` used to drop it. A status that is not 2xx fails the target. ACK=1 sends
# acknowledge_posture=1, which detonates although the box stands in the workbench posture.
SUBMIT_ACK  = $(if $(filter 1,$(ACK)),-F "acknowledge_posture=1",)
# $(call submit_post,<file>,<target>,<tag>): POST it, print the answer, exit 1 on anything but 2xx
submit_post = out=$$(mktemp); \
	code=$$(curl -s -o "$$out" -w '%{http_code}' -X POST $(WEBUI_URL)/api/submit -F "file=@$(1)" -F "target=$(2)" $(SUBMIT_ACK)); \
	python3 -m json.tool "$$out" 2>/dev/null || cat "$$out"; \
	if grep -q '"posture_refused": *true' "$$out"; then refused=true; else refused=false; fi; rm -f "$$out"; \
	case "$$code" in 2??) ;; *) echo "[$(3)] FAILED: HTTP $$code"; $$refused && echo "[$(3)] ACK=1 acknowledges the workbench posture"; exit 1;; esac

.PHONY: test
test:
	@echo "[test] Submitting test sample..."
	@echo "MZ_test_payload_data" > /tmp/_tdc_test_sample.exe
	@( $(call submit_post,/tmp/_tdc_test_sample.exe,agent,test) ); rc=$$?; rm -f /tmp/_tdc_test_sample.exe; \
	[ $$rc -eq 0 ] && echo "[test] SUCCESS"; exit $$rc

.PHONY: submit
submit:
ifndef FILE
	@echo "Usage: make submit FILE=path/to/sample.exe [TARGET=agent|litterbox|both] [ACK=1]"
else
	@$(call submit_post,$(FILE),$(or $(TARGET),both),submit)
endif

# --- Cleanup ---

.PHONY: clean
clean:
	@echo "[clean] Destroying VM..."
	-vagrant destroy -f
	rm -rf .vagrant
	@echo "[clean] Done."

.PHONY: clean-all
clean-all: clean
	@echo "[clean-all] Removing cached boxes..."
	-vagrant box remove gusztavvargadr/windows-11 --all --force 2>/dev/null
	-vagrant box remove win11-arm --all --force 2>/dev/null
	@echo "[clean-all] Done."
