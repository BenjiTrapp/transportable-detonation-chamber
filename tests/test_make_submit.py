"""`make submit` / `make test` and `.\\make.ps1 submit`: an error answer is shown, not swallowed (final review, M1).

A box in the workbench posture answers a submission with a 409 whose `error` names what a sample would see. `curl -f`
dropped that body and printed nothing, so the operator saw a silent failure. Now the body is printed, a non-2xx answer
fails the target, and `ACK=1` (`-Ack` in make.ps1) sends `acknowledge_posture=1`.
"""

import http.server
import json
import os
import re
import shutil
import subprocess
import threading

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REFUSAL = {"error": "This box stands in the workbench posture: test signing is on.", "posture_refused": True}


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as f:
        return f.read()


class _Server:
    """A web UI that answers every POST /api/submit with `status` and `body`, and keeps what it was sent."""

    def __init__(self, status, body):
        received = self.received = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                received.append(self.rfile.read(length).decode("latin-1"))
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *a):
                pass

        self.httpd = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        self.url = "http://127.0.0.1:%d" % self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


needs_make = pytest.mark.skipif(not (shutil.which("make") and shutil.which("curl")), reason="make and curl are needed")


def _make(server, *args):
    return subprocess.run(["make", "-s", "WEBUI_URL=" + server.url, *args], cwd=ROOT, capture_output=True, text=True,
                          timeout=60)


@needs_make
@pytest.mark.parametrize("target", ["submit", "test"])
def test_a_refusal_is_printed_and_fails_the_target(tmp_path, target):
    sample = tmp_path / "a.exe"
    sample.write_bytes(b"MZ")
    server = _Server(409, REFUSAL)
    try:
        proc = _make(server, target, "FILE=%s" % sample)
    finally:
        server.close()
    out = proc.stdout + proc.stderr
    assert proc.returncode != 0, out
    assert REFUSAL["error"] in out, out
    assert "409" in out, out
    assert "SUCCESS" not in out
    assert "acknowledge_posture" not in server.received[0]
    assert "ACK=1 acknowledges the workbench posture" in out, out


@needs_make
@pytest.mark.parametrize("target", ["submit", "test"])
def test_the_ack_hint_is_only_for_a_posture_refusal(tmp_path, target):
    """Another non-2xx answer (a busy 409, a 500) is no posture refusal: ACK=1 would not help, so it is not offered."""
    sample = tmp_path / "a.exe"
    sample.write_bytes(b"MZ")
    server = _Server(409, {"error": "an online submission is already running", "busy": True})
    try:
        proc = _make(server, target, "FILE=%s" % sample)
    finally:
        server.close()
    out = proc.stdout + proc.stderr
    assert proc.returncode != 0 and "already running" in out and "HTTP 409" in out, out
    assert "ACK=1" not in out, out


@needs_make
@pytest.mark.parametrize("target", ["submit", "test"])
def test_ack_sends_the_acknowledgement_and_a_2xx_passes(tmp_path, target):
    sample = tmp_path / "a.exe"
    sample.write_bytes(b"MZ")
    server = _Server(200, {"file_info": {"name": "a.exe"}})
    try:
        proc = _make(server, target, "FILE=%s" % sample, "ACK=1")
    finally:
        server.close()
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert re.search(r'name="acknowledge_posture"\r\n\r\n1\r\n', server.received[0]), server.received[0]
    assert "a.exe" in proc.stdout


def _ps_case(name):
    return re.search(r"(?ms)^    '%s' \{\n(.*?)^    \}\n" % name, _read("make.ps1")).group(1)


def test_make_ps1_takes_ack_and_prints_the_error_of_the_answer():
    ps1 = _read("make.ps1")
    params = ps1[ps1.index("param("):ps1.index("# --- Configuration ---")]
    assert re.search(r"\[Parameter\(\)\]\s*\[switch\]\$Ack", params), params
    for name in ("submit", "test"):
        case = _ps_case(name)
        assert "if ($Ack)" in case and 'name=`"acknowledge_posture`"' in case, name
        # the body of an error answer is read and its `error` shown
        assert "$_.ErrorDetails.Message" in case and ".error" in case, name
    assert "-Ack" in _ps_case("submit")


def test_the_installation_table_documents_ack():
    table = _read("docs", "installation.md")
    for target in ("submit", "test"):
        row = next(line for line in table.splitlines() if line.startswith("| `%s" % target))
        assert "ACK=1" in row and "acknowledge_posture" in row, row
