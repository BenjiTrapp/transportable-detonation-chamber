"""The HTTP API of the network analysis: pcap import, stored reports, baseline.

Regressions covered:
  * there was no way to hand a capture to ``net_analyze`` from the web UI
  * a report is stored with the capture's analysis (restart-proof, like the
    memory results) and listed newest first with a summary, not the whole report
  * a report id is looked up as a key and never as a path, a client file name
    never becomes a file name on the server, and an upload has a size limit
  * a file that is not a capture is a 400 that says so, not an empty report
  * a password sent over FTP, SMTP (AUTH LOGIN and PLAIN), HTTP Basic, in a
    form, in a query string, or as a base64 value must be in no response
    body of the import, the stored report, the list or the baseline
  * the baseline is captured from an analysis without the baseline, so the
    capture of the clean VM is learned whole, and a later import suppresses it
  * a capture's finding that named a process (the import's ``process`` field)
    or had no owner to be given was not "assumed" and was corroborated through
    the process about any endpoint (7.0 MALICIOUS from 4.6); only a pid keeps
    a finding from being assumed (final review I1)
  * without dpkt, PyYAML or cryptography (a deploy to an existing VM runs no
    pip) the whole web UI failed to import; now the capture routes are a 503
    naming the fix and everything else works (final review I3)
  * ``flask>=3.0`` allowed a Flask whose ``request.max_content_length`` cannot
    be set, so every import was a 500; the requirement is 3.1 (final review I4)
  * a capture cut by a cap or a budget gave a verdict that read like "nothing
    found": 20,001 junk GETs before a C2 were CLEAN 0 with no word of the
    cut; the verdict now carries ``incomplete`` and says what was cut
    (follow-up F2)
  * the reports list gave a cut capture's verdict and score without saying it
    was cut; its summary carries ``incomplete`` (follow-up review, Minor 6)
"""

import base64
import io
import json
import os
import sys
import types

import pytest

import test_net_analyze as na
from test_net_analyze import C2, _pcap_with_http_c2, _pcap_with_ncsi, _write
from test_net_default_rules import Capture

MULTIPART = "multipart/form-data"


def _upload(client, path, name="c.pcap", url="/api/network/import", **fields):
    with open(path, "rb") as fh:
        data = dict(fields, file=(io.BytesIO(fh.read()), name))
    return client.post(url, data=data, content_type=MULTIPART)


def test_importing_a_pcap_returns_a_report(client, tmp_path):
    r = _upload(client, _pcap_with_http_c2(tmp_path))
    assert r.status_code == 200
    report = r.get_json()
    assert report["event_summary"]["http"] >= 1
    assert report["mode"] == "online" and report["filename"] == "c.pcap"
    assert report["id"] and report["timestamp"]


def test_a_report_can_be_fetched_again_by_id(client, tmp_path):
    first = _upload(client, _pcap_with_http_c2(tmp_path)).get_json()
    again = client.get("/api/network/report?id=%s" % first["id"])
    assert again.status_code == 200 and again.get_json() == first


def test_a_report_survives_a_restart(client, tdc, tmp_path):
    rid = _upload(client, _pcap_with_http_c2(tmp_path)).get_json()["id"]
    tdc._net_reports = tdc._ResultStore(str(tmp_path / "net_results"))
    assert client.get("/api/network/report?id=%s" % rid).get_json()["id"] == rid
    assert [r["id"] for r in client.get("/api/network/reports").get_json()["reports"]] == [rid]


def test_importing_without_a_file_is_a_bad_request(client):
    assert client.post("/api/network/import").status_code == 400
    r = client.post("/api/network/import", data={"mode": "online"}, content_type=MULTIPART)
    assert r.status_code == 400


def test_a_file_that_is_not_a_pcap_is_refused_with_a_reason(client, tmp_path):
    p = tmp_path / "x.pcap"
    p.write_bytes(b"nope")
    r = _upload(client, str(p), "x.pcap")
    assert r.status_code == 400
    assert r.get_json()["error"] == "not a pcap or pcapng file: unrecognised header"
    assert client.get("/api/network/reports").get_json()["reports"] == []


def test_an_empty_file_is_refused_too(client, tmp_path):
    p = tmp_path / "e.pcap"
    p.write_bytes(b"")
    assert _upload(client, str(p), "e.pcap").status_code == 400


def test_an_empty_capture_is_a_report_that_observed_nothing(client, tmp_path):
    r = _upload(client, na._empty_pcap(tmp_path))
    assert r.status_code == 200 and r.get_json()["observed"] is False


def test_an_unknown_mode_is_refused_and_isolated_is_kept(client, tmp_path):
    path = _pcap_with_http_c2(tmp_path)
    assert _upload(client, path, mode="offline").status_code == 400
    assert _upload(client, path, mode="isolated").get_json()["mode"] == "isolated"
    assert client.get("/api/network/reports").get_json()["reports"][0]["mode"] == "isolated"


@pytest.mark.parametrize("rid", ["../../etc/passwd", "..%2f..%2fx", "a" * 32 + "/../x", "",
                                 "A" * 32, "0" * 31, "0" * 33, "g" * 32,
                                 "0" * 32 + "\n", "\n" + "0" * 32, "0" * 32 + "\r\n"])
def test_a_report_id_that_is_not_one_of_ours_is_refused(client, rid):
    assert client.get("/api/network/report", query_string={"id": rid}).status_code == 400


def test_an_unknown_report_id_is_not_found(client):
    assert client.get("/api/network/report?id=" + "0" * 32).status_code == 404
    assert client.get("/api/network/report").status_code == 400


def test_the_reports_list_is_newest_first(client, tmp_path):
    for name in ("a.pcap", "b.pcap"):
        _upload(client, _pcap_with_http_c2(tmp_path), name)
    names = [r["filename"] for r in client.get("/api/network/reports").get_json()["reports"]]
    assert names == ["b.pcap", "a.pcap"]


def test_a_list_entry_is_a_summary_and_not_the_report(client, tmp_path):
    report = _upload(client, _pcap_with_http_c2(tmp_path), "c.pcap", process="a.exe").get_json()
    row = client.get("/api/network/reports").get_json()["reports"][0]
    assert {"id", "filename", "timestamp", "mode", "summary"} <= set(row)
    assert "events" not in row and "iocs" not in row
    assert row["id"] == report["id"] and row["mode"] == "online"
    s = row["summary"]
    assert s["events"] == len(report["events"]) and s["event_summary"] == report["event_summary"]
    assert s["findings"] == len(report["evidence_findings"]) and s["verdict"]


def test_a_stored_report_that_lost_its_summary_or_report_is_not_listed(client, tdc, tmp_path):
    rid = _upload(client, _pcap_with_http_c2(tmp_path)).get_json()["id"]
    tdc._net_reports = tdc._ResultStore(str(tmp_path / "other"))
    assert client.get("/api/network/reports").get_json()["reports"] == []
    assert client.get("/api/network/report?id=" + rid).status_code == 404


def test_the_client_file_name_never_becomes_a_path_on_the_server(client, tdc, tmp_path):
    r = _upload(client, _pcap_with_http_c2(tmp_path), "../../../evil\\..\\x.pcap")
    assert r.status_code == 200
    assert "/" not in r.get_json()["filename"] and "\\" not in r.get_json()["filename"]
    stored = os.listdir(tdc._net_upload_dir())
    assert len(stored) == 1 and stored[0] == r.get_json()["id"] + ".pcap"
    assert not os.path.exists(os.path.join(str(tmp_path), "evil"))


def test_uploads_are_pruned(client, tdc, tmp_path, monkeypatch):
    monkeypatch.setattr(tdc, "NET_UPLOADS_KEEP", 2)
    path = _pcap_with_http_c2(tmp_path)
    for i in range(5):
        _upload(client, path, "c%d.pcap" % i)
        for n in os.listdir(tdc._net_upload_dir()):
            os.utime(os.path.join(tdc._net_upload_dir(), n), (1000 + i, 1000 + i))
    assert len(os.listdir(tdc._net_upload_dir())) <= 3


def test_an_upload_over_the_limit_is_refused_and_leaves_nothing(client, tdc, tmp_path, monkeypatch):
    monkeypatch.setattr(tdc, "NET_UPLOAD_MAX", 1000)
    r = _upload(client, _pcap_with_http_c2(tmp_path))
    assert r.status_code == 413
    assert os.listdir(tdc._net_upload_dir()) == []
    assert client.get("/api/network/reports").get_json()["reports"] == []


def test_the_bytes_of_a_capture_are_never_opened_or_run(client, tdc, tmp_path, monkeypatch):
    import subprocess
    calls = []
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: calls.append(a))
    cap = Capture()
    cap.get(5.0, "stage.top", "/a.bin", na._pe(), "application/octet-stream")
    assert _upload(client, _write(tmp_path, cap)).status_code == 200
    assert calls == []
    assert os.listdir(tdc._net_upload_dir()) == [
        n for n in os.listdir(tdc._net_upload_dir()) if n.endswith(".pcap")]


def test_the_report_is_what_the_analysis_made(client, tdc, tmp_path):
    from net_analyze import analyze_pcap
    path = _pcap_with_http_c2(tmp_path)
    got = _upload(client, path).get_json()
    want = analyze_pcap(path, rules=tdc._net_rules_file(), baseline=tdc._net_baseline)
    for key in ("events", "event_summary", "rule_hits", "evidence_findings", "iocs", "files"):
        assert got[key] == want[key], key


def test_capturing_a_baseline_reports_what_it_learned(client, tmp_path):
    r = _upload(client, _pcap_with_ncsi(tmp_path), "b.pcap", url="/api/network/baseline/capture")
    assert r.status_code == 200
    body = r.get_json()
    assert body["count"] >= 1 and body["added"] == body["count"]
    assert any(item["dest"] == "www.msftconnecttest.com" for item in body["learned"])
    assert client.get("/api/network/baseline").get_json()["count"] == body["count"]


def test_a_captured_baseline_suppresses_the_same_traffic_in_the_next_import(client, tmp_path):
    path = _pcap_with_ncsi(tmp_path)
    before = _upload(client, path).get_json()
    _upload(client, path, url="/api/network/baseline/capture")
    after = _upload(client, path).get_json()
    assert before["suppressed_count"] == 0 and after["suppressed_count"] > 0


def test_capturing_the_baseline_does_not_use_the_baseline(client, tmp_path):
    path = _pcap_with_ncsi(tmp_path)
    first = _upload(client, path, url="/api/network/baseline/capture").get_json()
    again = _upload(client, path, url="/api/network/baseline/capture").get_json()
    assert again["added"] == 0 and again["count"] == first["count"]
    assert again["events_seen"] == first["events_seen"] > 0


def test_a_baseline_capture_stores_no_report(client, tmp_path):
    _upload(client, _pcap_with_ncsi(tmp_path), url="/api/network/baseline/capture")
    assert client.get("/api/network/reports").get_json()["reports"] == []


def test_the_baseline_capture_refuses_what_the_import_refuses(client, tmp_path):
    url = "/api/network/baseline/capture"
    assert client.post(url).status_code == 400
    p = tmp_path / "x.pcap"
    p.write_bytes(b"nope")
    r = _upload(client, str(p), url=url)
    assert r.status_code == 400 and "pcap" in r.get_json()["error"].lower()


def test_an_empty_baseline_has_a_count_of_zero(client):
    body = client.get("/api/network/baseline").get_json()
    assert body["count"] == 0 and body["total"] == 0


# --- no response carries a password -------------------------------------------------------

def _credential_capture(tmp_path):
    cap = Capture()
    cap.tcp(5.0, C2, 21, [("c", b"USER stealer\r\nPASS Ftp-Pw-1&x\r\nSTOR h.zip\r\n"),
                          ("s", b"220 ftp\r\n331 ok\r\n230 ok\r\n150 ok\r\n")])
    login = base64.b64encode(b"Smtp-Login-Pw-2").decode()
    plain = base64.b64encode(b"\0bot@e.top\0Smtp-Plain-Pw-3").decode()
    cap.tcp(7.0, C2, 25, [("c", b"EHLO x\r\nAUTH LOGIN\r\n" + base64.b64encode(b"bot@e.top")
                                + b"\r\n" + login.encode() + b"\r\nQUIT\r\n"),
                          ("s", b"220 smtp\r\n250 ok\r\n334 VXNlcm5hbWU6\r\n334 UGFzc3dvcmQ6\r\n"
                                b"235 ok\r\n221 bye\r\n")])
    cap.tcp(8.0, C2, 587, [("c", b"EHLO x\r\nAUTH PLAIN " + plain.encode() + b"\r\nQUIT\r\n"),
                           ("s", b"220 smtp\r\n250 ok\r\n235 ok\r\n221 bye\r\n")])
    basic = base64.b64encode(b"alice:Basic-Pw-4").decode()
    cap.get(9.0, "panel.top", "/admin", b"hi",
            headers=b"Authorization: Basic " + basic.encode() + b"\r\n")
    cap.post(11.0, "shop.top", "/login", b"user=alice&password=Form-Pw-5&go=1")
    cap.get(13.0, "shop.top", "/api?user=alice&password=Query-Pw-6", b"ok")
    blob = base64.b64encode(b"user=bob&password=Blob-Pw-7").decode()
    cap.post(15.0, "drop.top", "/up", ("data=" + blob).encode())
    plains = ["Ftp-Pw-1", "Smtp-Login-Pw-2", "Smtp-Plain-Pw-3", "Basic-Pw-4", "Form-Pw-5",
              "Query-Pw-6", "Blob-Pw-7"]
    encoded = [login, plain, basic, blob]
    return _write(tmp_path, cap), plains + encoded


def test_no_response_of_the_api_carries_a_password(client, tmp_path):
    path, secrets = _credential_capture(tmp_path)
    responses = {}
    imported = _upload(client, path, "pw.pcap")
    assert imported.status_code == 200
    responses["import"] = imported.data
    rid = imported.get_json()["id"]
    responses["report"] = client.get("/api/network/report?id=%s" % rid).data
    responses["reports"] = client.get("/api/network/reports").data
    captured = _upload(client, path, "pw.pcap", url="/api/network/baseline/capture")
    assert captured.status_code == 200
    responses["capture"] = captured.data
    responses["baseline"] = client.get("/api/network/baseline").data
    again = _upload(client, path, "pw.pcap")
    responses["import with baseline"] = again.data
    for where, raw in responses.items():
        assert len(raw) > 20, where
        for secret in secrets:
            assert secret.encode() not in raw, (where, secret)
    # and what the store keeps on disk is the same masked report
    store = os.listdir(str(tmp_path / "net_results"))
    for name in store:
        with open(os.path.join(str(tmp_path / "net_results"), name), "rb") as fh:
            stored = fh.read()
        for secret in secrets:
            assert secret.encode() not in stored, (name, secret)


def test_the_credentials_were_in_the_capture_and_were_found(client, tmp_path):
    path, _ = _credential_capture(tmp_path)
    report = _upload(client, path).get_json()
    kinds = {e["type"] for e in report["events"]}
    assert {"ftp", "smtp", "http"} <= kinds
    ftp = [e for e in report["events"] if e["type"] == "ftp"][0]
    assert ftp["password"] == "***"


def test_a_password_in_the_process_field_is_masked_too(client, tmp_path):
    r = _upload(client, _pcap_with_http_c2(tmp_path), process="a.exe password=Proc-Pw-9")
    rid = r.get_json()["id"]
    raw = r.data + client.get("/api/network/reports").data + client.get(
        "/api/network/report?id=" + rid).data
    assert b"Proc-Pw-9" not in raw


# --- the size is settled before the body is parsed ------------------------------------------

@pytest.fixture
def parsed(monkeypatch):
    """The multipart parser, spied on: how many bodies Werkzeug parsed."""
    from werkzeug.formparser import FormDataParser
    calls = []
    real = FormDataParser.parse

    def spy(self, *args, **kwargs):
        calls.append(1)
        return real(self, *args, **kwargs)
    monkeypatch.setattr(FormDataParser, "parse", spy)
    return calls


@pytest.mark.parametrize("url", ["/api/network/import", "/api/network/baseline/capture"])
def test_a_large_content_length_is_refused_before_the_body_is_parsed(client, tdc, tmp_path,
                                                                     monkeypatch, parsed, url):
    monkeypatch.setattr(tdc, "NET_UPLOAD_MAX", 1000)
    monkeypatch.setattr(tdc, "_NET_FORM_ALLOWANCE", 100)
    saved = []
    monkeypatch.setattr(tdc, "_save_net_upload", lambda *a: saved.append(a))
    r = client.post(url, data={"file": (io.BytesIO(b"x" * 50000), "big.pcap")},
                    content_type=MULTIPART)
    assert r.status_code == 413 and "larger" in r.get_json()["error"]
    assert parsed == [] and saved == []


class _Counting(io.BytesIO):
    def __init__(self, data):
        super().__init__(data)
        self.read_bytes = 0

    def read(self, size=-1):
        chunk = super().read(size)
        self.read_bytes += len(chunk)
        return chunk

    readinto = None


def _chunked(client, url, size):
    boundary = "xBOUNDARYx"
    body = (("--%s\r\nContent-Disposition: form-data; name=\"file\"; filename=\"big.pcap\"\r\n"
             "Content-Type: application/octet-stream\r\n\r\n" % boundary).encode()
            + b"x" * size + ("\r\n--%s--\r\n" % boundary).encode())
    stream = _Counting(body)
    r = client.post(url, input_stream=stream, content_type=MULTIPART + "; boundary=" + boundary,
                    environ_overrides={"wsgi.input_terminated": True})
    return r, stream, len(body)


@pytest.mark.parametrize("url", ["/api/network/import", "/api/network/baseline/capture"])
def test_a_body_without_a_content_length_is_bounded_too(client, tdc, tmp_path, monkeypatch, url):
    monkeypatch.setattr(tdc, "NET_UPLOAD_MAX", 1000)
    monkeypatch.setattr(tdc, "_NET_FORM_ALLOWANCE", 100)
    r, stream, total = _chunked(client, url, 200000)
    assert r.status_code == 413 and "larger" in r.get_json()["error"]
    assert stream.read_bytes < total / 4, (stream.read_bytes, total)
    assert not os.path.isdir(tdc._net_upload_dir()) or os.listdir(tdc._net_upload_dir()) == []


def test_a_body_without_a_content_length_within_the_limit_is_analyzed(client, tmp_path):
    with open(_pcap_with_http_c2(tmp_path), "rb") as fh:
        pcap = fh.read()
    boundary = "xBOUNDARYx"
    body = (("--%s\r\nContent-Disposition: form-data; name=\"file\"; filename=\"c.pcap\"\r\n"
             "Content-Type: application/octet-stream\r\n\r\n" % boundary).encode()
            + pcap + ("\r\n--%s--\r\n" % boundary).encode())
    r = client.post("/api/network/import", input_stream=io.BytesIO(body),
                    content_type=MULTIPART + "; boundary=" + boundary,
                    environ_overrides={"wsgi.input_terminated": True})
    assert r.status_code == 200 and r.get_json()["event_summary"]["http"] >= 1


# --- follow-up details ----------------------------------------------------------------------

def test_a_password_in_the_client_file_name_is_masked_before_the_name_is_cleaned(client, tmp_path):
    r = _upload(client, _pcap_with_http_c2(tmp_path), "password=Hunter2.pcap")
    rid = r.get_json()["id"]
    raw = r.data + client.get("/api/network/reports").data + client.get(
        "/api/network/report?id=" + rid).data
    assert b"Hunter2" not in raw
    assert r.get_json()["filename"].startswith("password")


def test_a_baseline_capture_says_when_its_capture_was_cut_short(client, tmp_path):
    whole = _upload(client, _pcap_with_http_c2(tmp_path), url="/api/network/baseline/capture")
    assert whole.get_json()["truncated"] is False
    cut = _upload(client, na._truncated_pcap(tmp_path), url="/api/network/baseline/capture")
    body = cut.get_json()
    assert cut.status_code == 200 and body["truncated"] is True
    assert body["added"] <= body["events_seen"] and "errors" in body and body["note"]


# --- a baseline from a stored session's capture (G12, Ruling 182) --------------------------------------------------

def _stored_session(tdc, monkeypatch, tmp_path, sample=None, folder="20261128T005630Z_nosample", pcap=True):
    """A session's report as the runner stores it, its artifacts folder under an artifact root of the test's own."""
    import shutil
    root = tmp_path / "network"
    directory = root / folder
    directory.mkdir(parents=True)
    if pcap:
        shutil.copy(_pcap_with_ncsi(tmp_path), str(directory / "capture.pcap"))
    monkeypatch.setattr(net_runner, "ARTIFACT_ROOT", str(root))
    monkeypatch.setattr(tdc, "_net_runner", None)
    report = {"id": "ab" * 16, "filename": "capture.pcap", "sample_sha256": sample, "mode": "isolated",
              "events": [], "session": {"id": "s1", "mode": "isolated", "dir": str(directory)}}
    tdc._net_store_report(report)
    return report


def test_a_baseline_is_learned_from_a_stored_sessions_capture(client, tdc, tmp_path, monkeypatch):
    report = _stored_session(tdc, monkeypatch, tmp_path)
    r = client.post("/api/network/baseline/capture", json={"report": report["id"]})
    assert r.status_code == 200
    body = r.get_json()
    assert body["report"] == report["id"] and body["count"] >= 1 and body["added"] == body["count"]
    assert any(item["dest"] == "www.msftconnecttest.com" for item in body["learned"])
    assert client.get("/api/network/baseline").get_json()["count"] == body["count"]
    again = client.post("/api/network/baseline/capture", data={"report": report["id"]}).get_json()
    assert again["added"] == 0 and again["events_seen"] == body["events_seen"] > 0


def test_a_baseline_is_not_learned_from_a_session_that_ran_a_sample(client, tdc, tmp_path, monkeypatch):
    report = _stored_session(tdc, monkeypatch, tmp_path, sample="cd" * 32, folder="20261128T005630Z_cdcdcdcdcdcd")
    r = client.post("/api/network/baseline/capture", json={"report": report["id"]})
    assert r.status_code == 409 and "sample" in r.get_json()["error"]
    assert client.get("/api/network/baseline").get_json()["count"] == 0


@pytest.mark.parametrize("ran", ["process", "session_process", "tree"])
def test_a_baseline_is_not_learned_from_a_session_that_ran_a_process_without_a_hash(client, tdc, tmp_path,
                                                                                   monkeypatch, ran):
    # review I3: a session started with a process but no sha256 is a _nosample folder too
    report = _stored_session(tdc, monkeypatch, tmp_path)
    if ran == "process":
        report["process"] = "x.exe"
    elif ran == "session_process":
        report["session"]["process"] = "x.exe"
    else:
        report["session"]["traffic"] = {"tree": {"members": [{"pid": 4072, "process": "y.exe", "why": "sample"}]}}
    tdc._net_reports.put("netreport", report, sha256=report["id"])
    r = client.post("/api/network/baseline/capture", json={"report": report["id"]})
    assert r.status_code == 409
    assert client.get("/api/network/baseline").get_json()["count"] == 0


def test_a_baseline_report_id_may_come_in_the_query_of_a_json_request(client, tdc, tmp_path, monkeypatch):
    # review M1
    report = _stored_session(tdc, monkeypatch, tmp_path)
    r = client.post("/api/network/baseline/capture?report=" + report["id"], json={})
    assert r.status_code == 200 and r.get_json()["report"] == report["id"]


def test_a_baseline_from_a_report_refuses_what_is_no_sessions_capture(client, tdc, tmp_path, monkeypatch):
    url = "/api/network/baseline/capture"
    assert client.post(url, json={"report": "../../x"}).status_code == 400
    assert client.post(url, json={"report": "ef" * 16}).status_code == 404
    imported = _upload(client, _pcap_with_ncsi(tmp_path)).get_json()
    r = client.post(url, json={"report": imported["id"]})
    assert r.status_code == 400 and "session" in r.get_json()["error"]
    report = _stored_session(tdc, monkeypatch, tmp_path)
    with open(_pcap_with_ncsi(tmp_path), "rb") as fh:
        both = client.post(url, data={"report": report["id"], "file": (io.BytesIO(fh.read()), "c.pcap")},
                           content_type=MULTIPART)
    assert both.status_code == 400
    assert client.get("/api/network/baseline").get_json()["count"] == 0


def test_a_baseline_from_a_report_reads_only_a_capture_in_the_artifact_root(client, tdc, tmp_path, monkeypatch):
    report = _stored_session(tdc, monkeypatch, tmp_path)
    outside = tmp_path / "elsewhere" / "20261128T005630Z_nosample"
    outside.mkdir(parents=True)
    import shutil
    shutil.copy(str(tmp_path / "network" / "20261128T005630Z_nosample" / "capture.pcap"), str(outside))
    report["session"]["dir"] = str(outside)
    tdc._net_reports.put("netreport", report, sha256=report["id"])
    r = client.post("/api/network/baseline/capture", json={"report": report["id"]})
    assert r.status_code == 400 and "artifact" in r.get_json()["error"]
    assert client.get("/api/network/baseline").get_json()["count"] == 0


def test_a_baseline_from_a_report_whose_capture_was_pruned_says_so(client, tdc, tmp_path, monkeypatch):
    report = _stored_session(tdc, monkeypatch, tmp_path, pcap=False)
    r = client.post("/api/network/baseline/capture", json={"report": report["id"]})
    assert r.status_code == 404 and "capture.pcap" in r.get_json()["error"]


def test_the_rules_next_to_the_app_win_over_the_parent_directory(tdc):
    app_dir = os.path.dirname(os.path.abspath(tdc.__file__))
    candidates = tdc._net_rules_candidates()
    assert candidates[0] == os.path.join(app_dir, "rules", "network", "default.yaml")
    assert candidates[1] == os.path.join(os.path.dirname(app_dir), "rules", "network",
                                         "default.yaml")
    assert candidates[2].startswith("C:\\vagrant")


def test_the_first_rules_file_that_exists_is_used(tdc, tmp_path, monkeypatch):
    first, second = tmp_path / "a.yaml", tmp_path / "b.yaml"
    second.write_text("x")
    monkeypatch.setattr(tdc, "_net_rules_candidates", lambda: [str(first), str(second)])
    assert tdc._net_rules_file() == str(second)
    first.write_text("y")
    assert tdc._net_rules_file() == str(first)


def test_missing_rules_are_named_in_the_report_errors(client, tdc, tmp_path, monkeypatch):
    monkeypatch.setattr(tdc, "_net_rules_candidates", lambda: [str(tmp_path / "none.yaml")])
    report = _upload(client, _pcap_with_http_c2(tmp_path)).get_json()
    assert any(e.startswith("rules:") and "none.yaml" in e for e in report["errors"])
    assert report["rule_hits"] == [] and report["events"]


# --- the report of a detonation (Task 16, Ruling 64) ----------------------------------------

SAMPLE = "a1" * 32
OTHER = "b2" * 32


def _poll(client, tdc, monkeypatch, query):
    """/api/detonation/results with LitterBox, the agent, the EDRs and Sysmon away."""
    from test_api_payloads import _results_without_the_vm
    _results_without_the_vm(tdc, monkeypatch)
    r = client.get("/api/detonation/results?" + query)
    assert r.status_code == 200
    return r


def test_an_import_keeps_the_sample_it_belongs_to(client, tmp_path):
    """Regressions covered: nothing tied a report to a detonated sample, so the
    results of a detonation could never carry one. The optional field `sha256`
    is kept, lower case, on the report and its list entry; without it, None."""
    tied = _upload(client, _pcap_with_http_c2(tmp_path), "a.pcap", sha256=SAMPLE.upper()).get_json()
    loose = _upload(client, _pcap_with_http_c2(tmp_path), "b.pcap").get_json()
    assert tied["sample_sha256"] == SAMPLE and loose["sample_sha256"] is None
    rows = {r["filename"]: r for r in client.get("/api/network/reports").get_json()["reports"]}
    assert rows["a.pcap"]["sample_sha256"] == SAMPLE and rows["b.pcap"]["sample_sha256"] is None
    assert client.get("/api/network/report?id=" + tied["id"]).get_json()["sample_sha256"] == SAMPLE


@pytest.mark.parametrize("bad", ["abc", "g" * 64, SAMPLE + "0", "../" + SAMPLE[3:], SAMPLE[:63] + " x"])
def test_a_sample_hash_that_is_not_one_is_refused_and_stores_nothing(client, tdc, tmp_path, bad):
    """Regressions covered: a malformed hash would become a key of the store; it
    is a 400 that says what is wanted, before the capture is saved or analyzed."""
    r = _upload(client, _pcap_with_http_c2(tmp_path), sha256=bad)
    assert r.status_code == 400 and "sha256" in r.get_json()["error"]
    assert client.get("/api/network/reports").get_json()["reports"] == []
    upload_dir = tdc._net_upload_dir()
    assert not os.path.isdir(upload_dir) or os.listdir(upload_dir) == []


def test_the_baseline_capture_takes_no_sample(client, tdc, tmp_path):
    """Regressions covered: the baseline capture shares the upload code; a sample
    field there must neither refuse the capture nor tie anything to a sample."""
    r = _upload(client, _pcap_with_http_c2(tmp_path), url="/api/network/baseline/capture", sha256="x")
    assert r.status_code == 200
    assert tdc._net_reports.keys("netsample_") == []


def test_the_detonation_results_carry_the_newest_report_of_the_sample(client, tdc, tmp_path, monkeypatch):
    """Regressions covered: nothing set results.network, so the NETWORK panel of
    the Submit tab could never appear. The newest report imported for the sample
    is returned as stored (masked; never rebuilt), the hash in any case; another
    sample, or no sample, gets no `network` key."""
    _upload(client, _pcap_with_http_c2(tmp_path), "old.pcap", sha256=SAMPLE)
    newest = _upload(client, _pcap_with_http_c2(tmp_path), "new.pcap", sha256=SAMPLE).get_json()
    _upload(client, _pcap_with_http_c2(tmp_path), "other.pcap", sha256=OTHER)
    _upload(client, _pcap_with_http_c2(tmp_path), "loose.pcap")
    stored = client.get("/api/network/report?id=" + newest["id"]).get_json()
    got = _poll(client, tdc, monkeypatch, "sha256=%s&pid=4242" % SAMPLE).get_json()
    eventless = {k: v for k, v in stored.items() if k not in ("events", "behavior")}
    assert got["network"] == dict(eventless, event_count=len(stored["events"]))
    assert got["network"]["filename"] == "new.pcap" and stored["events"]
    assert _poll(client, tdc, monkeypatch, "sha256=" + SAMPLE.upper()).get_json()["network"]["id"] == newest["id"]
    assert _poll(client, tdc, monkeypatch, "sha256=" + OTHER).get_json()["network"]["filename"] == "other.pcap"
    assert "network" not in _poll(client, tdc, monkeypatch, "sha256=" + "c3" * 32).get_json()
    assert "network" not in _poll(client, tdc, monkeypatch, "pid=4242").get_json()
    assert "network" not in _poll(client, tdc, monkeypatch, "sha256=../etc").get_json()


def test_the_poll_finds_the_report_by_key_and_survives_a_restart(client, tdc, tmp_path, monkeypatch):
    """Regressions covered: the endpoint is polled every 5 s; finding the report
    must not list or read every stored report. It is an index from the sample
    to its newest report id, kept on disk like the reports."""
    rid = _upload(client, _pcap_with_http_c2(tmp_path), sha256=SAMPLE).get_json()["id"]
    tdc._net_reports = tdc._ResultStore(str(tmp_path / "net_results"))

    def no_scan(*a, **k):
        raise AssertionError("the poll listed the stored reports")

    looked = []
    real_lookup = tdc._net_reports.lookup
    monkeypatch.setattr(tdc._net_reports, "keys", no_scan)
    monkeypatch.setattr(tdc._net_reports, "lookup", lambda tool, **k: looked.append(tool) or real_lookup(tool, **k))
    assert _poll(client, tdc, monkeypatch, "sha256=" + SAMPLE).get_json()["network"]["id"] == rid
    assert looked == ["netsample", "netreport"]


def test_a_report_the_store_dropped_is_not_returned(client, tdc, tmp_path, monkeypatch):
    """Regressions covered: an index left behind after its report was evicted
    must not break the poll; the results simply carry no report."""
    rid = _upload(client, _pcap_with_http_c2(tmp_path), sha256=SAMPLE).get_json()["id"]
    with tdc._net_reports._lock:
        tdc._net_reports._mem.pop("netreport_" + rid)
    assert "network" not in _poll(client, tdc, monkeypatch, "sha256=" + SAMPLE).get_json()


def test_the_detonation_results_carry_no_password_of_the_report(client, tdc, tmp_path, monkeypatch):
    """Regressions covered: the report in the detonation results must be the
    masked one, like every other response of the network analysis."""
    path, secrets = _credential_capture(tmp_path)
    assert _upload(client, path, sha256=SAMPLE).status_code == 200
    raw = _poll(client, tdc, monkeypatch, "sha256=" + SAMPLE).data
    assert b'"network"' in raw
    for secret in secrets:
        assert secret.encode() not in raw, secret


def test_the_poll_carries_no_events_of_the_report(client, tdc, tmp_path, monkeypatch):
    """Regressions covered (Ruling 66): the whole report, events and all, rode
    along on every 5 s poll. The results carry it without `events` and
    `behavior`, with their number; ids, counts, findings, indicators, files
    and the status keys stay, and the stored report keeps its events."""
    rid = _upload(client, _pcap_with_http_c2(tmp_path), sha256=SAMPLE).get_json()["id"]
    net = _poll(client, tdc, monkeypatch, "sha256=" + SAMPLE).get_json()["network"]
    assert "events" not in net and "behavior" not in net
    for key in ("id", "event_summary", "evidence_findings", "iocs", "files", "observed", "note",
                "truncated", "errors", "rule_hits", "rule_unevaluated", "rule_budget_spent"):
        assert key in net, key
    stored = client.get("/api/network/report?id=" + rid).get_json()
    assert net["event_count"] == len(stored["events"]) > 0


def test_an_evicted_newest_report_falls_back_to_the_newest_still_kept(client, tdc, tmp_path, monkeypatch):
    """Regressions covered (Ruling 68): the index named only the newest report of
    a sample, so once the store dropped it the results carried none although an
    older report of the sample was still kept."""
    old = _upload(client, _pcap_with_http_c2(tmp_path), "old.pcap", sha256=SAMPLE).get_json()["id"]
    mid = _upload(client, _pcap_with_http_c2(tmp_path), "mid.pcap", sha256=SAMPLE).get_json()["id"]
    new = _upload(client, _pcap_with_http_c2(tmp_path), "new.pcap", sha256=SAMPLE).get_json()["id"]
    assert _poll(client, tdc, monkeypatch, "sha256=" + SAMPLE).get_json()["network"]["id"] == new
    with tdc._net_reports._lock:
        tdc._net_reports._mem.pop("netreport_" + new)
    assert _poll(client, tdc, monkeypatch, "sha256=" + SAMPLE).get_json()["network"]["id"] == mid
    with tdc._net_reports._lock:
        tdc._net_reports._mem.pop("netreport_" + mid)
    assert _poll(client, tdc, monkeypatch, "sha256=" + SAMPLE).get_json()["network"]["id"] == old
    # an index entry of the first version (one id) still works
    tdc._net_reports.put("netsample", {"id": old}, sha256=OTHER)
    assert _poll(client, tdc, monkeypatch, "sha256=" + OTHER).get_json()["network"]["id"] == old


def test_the_index_of_a_sample_is_bounded(client, tdc, tmp_path, monkeypatch):
    monkeypatch.setattr(tdc, "NET_REPORTS_KEEP", 2)
    ids = [_upload(client, _pcap_with_http_c2(tmp_path), sha256=SAMPLE).get_json()["id"] for _ in range(3)]
    assert tdc._net_reports.lookup("netsample", sha256=SAMPLE) == {"ids": ids[::-1][:2]}


# --- network findings in the combined verdict (Ruling 65) ----------------------------------

def _verdict_with(client, tdc, tmp_path, monkeypatch, path=None):
    if path is not None:
        assert _upload(client, path, sha256=SAMPLE).status_code == 200
    return _poll(client, tdc, monkeypatch, "sha256=%s&filename=evil.exe" % SAMPLE).get_json()


def test_without_a_report_the_verdict_is_what_it_was(client, tdc, tmp_path, monkeypatch):
    """Regressions covered: the network source changes nothing when there is no report."""
    d = _verdict_with(client, tdc, tmp_path, monkeypatch)
    assert d["verdict"]["label"] == "CLEAN" and d["verdict"]["score"] == 0
    assert "memory_evidence" not in d and "network" not in d


def test_an_hour_of_ordinary_traffic_keeps_the_verdict_clean(client, tdc, tmp_path, monkeypatch):
    """Regressions covered: a benign capture must not raise the verdict; it is a
    source that was looked at (sources_present), and nothing scores."""
    from test_net_default_rules import _benign_capture
    monkeypatch.setattr(Capture, "read", lambda self: self)
    d = _verdict_with(client, tdc, tmp_path, monkeypatch, _write(tmp_path, _benign_capture(), "hour.pcap"))
    assert d["verdict"]["label"] == "CLEAN" and d["verdict"]["score"] == 0
    assert d["memory_evidence"]["sources_present"] == ["network"]
    assert d["memory_evidence"]["label"] == "CLEAN"


def test_a_c2_capture_raises_the_combined_verdict(client, tdc, tmp_path, monkeypatch):
    """Regressions covered: "network findings in the common verdict" was promised
    for Phase 1 and nothing fed them in. The report's findings score with source
    "network" in the same memory evidence the verdict folds in."""
    cap = Capture()
    na._http_c2(cap)
    cap.get(50.0, "stage.top", "/a.bin", na._pe(), "application/octet-stream")
    d = _verdict_with(client, tdc, tmp_path, monkeypatch, _write(tmp_path, cap, "c2.pcap"))
    ev = d["memory_evidence"]
    assert ev["sources_present"] == ["network"]
    assert sorted(f["kind"] for f in ev["findings"]) == ["c2_checkin", "payload_staging"]
    assert all(f["source"] == "network" for f in ev["findings"])
    assert ev["label"] == "SUSPICIOUS" and ev["score"] == 5.6
    assert d["verdict"]["label"] == "SUSPICIOUS" and d["verdict"]["score"] == 2


def test_a_lone_check_in_without_a_second_signal_does_not_raise_the_verdict(client, tdc, tmp_path, monkeypatch):
    """Regressions covered (Ruling 51): a capture knows no process, so a check-in
    on its own needs a host-side second opinion; uncorroborated it is listed
    (scored down) but leaves the verdict clean."""
    d = _verdict_with(client, tdc, tmp_path, monkeypatch, _pcap_with_http_c2(tmp_path))
    ev = d["memory_evidence"]
    assert [f["kind"] for f in ev["findings"]] == ["c2_checkin"] and ev["score"] == 1.6
    assert ev["label"] == "CLEAN" and d["verdict"]["label"] == "CLEAN"


def test_a_cut_capture_makes_the_verdict_visibly_incomplete(client, tdc, tmp_path, monkeypatch):
    """Regressions covered (follow-up F2): the cut was only in the NETWORK tab;
    the verdict and the Submit panel presented CLEAN as nothing found."""
    # a small pad and a small per-flow cap: a large upload leaves the test client's temp file open
    monkeypatch.setattr(na.net_analyze, "MAX_EVENTS_PER_FLOW", 50)
    cap = Capture()
    na._padded_c2(cap, pad_gets=200)
    d = _verdict_with(client, tdc, tmp_path, monkeypatch, _write(tmp_path, cap, "pad.pcap"))
    v = d["verdict"]
    assert v["incomplete"] is True and v["label"] == "CLEAN"
    assert any("more than 50 events" in line for line in v["incomplete_reasons"])
    assert any(r.startswith("Network analysis incomplete (") and
               r.endswith(") - not everything the sample did is in this verdict") for r in v["reasons"])
    assert not any("only partly analysed" in r for r in v["reasons"])   # a lost isolation is no cut capture (M2)
    assert d["memory_evidence"]["incomplete"] == v["incomplete_reasons"]
    assert [f["kind"] for f in d["memory_evidence"]["findings"]] == ["c2_checkin"]


def test_a_complete_capture_and_an_ordinary_hour_are_not_marked_incomplete(client, tdc, tmp_path, monkeypatch):
    from test_net_default_rules import _benign_capture
    d = _verdict_with(client, tdc, tmp_path, monkeypatch, _pcap_with_http_c2(tmp_path))
    assert "incomplete" not in d["verdict"] and "incomplete" not in d["memory_evidence"]
    monkeypatch.setattr(Capture, "read", lambda self: self)
    d = _verdict_with(client, tdc, tmp_path, monkeypatch, _write(tmp_path, _benign_capture(), "hour.pcap"))
    assert "incomplete" not in d["verdict"] and d["verdict"]["label"] == "CLEAN"


def test_the_cut_is_read_from_the_flags_also_of_an_older_report(tdc):
    import memory_evidence
    assert memory_evidence.network_incomplete({"events_capped": True, "max_events": 20000}) == [
        "more than 20000 parser events: the flows after them were not parsed"]
    assert memory_evidence.network_incomplete({"report_text_cut": True, "iocs_capped": True}) == []
    assert memory_evidence.network_incomplete(None) == []
    for flag in ("truncated", "events_capped", "flows_capped", "text_budget_spent", "hash_budget_spent",
                 "decoded_capped", "dns_answers_capped", "rule_budget_spent"):
        assert len(memory_evidence.network_incomplete({flag: 1})) == 1, flag
    assert memory_evidence.network_incomplete({"rule_unevaluated": [{}], "errors": ["x", "y"]}) == [
        "1 rule(s) could not be decided for some events", "2 analysis step(s) failed"]
    # what a capture cannot say for itself is read from the section of the thing that made it, because every
    # reader of a report recomputes this list rather than carrying it: a session's and a recording's alike
    assert memory_evidence.network_incomplete({"session": {"incomplete": ["the isolation was lost"]}}) == [
        "the isolation was lost"]
    assert memory_evidence.network_incomplete({"recording": {"incomplete": ["the conversion did not finish"]}}) == [
        "the conversion did not finish"]
    assert memory_evidence.network_incomplete({"recording": {"incomplete": "not a list"}}) == []
    v = tdc._compute_verdict({"network": {"events_capped": True}}, [])
    assert v["incomplete"] is True and v["label"] == "CLEAN"


def test_scoring_does_not_write_into_the_stored_report(client, tdc, tmp_path, monkeypatch):
    """Regressions covered: the store hands out its own dicts; the verdict's
    scoring must work on copies of the findings."""
    rid = _upload(client, _pcap_with_http_c2(tmp_path), sha256=SAMPLE).get_json()["id"]
    before = json.dumps(tdc._net_reports.lookup("netreport", sha256=rid), sort_keys=True)
    _poll(client, tdc, monkeypatch, "sha256=" + SAMPLE)
    _poll(client, tdc, monkeypatch, "sha256=" + SAMPLE)
    assert json.dumps(tdc._net_reports.lookup("netreport", sha256=rid), sort_keys=True) == before


def test_findings_marked_baseline_stay_out_of_the_verdict(tdc):
    results = {"network": {"evidence_findings": [
        {"source": "network", "kind": "exfil_upload", "baseline": "known", "key": "k1"},
        {"source": "network", "kind": "dga_pattern", "key": "k2"}]}}
    assert [f["kind"] for f in tdc.memory_evidence.collect(results)] == ["dga_pattern"]


def _verdict_with_sysmon_beacon(client, tdc, monkeypatch, beacon_process="evil.exe", ip="198.51.100.100"):
    """/api/detonation/results for PID 4242 whose Sysmon connection log beacons
    8 x 60 s to ip:80 from beacon_process (None: no Sysmon beacon at all)."""
    from test_api_payloads import _results_without_the_vm
    _results_without_the_vm(tdc, monkeypatch)
    if beacon_process is not None:
        conns = [(1000.0 + 60 * i, ip, 80) for i in range(8)]
        findings = tdc.memory_evidence.beaconing_from_connections(conns, process=beacon_process)
        monkeypatch.setattr(tdc, "_network_beaconing_for_pid",
                            lambda pid: {"available": True, "evidence_findings": findings})
    r = client.get("/api/detonation/results?sha256=%s&pid=4242&filename=evil.exe" % SAMPLE)
    assert r.status_code == 200
    return r.get_json()


def test_a_sysmon_beacon_and_the_captures_check_in_count_once_and_corroborate(client, tdc, tmp_path, monkeypatch):
    """Regressions covered: the capture's findings came without a process, while
    supersede and corroboration match by process, so the Sysmon beacon of the
    sample and the check-in of its capture - one loop - were both counted
    (3.0 + 1.6, nothing superseded). They are attributed to the sample's
    process (the one Sysmon saw for its PID): the check-in absorbs the beacon
    and is corroborated by it."""
    assert _upload(client, _pcap_with_http_c2(tmp_path), sha256=SAMPLE).status_code == 200
    d = _verdict_with_sysmon_beacon(client, tdc, monkeypatch)
    ev = d["memory_evidence"]
    assert [(f["kind"], f["process"]) for f in ev["findings"]] == [("c2_checkin", "evil.exe")]
    checkin = ev["findings"][0]
    assert checkin["corroborated_by"] == ["sysmon-network"]
    assert [(f["kind"], f.get("superseded_by") is not None) for f in ev["suppressed"]] == [("c2_beaconing", True)]
    assert ev["score"] == 4.0
    # the stored report keeps its findings as they were imported
    stored = client.get("/api/network/reports").get_json()["reports"][0]["id"]
    assert all(f["process"] == "" for f in
               client.get("/api/network/report?id=" + stored).get_json()["evidence_findings"])


def test_without_a_host_side_signal_the_check_in_still_needs_one(client, tdc, tmp_path, monkeypatch):
    """Ruling 51 is not loosened: with nothing of the sample's own on the host,
    the attributed check-in stays uncorroborated (1.6) and the verdict clean."""
    assert _upload(client, _pcap_with_http_c2(tmp_path), sha256=SAMPLE).status_code == 200
    d = _verdict_with_sysmon_beacon(client, tdc, monkeypatch, beacon_process=None)
    ev = d["memory_evidence"]
    assert [f["kind"] for f in ev["findings"]] == ["c2_checkin"] and ev["score"] == 1.6
    assert d["verdict"]["label"] == "CLEAN"


def test_a_finding_that_names_its_process_keeps_it(tdc):
    """The name is kept, but it is no attribution: without a pid it is assumed."""
    results = {"network": {"evidence_findings": [
        {"source": "network", "kind": "dga_pattern", "key": "k", "process": "other.exe"},
        {"source": "network", "kind": "dga_pattern", "key": "k2", "process": ""}]}}
    got = tdc.memory_evidence.collect(results, process="", network_process="evil.exe")
    assert [f["process"] for f in got] == ["other.exe", "evil.exe"]
    assert [f["attribution"] for f in got] == ["assumed", "assumed"]
    assert [f["process"] for f in tdc.memory_evidence.collect(results, process="Evil.exe")] == ["other.exe", "Evil.exe"]


# --- Ruling 69: an assumed process corroborates only through a shared endpoint --------------

def _reflective_pe(tdc, process):
    return dict(tdc.memory_evidence.MemoryFinding(source="aether", kind="reflective_pe", process=process,
                                                  identity=("r",)))


def _checkin(tdc):
    """A capture's check-in as net_evidence makes it: no process, no pid."""
    return dict(tdc.memory_evidence.MemoryFinding(
        source="network", kind="c2_checkin", process="", identity=("evil.top",),
        extra={"dest": "evil.top", "addresses": ["198.51.100.100"], "pid": None}))


def test_a_beacon_to_another_address_does_not_vouch_for_the_check_in(client, tdc, tmp_path, monkeypatch):
    """Regressions covered (Ruling 69): once the capture's findings were given the
    sample's process, any substantial host finding of the sample corroborated
    them, about any endpoint: a check-in to evil.top and a Sysmon beacon of
    evil.exe to 203.0.113.9 went from 4.6 SUSPICIOUS to 7.0 MALICIOUS. The
    attributed check-in is marked "assumed" and is corroborated only through a
    shared endpoint; the two are two findings, neither superseded."""
    assert _upload(client, _pcap_with_http_c2(tmp_path), sha256=SAMPLE).status_code == 200
    d = _verdict_with_sysmon_beacon(client, tdc, monkeypatch, ip="203.0.113.9")
    ev = d["memory_evidence"]
    by_kind = {f["kind"]: f for f in ev["findings"]}
    assert set(by_kind) == {"c2_beaconing", "c2_checkin"} and ev["suppressed"] == []
    assert by_kind["c2_checkin"]["attribution"] == "assumed" and by_kind["c2_checkin"]["process"] == "evil.exe"
    assert not by_kind["c2_checkin"].get("corroborated_by")
    assert ev["score"] == 4.6 and d["verdict"]["label"] == "SUSPICIOUS"


def test_a_reflective_pe_of_the_sample_does_not_vouch_for_the_check_in(tdc):
    """Regressions covered (Ruling 69): a check-in attributed to evil.exe (the
    agent names the process) and a reflective PE in evil.exe: 4.6 -> 7.0 after
    the attribution, back to 4.6 - a reflective PE says nothing about evil.top."""
    results = {"agent": {"execution": {"process_name": "evil.exe"}},
               "aether": {"evidence_findings": [_reflective_pe(tdc, "evil.exe")]},
               "network": {"evidence_findings": [_checkin(tdc)]}}
    verdict = tdc._compute_verdict(results, [])
    ev = results["memory_evidence"]
    checkin = [f for f in ev["findings"] if f["kind"] == "c2_checkin"][0]
    assert checkin["attribution"] == "assumed" and not checkin.get("corroborated_by")
    assert ev["score"] == 4.6 and verdict["label"] == "SUSPICIOUS"
    # a finding of the same endpoint, of any process, still vouches for it
    results.pop("memory_evidence")
    results["network_beaconing"] = {"evidence_findings": tdc.memory_evidence.beaconing_from_connections(
        [(1000.0 + 60 * i, "198.51.100.100", 80) for i in range(8)], process="other.exe")}
    tdc._compute_verdict(results, [])
    checkin = [f for f in results["memory_evidence"]["findings"] if f["kind"] == "c2_checkin"][0]
    assert checkin["corroborated_by"] == ["sysmon-network"]


def test_only_a_pid_keeps_a_finding_from_being_assumed(tdc):
    """Regressions covered (final review I1): a finding that named a process, or
    one without an owner to give it, was not marked assumed and so was
    corroborated through the process about any endpoint."""
    results = {"network": {"evidence_findings": [
        {"source": "network", "kind": "dga_pattern", "key": "a", "process": "x.exe"},
        {"source": "network", "kind": "dga_pattern", "key": "b", "process": "", "pid": 77},
        {"source": "network", "kind": "dga_pattern", "key": "c", "process": ""}]}}
    got = tdc.memory_evidence.collect(results, network_process="evil.exe")
    assert [(f["process"], f.get("attribution")) for f in got] == [
        ("x.exe", "assumed"), ("", None), ("evil.exe", "assumed")]
    assert [(f["process"], f.get("attribution")) for f in tdc.memory_evidence.collect(results)] == [
        ("x.exe", "assumed"), ("", None), ("", "assumed")]


def test_an_import_that_names_the_process_does_not_vouch_for_its_check_in(client, tdc, tmp_path, monkeypatch):
    """Regressions covered (final review I1): the import's ``process`` field
    writes the name into every finding, which then was not "assumed": a
    Sysmon beacon of evil.exe to a different address (203.0.113.9)
    corroborated the check-in to evil.top, 7.0 MALICIOUS. Now as without the
    field: 4.6 SUSPICIOUS."""
    for proc in ("", "evil.exe"):
        tdc._net_reports = tdc._ResultStore(str(tmp_path / ("nr" + proc)))
        assert _upload(client, _pcap_with_http_c2(tmp_path), sha256=SAMPLE, process=proc).status_code == 200
        d = _verdict_with_sysmon_beacon(client, tdc, monkeypatch, ip="203.0.113.9")
        ev = d["memory_evidence"]
        checkin = [f for f in ev["findings"] if f["kind"] == "c2_checkin"][0]
        assert checkin["attribution"] == "assumed" and not checkin.get("corroborated_by"), proc
        assert ev["score"] == 4.6 and d["verdict"]["label"] == "SUSPICIOUS", proc


def test_without_an_owner_a_host_finding_does_not_vouch_for_the_check_in(tdc):
    """Regressions covered (final review I1): with no process known, the
    check-in (process "") and a pe-sieve finding (process "") shared the key ""
    and the PE corroborated the check-in: 7.0 MALICIOUS."""
    checkin = dict(_checkin(tdc), needs_corroboration=True, base_weight=4.0)
    pe = dict(tdc.memory_evidence.MemoryFinding(source="pe-sieve", kind="reflective_pe", process="",
                                                identity=("r",)))
    results = {"aether": {"evidence_findings": [pe]}, "network": {"evidence_findings": [checkin]}}
    verdict = tdc._compute_verdict(results, [])
    ev = results["memory_evidence"]
    got = [f for f in ev["findings"] if f["kind"] == "c2_checkin"][0]
    assert got["process"] == "" and got["attribution"] == "assumed" and not got.get("corroborated_by")
    assert ev["score"] == 4.6 and verdict["label"] == "SUSPICIOUS"


def test_the_owner_is_never_a_child_seen_on_the_named_pipes(tdc):
    """Regressions covered: the named pipes cover the sample's whole process
    subtree, so the owner taken from them could be a child. Only the root
    PID's own image (its Sysmon connections) or the named process counts."""
    pipe = dict(tdc.memory_evidence.MemoryFinding(source="sysmon-pipes", kind="pipe_c2_default",
                                                  process="child.exe", identity=("p",)))
    results = {"named_pipes": {"evidence_findings": [pipe]}, "network": {"evidence_findings": [_checkin(tdc)]}}
    tdc._compute_verdict(results, [])
    got = [f for f in results["memory_evidence"]["findings"] + results["memory_evidence"]["suppressed"]
           if f["kind"] == "c2_checkin"][0]
    assert got["process"] == "" and got["attribution"] == "assumed"


# --- the web UI without the network packages (final review I3) -----------------------------------

_WITHOUT_PACKAGES = r'''
import io, json, os, sys, tempfile
root = sys.argv[1]
sys.path[:0] = [os.path.join(root, "webui"), os.path.join(root, "tests")]
os.environ["TDC_NO_BACKGROUND"] = "1"
os.environ["TDC_LOG_DIR"] = tempfile.mkdtemp(prefix="tdc-test-logs-")
os.environ.pop("TDC_VM_WEBUI", None)
for name in sys.argv[2:]:
    sys.modules[name] = None                 # "import dpkt" raises ImportError
import app as tdc
from _pytest.monkeypatch import MonkeyPatch
from test_api_payloads import _results_without_the_vm
mp = MonkeyPatch()
tmp = tempfile.mkdtemp()
mp.setattr(tdc, "_net_reports", tdc._ResultStore(os.path.join(tmp, "net_results")))
mp.setattr(tdc, "_net_baseline", tdc.net_baseline.NetBaseline(os.path.join(tmp, "bl.json")))
mp.setattr(tdc, "_load_submissions", lambda: [])
mp.setattr(tdc, "SUBMISSIONS_FILE", os.path.join(tmp, "submissions.json"))
mp.setattr(tdc, "VM_WEBUI_URL", "")
_results_without_the_vm(tdc, mp)
client = tdc.app.test_client()
out = {"net_analyze": tdc.net_analyze is None}
for url in ("/api/network/import", "/api/network/baseline/capture"):
    r = client.post(url, data={"file": (io.BytesIO(b"x"), "c.pcap")}, content_type="multipart/form-data")
    out[url] = [r.status_code, r.get_json().get("error", "")]
for url in ("/api/network/reports", "/api/network/baseline", "/api/detonation/results?sha256=" + "a1" * 32, "/"):
    out[url] = client.get(url).status_code
print(json.dumps(out))
'''


@pytest.mark.parametrize("blocked", [("dpkt",), ("yaml",), ("cryptography",)])
def test_without_the_network_packages_the_web_ui_still_runs(blocked, tmp_path):
    """Regressions covered (final review I3): app.py imported net_analyze (dpkt,
    PyYAML, cryptography) at the top, and no deploy to an existing VM runs pip:
    the whole web UI failed to start. Now only the routes that analyze a capture
    answer, with a 503 that names the fix."""
    import subprocess
    import sys
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    script = tmp_path / "without.py"
    script.write_text(_WITHOUT_PACKAGES)
    run = subprocess.run([sys.executable, str(script), root] + list(blocked),
                         capture_output=True, text=True, timeout=300)
    assert run.returncode == 0, run.stderr[-2000:]
    out = json.loads(run.stdout.strip().splitlines()[-1])
    assert out["net_analyze"] is True
    for url in ("/api/network/import", "/api/network/baseline/capture"):
        status, error = out[url]
        assert status == 503 and "pip install -r webui/requirements.txt" in error, url
    assert out["/api/network/reports"] == 200 and out["/api/network/baseline"] == 200
    assert out["/api/detonation/results?sha256=" + "a1" * 32] == 200
    assert out["/"] == 200


def test_the_flask_the_requirements_allow_lets_a_request_set_its_own_limit():
    """Regressions covered (final review I4): ``flask>=3.0`` allowed Flask 3.0,
    where ``request.max_content_length`` is a read-only property (the setter
    came with 3.1), and every import then answered 500."""
    import re
    from importlib.metadata import version
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(root, "webui", "requirements.txt")) as fh:
        pins = dict(re.match(r"([A-Za-z0-9_-]+)\s*>=\s*([0-9.]+)", line).groups()
                    for line in fh if line.strip() and not line.startswith("#"))
    assert tuple(int(p) for p in pins["flask"].split(".")[:2]) >= (3, 1)
    assert tuple(int(p) for p in version("flask").split(".")[:2]) >= (3, 1)
    from flask import Flask, request
    app = Flask("limit")
    with app.test_request_context("/", method="POST"):
        request.max_content_length = 10
        assert request.max_content_length == 10


def test_the_reports_list_says_which_report_is_incomplete(client, tmp_path, monkeypatch):
    monkeypatch.setattr(na.net_analyze, "MAX_EVENTS_PER_FLOW", 50)
    cap = Capture()
    na._padded_c2(cap, pad_gets=200)
    assert _upload(client, _write(tmp_path, cap, "pad.pcap"), "pad.pcap").status_code == 200
    assert _upload(client, _pcap_with_http_c2(tmp_path), "whole.pcap").status_code == 200
    rows = {r["filename"]: r["summary"] for r in client.get("/api/network/reports").get_json()["reports"]}
    assert any("more than 50 events" in line for line in rows["pad.pcap"]["incomplete"])
    assert rows["whole.pcap"]["incomplete"] == []


def test_a_report_a_session_stores_is_kept_listed_and_polled_as_an_imported_one(client, tdc, tmp_path, monkeypatch):
    """Regressions covered: the import route kept its report inside the route, so a fake-internet session had no way
    to store its report the same way. ``_net_store_report`` is that step; a session's report (``filename``
    capture.pcap, the sample's hash) is fetched by id, listed with a summary that says what was incomplete, and is
    the sample's newest report."""
    import net_analyze
    report = net_analyze.analyze_pcap(_pcap_with_http_c2(tmp_path), mode="isolated")
    report.update(id="ab" * 16, filename="capture.pcap", sample_sha256=SAMPLE,
                  session={"incomplete": ["isolation lost 5 s into the session: rule missing"]})
    assert tdc._net_store_report(report) is report and report["timestamp"]
    assert client.get("/api/network/report?id=" + "ab" * 16).get_json()["session"] == report["session"]
    [row] = client.get("/api/network/reports").get_json()["reports"]
    assert row["id"] == "ab" * 16 and row["mode"] == "isolated" and row["sample_sha256"] == SAMPLE
    assert "isolation lost 5 s into the session: rule missing" in row["summary"]["incomplete"]
    assert _poll(client, tdc, monkeypatch, "sha256=%s" % SAMPLE).get_json()["network"]["id"] == "ab" * 16


# --- the routes of a fake-internet session (Task 12) ---------------------------------------------

import threading
import time

import net_runner
import net_session
import net_system

SESSION = "/api/network/session"
EXTEND = "/api/network/session/extend"


class _Clock:
    def __init__(self):
        self.now = time.time()

    def __call__(self):
        return self.now


# The operator's browser runs on the host: its requests come from the guest's gateway, not from inside the guest
# (a session control from inside the guest is a stop or an extension possibly by the sample, Ruling 195).
OPERATOR = "10.0.0.1"


@pytest.fixture
def client(tdc):
    c = tdc.app.test_client()
    c.environ_base["REMOTE_ADDR"] = OPERATOR
    return c


@pytest.fixture
def machine(tdc, tmp_path, monkeypatch):
    """The module's one runner replaced by one on a fake machine: its artifacts, adapter note and CA note are the
    test's own, it listens on nothing, and it keeps its report as the web UI does. Whatever is left running is
    stopped after the test, so no capture file stays open."""
    clock = _Clock()
    ops = net_system.FakeSystemOps()
    runner = net_runner.SessionRunner(
        ops=ops, index=7, artifact_root=str(tmp_path / "network"),
        state_path=str(tmp_path / "session_adapter.json"), ca_state_path=str(tmp_path / "session_ca.json"),
        clock=clock, store=lambda report: tdc._net_store_report(report), network=None)
    monkeypatch.setattr(tdc, "_net_runner", runner)
    runner.clock_ = clock
    runner.ops_ = ops
    yield runner
    _settle()
    if runner.status()["busy"]:
        try:
            runner.stop()
        except Exception:
            pass


def _settle():
    """Wait for the background work of the session routes (Ruling 187: the start and the stop answer 202 at once)."""
    assert sys.modules["app"]._net_jobs_wait(30)


def _start(client, **body):
    """POST the start and wait for the session to have started (or failed to): the answer of the POST."""
    body.setdefault("mode", "isolated")
    r = client.post(SESSION, json=body)
    _settle()
    return r


def _started(client, **body):
    """A session started through the route: 202 at once, then running, as GET says."""
    r = _start(client, **body)
    assert r.status_code == 202, r.get_json()
    return client.get(SESSION).get_json()


def _stop(client):
    """DELETE and wait for the stop: (the 202's answer, the session that ended as GET's ``last`` says)."""
    r = client.delete(SESSION)
    _settle()
    return r, client.get(SESSION).get_json()["last"]


def test_starting_a_session_answers_202_at_once_and_then_runs_with_its_deadline_and_mode(client, machine):
    """Ruling 187 (V1): the answer is made before the machine is changed - a request open while the rule is written
    and the adapter switched never got its answer - with the connection closed after it; the start runs behind."""
    seen = []
    real = machine.run_start

    def run_start():
        seen.append(dict(machine.ops_.cas))             # nothing was installed when the answer was made
        return real()

    machine.run_start = run_start
    r = _start(client, process="x.exe", sha256=SAMPLE)
    assert r.status_code == 202 and r.headers["Connection"] == "close"
    answer = r.get_json()
    assert answer["phase"] == "starting" and answer["busy"] is True and answer["running"] is False
    assert answer["mode"] == "isolated" and answer["id"] and seen == [{}]
    got = client.get(SESSION).get_json()
    assert got["id"] == answer["id"]
    assert got["running"] is True and got["phase"] == "running"
    assert got["mode"] == "isolated" and got["process"] == "x.exe" and got["sha256"] == SAMPLE
    assert got["remaining"] == pytest.approx(net_session.START_BUDGET_S)
    assert got["deadline"] == pytest.approx(machine.clock_.now + net_session.START_BUDGET_S)
    assert got["hard_cap_at"] == pytest.approx(machine.clock_.now + net_session.HARD_CAP_S)


def test_a_session_may_start_in_passthrough_mode_with_names(client, machine):
    got = _started(client, mode="isolated+passthrough", passthrough=["example.org", "203.0.113.5:443"])
    assert got["mode"] == "isolated+passthrough" and got["running"] is True
    assert got["passthrough"] == ["example.org", "203.0.113.5:443"]


def test_a_second_start_answers_409_and_names_the_running_session(client, machine):
    first = _started(client, process="x.exe", sha256=SAMPLE)
    r = _start(client, process="y.exe")
    assert r.status_code == 409
    got = r.get_json()
    assert first["id"] in got["error"] and got["session"]["id"] == first["id"]
    assert got["session"]["mode"] == "isolated" and got["session"]["sha256"] == SAMPLE
    assert got["busy"] is True
    assert client.get(SESSION).get_json()["id"] == first["id"]


def test_the_status_carries_the_remaining_seconds_and_every_extension(client, machine):
    _started(client)
    machine.clock_.now += 100
    got = client.get(SESSION).get_json()
    assert got["remaining"] == pytest.approx(net_session.START_BUDGET_S - 100)
    assert got["mode"] == "isolated" and got["events"] == 0 and got["log"] == []
    assert client.post(EXTEND, json={"seconds": 60}).status_code == 200
    got = client.get(SESSION).get_json()
    assert got["remaining"] == pytest.approx(net_session.START_BUDGET_S - 100 + 60)
    [entry] = got["log"]
    assert entry["seconds"] == 60 and entry["operator"] is True and entry["capped"] is False


def test_extend_answers_the_seconds_granted(client, machine):
    _started(client)
    r = client.post(EXTEND, json={"seconds": 120})
    assert r.status_code == 200
    got = r.get_json()
    assert got["granted"] == 120 and got["requested"] == 120 and got["capped"] is False
    assert got["remaining"] == pytest.approx(net_session.START_BUDGET_S + 120)


def test_extend_refuses_more_than_the_hard_cap(client, machine):
    """Ruling 158: capped -> 200 with the seconds the cap left and ``capped``; nothing left to grant -> 409 with
    the time left to the cap."""
    _started(client)
    left = net_session.HARD_CAP_S - net_session.START_BUDGET_S
    r = client.post(EXTEND, json={"seconds": left + 600})
    assert r.status_code == 200
    got = r.get_json()
    assert got["granted"] == pytest.approx(left) and got["requested"] == left + 600 and got["capped"] is True
    assert got["remaining"] == pytest.approx(net_session.HARD_CAP_S)
    machine.clock_.now += 10
    r = client.post(EXTEND, json={"seconds": 60})
    assert r.status_code == 409
    got = r.get_json()
    assert got["granted"] == 0 and got["capped"] is True
    assert got["cap_remaining"] == pytest.approx(net_session.HARD_CAP_S - 10)
    assert str(int(net_session.HARD_CAP_S - 10)) in got["error"] and "hard cap" in got["error"]
    assert client.get(SESSION).get_json()["remaining"] == pytest.approx(net_session.HARD_CAP_S - 10)


@pytest.mark.parametrize("source", ["127.0.0.1", "::1", "::ffff:127.0.0.1", "10.0.0.5", "198.18.0.7"])
def test_a_stop_from_inside_the_guest_runs_but_ends_as_guest_and_the_report_says_so(client, machine, tdc, source):
    """Final review I2, Ruling 195: a sample without admin rights can ask for the stop through the loopback (the
    isolation exempts it); it is done, but it is not the operator's, and the report is incomplete."""
    _started(client, process="x.exe", sha256=SAMPLE)
    r = client.delete(SESSION, environ_base={"REMOTE_ADDR": source})
    _settle()
    assert r.status_code == 202
    last = client.get(SESSION).get_json()["last"]
    assert last["reason"] == "guest" and last["source"] == source
    reason = net_runner.GUEST_STOP % source
    assert reason in last["incomplete"]
    report = client.get("/api/network/report?id=" + last["report_id"]).get_json()
    assert report["session"]["end_reason"] == "guest" and reason in report["session"]["incomplete"]
    assert report["session"]["controls"][-1]["source"] == source and report["session"]["controls"][-1]["guest"]
    assert machine.ops_.rules == {}                 # the machine is given back as at any stop
    with open(os.path.join(last["dir"], "session.log"), encoding="utf-8") as f:
        assert "stop: guest, asked from %s (inside the guest)" % source in f.read()


def test_the_operators_stop_and_extension_are_recorded_with_their_source_and_change_nothing_else(client, machine):
    _started(client, process="x.exe", sha256=SAMPLE)
    assert client.post(EXTEND, json={"seconds": 60}).status_code == 200
    _r, last = _stop(client)
    assert last["reason"] == "operator" and last["source"] == OPERATOR and last["incomplete"] == []
    report = client.get("/api/network/report?id=" + last["report_id"]).get_json()
    assert [(c["action"], c["source"], c["guest"]) for c in report["session"]["controls"]] == [
        ("extend", OPERATOR, False), ("stop", OPERATOR, False)]


def test_an_extension_from_inside_the_guest_is_granted_logged_as_guest_and_makes_the_report_incomplete(client,
                                                                                                   machine):
    _started(client, process="x.exe", sha256=SAMPLE)
    for _ in range(2):
        r = client.post(EXTEND, json={"seconds": 60}, environ_base={"REMOTE_ADDR": "127.0.0.1"})
        assert r.status_code == 200 and r.get_json()["granted"] == 60
    state = client.get(SESSION).get_json()
    assert [e["reason"] for e in state["log"] if e["operator"]] == ["guest (a request from 127.0.0.1)"] * 2
    _r, last = _stop(client)
    assert last["reason"] == "operator"
    assert last["incomplete"] == [net_runner.GUEST_EXTEND % (2, "127.0.0.1", 120)]


def test_stopping_answers_202_at_once_and_the_report_id_follows_in_the_status(client, machine, tdc):
    started = _started(client, process="x.exe", sha256=SAMPLE)
    seen = []
    real = machine.run_stop

    def run_stop(*a, **kw):
        seen.append(dict(machine.ops_.rules))           # the rule still stood when the answer was made
        return real(*a, **kw)

    machine.run_stop = run_stop
    r, got = _stop(client)
    assert r.status_code == 202 and r.headers["Connection"] == "close"
    answer = r.get_json()
    assert answer["phase"] == "stopping" and answer["session_id"] == started["id"] and seen and seen[0]
    assert got["id"] == started["id"]
    assert _hex32(got["report_id"]) and got["reason"] == "operator" and got["stored"] is True
    assert got["failed"] == [] and got["incomplete"] == []
    report = client.get("/api/network/report?id=" + got["report_id"])
    assert report.status_code == 200
    body = report.get_json()
    assert body["mode"] == "isolated" and body["sample_sha256"] == SAMPLE and body["filename"] == "capture.pcap"
    assert got["report_id"] in [x["id"] for x in client.get("/api/network/reports").get_json()["reports"]]
    after = client.get(SESSION).get_json()
    assert after["phase"] == "idle" and after["running"] is False and after["last"]["report_id"] == got["report_id"]


def _hex32(value):
    import re
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{32}", value) is not None


def test_a_stop_leaves_the_machine_as_it_was_and_the_next_start_works(client, machine):
    _started(client)
    assert _stop(client)[0].status_code == 202
    assert machine.ops_.rules == {} and machine.ops_.cas == {}
    assert _started(client)["running"] is True


def test_without_a_session_the_status_says_so(client, machine):
    r = client.get(SESSION)
    assert r.status_code == 200
    got = r.get_json()
    assert got["phase"] == "idle" and got["running"] is False and got["busy"] is False
    assert "no network session" in got["message"] and got["last"] is None


def test_the_status_shows_what_the_recovery_at_the_start_of_tdc_took_back_and_what_failed(client, machine, tdc):
    assert client.get(SESSION).get_json()["recovery"] == {"ran": False, "at": None, "taken_back": [], "failed": []}
    machine.ops_.add_firewall_rule("TDC-NET-ISOLATE", {"direction": "out", "action": "block",
                                                       "remote_address": ["8.8.8.8"]})
    with open(machine.ca_state_path, "w") as f:
        json.dump({"thumbprints": ["AB" * 20]}, f)
    machine.ops_.roots["AB" * 20] = 'CN="TDC fake internet, session CA 0a1b2c3d", O=Detonation Chamber'
    machine.ops_.fail["remove_ca"] = net_system.SystemOpsError("certutil: access denied")
    assert tdc._start_net_recovery(windows=False) is None         # off Windows nothing is recovered
    assert client.get(SESSION).get_json()["recovery"]["ran"] is False
    thread = tdc._start_net_recovery(windows=True)
    thread.join(10)
    got = client.get(SESSION).get_json()
    assert got["phase"] == "idle" and got["recovery"]["ran"] is True
    assert [t["step"] for t in got["recovery"]["taken_back"]] == ["rule"]
    assert got["recovery"]["failed"] == [{"step": "ca", "error": "certutil: access denied"}]
    assert machine.ops_.rules == {}


def test_a_start_on_a_machine_without_a_default_route_fails_and_the_status_names_it(client, tdc, tmp_path, monkeypatch):
    ops = net_system.FakeSystemOps(default_routes=[])
    runner = net_runner.SessionRunner(
        ops=ops, artifact_root=str(tmp_path / "network"), state_path=str(tmp_path / "session_adapter.json"),
        ca_state_path=str(tmp_path / "session_ca.json"), network=None)
    monkeypatch.setattr(tdc, "_net_runner", runner)
    r = _start(client)
    assert r.status_code == 202
    got = client.get(SESSION).get_json()
    assert got["phase"] == "idle" and "default route" in got["last_start_error"]
    assert ops.cas == {} and ops.rules == {}


def test_the_recovery_at_the_start_makes_the_runner_itself_and_says_what_failed(client, tdc, monkeypatch):
    monkeypatch.setattr(tdc, "_net_runner", None)
    thread = tdc._start_net_recovery(windows=True)
    thread.join(20)
    runner = tdc._net_runner
    assert isinstance(runner, net_runner.SessionRunner)
    recovery = client.get(SESSION).get_json()["recovery"]
    assert recovery["ran"] is True                          # off Windows the machine cannot be reached: said so
    assert recovery["failed"] and "Windows" in recovery["failed"][0]["error"]


def test_a_start_while_the_recovery_runs_answers_409_naming_it(client, machine):
    release = threading.Event()
    reading = threading.Event()
    real = machine.ops_.read_addressing

    def slow(index):
        reading.set()
        release.wait(10)
        return real(index)

    machine.ops_.read_addressing = slow
    thread = machine.recover(background=True)
    try:
        reading.wait(10)
        r = _start(client)
        assert r.status_code == 409 and "recover" in r.get_json()["error"] and r.get_json()["busy"] is True
        assert client.get(SESSION).get_json()["phase"] == "recovering"
    finally:
        release.set()
        thread.join(10)
    assert _started(client)["running"] is True


def test_stopping_or_extending_without_a_session_is_404(client, machine):
    r = client.delete(SESSION)
    assert r.status_code == 404 and "no network session" in r.get_json()["error"]
    r = client.post(EXTEND, json={"seconds": 30})
    assert r.status_code == 404 and "no network session" in r.get_json()["error"]


def test_the_status_of_a_failed_start_says_why(client, machine):
    machine.ops_.fail["install_ca"] = net_system.SystemOpsError("a CA note of an earlier session is left")
    r = _start(client)
    assert r.status_code == 202 and r.get_json()["phase"] == "starting"
    got = client.get(SESSION).get_json()
    assert got["phase"] == "idle" and got["last_start_error"] == "a CA note of an earlier session is left"


def test_an_unexpected_failure_at_start_names_it_in_the_status_and_changes_nothing(client, machine):
    machine.ops_.fail["read_addressing"] = KeyError("boom")
    assert _start(client).status_code == 202
    got = client.get(SESSION).get_json()
    assert got["phase"] == "idle" and "boom" in got["last_start_error"]
    assert machine.ops_.rules == {} and machine.ops_.cas == {}


@pytest.mark.parametrize("body, why", [
    ({"mode": "online"}, "online"),
    ({"mode": "offline"}, "mode"),
    ({"mode": 5}, "mode"),
    ({"mode": ["isolated"]}, "mode"),
    ({"process": 5}, "process"),
    ({"process": "x" * 261}, "process"),
    ({"sha256": "abc"}, "sha256"),
    ({"sha256": "g" * 64}, "sha256"),
    ({"sha256": "a" * 63 + "\n"}, "sha256"),
    ({"sha256": 5}, "sha256"),
    ({"passthrough": "example.org"}, "passthrough"),
    ({"passthrough": [5]}, "passthrough"),
    ({"passthrough": [{"a": 1}]}, "passthrough"),
    ({"passthrough": ["a b"]}, "passthrough"),
    ({"passthrough": ["a\nb"]}, "passthrough"),
    ({"passthrough": ["a" * 256]}, "passthrough"),
    ({"passthrough": ["a.example"] * 101, "mode": "isolated+passthrough"}, "passthrough"),
    ({"passthrough": ["example.org"]}, "passthrough"),
])
def test_a_start_with_bad_input_is_a_400_with_a_message_and_starts_nothing(client, machine, body, why):
    body = dict({"mode": "isolated"}, **body)
    r = client.post(SESSION, json=body)
    assert r.status_code == 400
    assert why in r.get_json()["error"]
    assert client.get(SESSION).get_json()["phase"] == "idle"
    assert machine.ops_.calls == []


@pytest.mark.parametrize("raw", [b"[1]", b'"x"', b"null", b"{nope", b"5"])
def test_a_body_that_is_no_json_object_is_a_400(client, machine, raw):
    r = client.post(SESSION, data=raw, content_type="application/json")
    assert r.status_code == 400 and "JSON object" in r.get_json()["error"]


@pytest.mark.parametrize("raw", [b"", b"{}", b'{"seconds": NaN}', b'{"process": "x.exe", "sha256": ""}',
                                 b'{"mode": null}'])
def test_a_start_without_a_mode_is_a_400_and_touches_nothing(client, machine, raw):
    """Regressions covered (review I1): an empty body, or one meant for another route, started a session with its
    firewall rule and CA install: the mode is chosen explicitly."""
    r = client.post(SESSION, data=raw, content_type="application/json")
    assert r.status_code == 400
    assert r.get_json()["error"] == "mode is required: one of isolated, isolated+passthrough"
    assert machine.ops_.calls == [] and machine.ops_.rules == {} and machine.ops_.cas == {}
    assert client.get(SESSION).get_json()["phase"] == "idle"
    assert not os.path.exists(machine.artifact_root)


def test_a_start_with_no_body_at_all_is_a_400_too(client, machine):
    assert client.post(SESSION).status_code == 400
    assert machine.ops_.calls == []


def test_the_sample_hash_may_be_written_in_capitals(client, machine):
    assert _start(client, sha256=SAMPLE.upper()).get_json()["sha256"] == SAMPLE


@pytest.mark.parametrize("seconds", [0, -5, True, False, "60", None, [60], {"s": 1}, float("nan"),
                                     float("inf"), 10 ** 400])
def test_extend_with_bad_seconds_is_a_400_and_changes_nothing(client, machine, seconds):
    _started(client)
    before = client.get(SESSION).get_json()["deadline"]
    r = client.post(EXTEND, json={"seconds": seconds})
    assert r.status_code == 400 and "seconds" in r.get_json()["error"]
    assert client.get(SESSION).get_json()["deadline"] == before


def test_extend_without_seconds_or_with_a_body_that_is_no_object_is_a_400(client, machine):
    _started(client)
    assert client.post(EXTEND, json={}).status_code == 400
    assert client.post(EXTEND, data=b"[5]", content_type="application/json").status_code == 400
    assert client.post(EXTEND).status_code == 400


def test_a_password_in_the_process_field_is_in_no_answer_of_the_session(client, machine):
    secret = "hunter2secret"
    r = _start(client, process="x.exe --password=%s" % secret)
    assert r.status_code == 202 and secret not in r.get_data(as_text=True)
    assert secret not in client.get(SESSION).get_data(as_text=True)
    out, last = _stop(client)
    assert secret not in out.get_data(as_text=True) and secret not in client.get(SESSION).get_data(as_text=True)
    assert secret not in client.get("/api/network/report?id=" + last["report_id"]).get_data(as_text=True)


def test_a_session_that_is_stopping_or_starting_is_409_for_the_others(client, machine):
    machine._phase = net_runner.STOPPING
    machine._info = {"id": "i" * 32, "mode": "isolated", "sha256": "", "started": 1.0}
    try:
        assert client.delete(SESSION).status_code == 409
        assert client.post(EXTEND, json={"seconds": 5}).status_code == 409
        assert _start(client).status_code == 409
        assert client.get(SESSION).get_json()["phase"] == "stopping"
    finally:
        machine._phase = net_runner.IDLE
        machine._info = None


def test_a_stop_between_the_look_and_the_extension_is_no_session_and_not_an_attribute_error(tmp_path):
    runner = net_runner.SessionRunner(ops=net_system.FakeSystemOps(), artifact_root=str(tmp_path), network=None)
    with pytest.raises(net_runner.NoSession):
        runner.extend(30)


def test_the_runner_is_made_at_the_first_request_and_needs_no_windows(client, tdc, monkeypatch):
    monkeypatch.setattr(tdc, "_net_runner", None)
    assert client.get(SESSION).get_json()["phase"] == "idle"
    runner = tdc._net_runner
    assert isinstance(runner, net_runner.SessionRunner) and runner.ops is None
    assert tdc._net_session_runner() is runner and client.get(SESSION).status_code == 200
    assert runner.store is not None and runner.baseline is tdc._net_baseline


_WITHOUT_SESSION = _WITHOUT_PACKAGES.split('out = {"net_analyze"')[0] + r'''
out = {"net_runner": tdc.net_runner is None, "net_record": tdc.net_record is None}
for method, url in (("post", "/api/network/session"), ("get", "/api/network/session"),
                    ("post", "/api/network/session/extend"), ("delete", "/api/network/session"),
                    ("post", "/api/network/recording"), ("get", "/api/network/recording"),
                    ("delete", "/api/network/recording"), ("get", "/api/network/recording/file")):
    r = getattr(client, method)(url, json={"mode": "isolated", "seconds": 5})
    out[method + " " + url] = [r.status_code, r.get_json().get("error", "")]
out["reports"] = client.get("/api/network/reports").status_code
out["/"] = client.get("/").status_code
print(json.dumps(out))
'''


@pytest.mark.parametrize("blocked", [("dpkt",), ("yaml",), ("cryptography",)])
def test_the_routes_answer_503_naming_the_fix_when_a_dependency_is_missing(blocked, tmp_path):
    import subprocess
    import sys
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    script = tmp_path / "without_session.py"
    script.write_text(_WITHOUT_SESSION)
    run = subprocess.run([sys.executable, str(script), root] + list(blocked),
                         capture_output=True, text=True, timeout=300)
    assert run.returncode == 0, run.stderr[-2000:]
    out = json.loads(run.stdout.strip().splitlines()[-1])
    # the recording of the adapter is built on the same packages, so its four routes answer the same 503
    assert out["net_runner"] is True and out["net_record"] is True
    for key in ("post /api/network/session", "get /api/network/session",
                "post /api/network/session/extend", "delete /api/network/session",
                "post /api/network/recording", "get /api/network/recording",
                "delete /api/network/recording", "get /api/network/recording/file"):
        status, error = out[key]
        assert status == 503 and "pip install -r webui/requirements.txt" in error, key
    assert out["reports"] == 200 and out["/"] == 200


# --- the Sysmon reader the runner correlates with (Task 15) ----------------------------------------------------------

_EID3 = """<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>3</EventID></System>
<EventData><Data Name='UtcTime'>2026-11-27 10:00:01.250</Data><Data Name='ProcessId'>4242</Data>
<Data Name='Image'>C:\\Users\\a\\evil.exe</Data><Data Name='Protocol'>tcp</Data><Data Name='Initiated'>true</Data>
<Data Name='SourceIp'>192.168.64.4</Data><Data Name='SourcePort'>49300</Data>
<Data Name='DestinationIp'>198.18.0.5</Data><Data Name='DestinationHostname'>c2.evil</Data>
<Data Name='DestinationPort'>443</Data></EventData></Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>3</EventID></System>
<EventData><Data Name='UtcTime'>not a time</Data><Data Name='ProcessId'>1</Data></EventData></Event>"""


def test_the_sysmon_reader_gives_the_runner_network_connects_between_two_times(tdc, monkeypatch):
    asked = []

    def query(log, query=None, count=None, newest_first=True, timeout=30):
        asked.append((log, query, count, newest_first))
        return _EID3, types.SimpleNamespace(returncode=0, stderr=b"")

    monkeypatch.setattr(tdc, "_is_sysmon_running", lambda: True)
    monkeypatch.setattr(tdc, "_wevtutil_query", query)
    start = 1795773600.0                                   # 2026-11-27 10:00:00 UTC
    [record] = tdc._net_sysmon_connections(start, start + 60)
    assert record == {"ts": start + 1.25, "pid": 4242, "image": "C:\\Users\\a\\evil.exe", "protocol": "tcp",
                      "initiated": True, "src_ip": "192.168.64.4", "src_port": 49300, "dest_ip": "198.18.0.5",
                      "dest_port": 443, "dest_hostname": "c2.evil"}
    [(log, xpath, count, newest_first)] = asked
    assert log == "Microsoft-Windows-Sysmon/Operational" and "EventID=3" in xpath
    assert "2026-11-27T10:00:00.000Z" in xpath and "2026-11-27T10:01:00.000Z" in xpath and count
    assert newest_first is False        # a cut loses the session's end, not its first contact


def test_a_wevtutil_that_fails_is_an_error_not_an_empty_read(tdc, monkeypatch):
    monkeypatch.setattr(tdc, "_is_sysmon_running", lambda: True)
    monkeypatch.setattr(tdc, "_wevtutil_query", lambda *a, **kw: (
        "", types.SimpleNamespace(returncode=15007, stderr="The specified channel could not be found.".encode(
            "utf-16-le"))))
    with pytest.raises(RuntimeError, match="15007.*channel could not be found"):
        tdc._net_sysmon_connections(0.0, 1.0)


def test_a_read_that_reaches_the_cap_says_where_it_was_cut(tdc, monkeypatch):
    monkeypatch.setattr(tdc, "_is_sysmon_running", lambda: True)
    monkeypatch.setattr(tdc, "_NET_SYSMON_MAX", 1)
    monkeypatch.setattr(tdc, "_wevtutil_query", lambda *a, **kw: (_EID3, types.SimpleNamespace(returncode=0,
                                                                                                stderr=b"")))
    start = 1795773600.0
    read = tdc._net_sysmon_connections(start, start + 60)
    assert read["cut_at"] == 1 and read["complete_until"] == start + 1.25
    assert [r["pid"] for r in read["records"]] == [4242]


def test_the_sysmon_reader_says_when_sysmon_is_not_running(tdc, monkeypatch):
    monkeypatch.setattr(tdc, "_is_sysmon_running", lambda: False)
    with pytest.raises(RuntimeError, match="Sysmon is not running"):
        tdc._net_sysmon_connections(0.0, 1.0)


def test_the_module_runner_is_given_the_sysmon_reader(client, tdc, monkeypatch):
    monkeypatch.setattr(tdc, "_net_runner", None)
    assert tdc._net_session_runner().sysmon_reader is tdc._net_sysmon_connections


# --- the sample's process tree for a session (Task 16) -------------------------------------------------------------

def _iso(ts):
    import datetime
    return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).isoformat()


def _tree_events(start):
    from conftest import make_sysmon_create
    return [
        make_sysmon_create(2964, _iso(start - 3600), r"C:\DetonatorAgent\DetonatorAgent.exe", 1),
        make_sysmon_create(4072, _iso(start + 5), r"C:\Users\Public\x.exe", 2964, r"C:\DetonatorAgent\DetonatorAgent.exe"),
        make_sysmon_create(4100, _iso(start + 7), r"C:\Windows\System32\rundll32.exe", 4072, r"C:\Users\Public\x.exe"),
        make_sysmon_create(5000, _iso(start - 7200), r"C:\Windows\explorer.exe", 1),
        make_sysmon_create(6000, _iso(start - 7200), r"C:\Windows\System32\svchost.exe", 1),
        make_sysmon_create(4072, _iso(start - 9000), r"C:\Windows\System32\notepad.exe", 1),   # an earlier holder of 4072
        {"event_id": 8, "pid": "4100", "source_pid": "4100", "target_pid": "5000", "timestamp": _iso(start + 9),
         "target_image": r"C:\Windows\explorer.exe"},
        make_sysmon_create(5100, _iso(start + 12), r"C:\Windows\System32\cmd.exe", 5000, r"C:\Windows\explorer.exe"),
        {"event_id": 8, "pid": "6000", "source_pid": "6000", "target_pid": "4072", "timestamp": _iso(start + 10),
         "target_image": r"C:\Users\Public\x.exe"},
    ]


def test_the_samples_tree_for_a_session_holds_its_children_and_the_processes_it_injected(tdc, monkeypatch):
    start = 1795773600.0
    asked = []
    monkeypatch.setattr(tdc, "_is_sysmon_running", lambda: True)
    monkeypatch.setattr(tdc, "_read_sysmon_events", lambda **kw: asked.append(kw) or _tree_events(start))
    tree = tdc._net_sample_tree("x.exe", "", start, start + 60, agent_pids=[2964])
    members = {m["pid"]: (m["process"], m["why"]) for m in tree["members"]}
    assert members == {4072: ("x.exe", "sample"), 4100: ("rundll32.exe", "child"),
                       5000: ("explorer.exe", "injected"), 5100: ("cmd.exe", "child")}
    assert tree["error"] is None and tree["complete"] is True


def test_the_tree_reads_process_creation_and_injection_only_within_the_session_oldest_first(tdc, monkeypatch):
    # C1: the newest events of the whole log could have pushed the sample's own ProcessCreate out
    start = 1795773600.0
    asked = []
    monkeypatch.setattr(tdc, "_is_sysmon_running", lambda: True)
    monkeypatch.setattr(tdc, "_read_sysmon_events", lambda **kw: asked.append(kw) or _tree_events(start))
    monkeypatch.setattr(tdc, "_build_full_process_map", lambda: pytest.fail("the unbounded map was read"))
    tdc._net_sample_tree("x.exe", "", start, start + 60, agent_pids=[2964])
    [kw] = asked
    assert sorted(kw["event_ids"]) == [1, 8] and kw["newest_first"] is False
    assert tdc._to_epoch(kw["since"]) == start - 60 and tdc._to_epoch(kw["until"]) == start + 120
    query = tdc._sysmon_xpath(kw["event_ids"], since=kw["since"], until=kw["until"])
    assert "2026-11-27T09:59:00.000Z" in query and "2026-11-27T10:02:00.000Z" in query


def test_a_tree_read_that_reaches_its_cap_names_the_cap_and_is_not_complete(tdc, monkeypatch):
    start = 1795773600.0
    monkeypatch.setattr(tdc, "_is_sysmon_running", lambda: True)
    monkeypatch.setattr(tdc, "_NET_TREE_MAX", len(_tree_events(start)))
    monkeypatch.setattr(tdc, "_read_sysmon_events", lambda **kw: _tree_events(start))
    tree = tdc._net_sample_tree("x.exe", "", start, start + 60, agent_pids=[2964])
    assert tree["complete"] is False and "cut at %d" % len(_tree_events(start)) in tree["note"]
    assert 4072 in {m["pid"] for m in tree["members"]}


def test_a_copy_of_the_sample_is_found_by_its_hash_under_any_name_and_a_namesake_is_not(tdc, monkeypatch):
    # Ruling 168: by the hash Sysmon logged, matched exactly; never by the name
    from conftest import make_sysmon_create
    start = 1795773600.0
    sha = "ab" * 32
    sample = make_sysmon_create(4072, _iso(start + 5), r"C:\Users\Public\svchost.exe", 2964, r"C:\A\DetonatorAgent.exe")
    sample["hashes"] = "SHA1=00,MD5=11,SHA256=%s,IMPHASH=22" % sha.upper()
    copy = make_sysmon_create(4300, _iso(start + 20), r"C:\ProgramData\upd.exe", 3300, r"C:\Windows\System32\wbem\WmiPrvSE.exe")
    copy["hashes"] = "SHA256=%s" % sha.upper()
    namesake = make_sysmon_create(4400, _iso(start + 21), r"C:\Windows\System32\svchost.exe", 700, r"C:\W\services.exe")
    namesake["hashes"] = "SHA256=%s" % ("cd" * 32)
    longer = make_sysmon_create(4500, _iso(start + 22), r"C:\x\y.exe", 700, r"C:\W\services.exe")
    longer["hashes"] = "SHA256=%s00" % sha.upper()              # holds the sample's hash as a substring
    monkeypatch.setattr(tdc, "_is_sysmon_running", lambda: True)
    monkeypatch.setattr(tdc, "_read_sysmon_events", lambda **kw: [sample, copy, namesake, longer])
    tree = tdc._net_sample_tree("svchost.exe", sha, start, start + 60)
    assert {m["pid"]: m["why"] for m in tree["members"]} == {4072: "sample", 4300: "sample"}
    assert tree["complete"] is True


def test_without_a_hash_the_root_is_the_agents_child_and_not_a_process_of_the_samples_name(tdc, monkeypatch):
    from conftest import make_sysmon_create
    start = 1795773600.0
    events = [make_sysmon_create(4072, _iso(start + 5), r"C:\Users\Public\x.exe", 2964, r"C:\A\DetonatorAgent.exe"),
              make_sysmon_create(4300, _iso(start + 6), r"C:\Other\x.exe", 800, r"C:\Windows\explorer.exe")]
    monkeypatch.setattr(tdc, "_is_sysmon_running", lambda: True)
    monkeypatch.setattr(tdc, "_read_sysmon_events", lambda **kw: list(events))
    tree = tdc._net_sample_tree("x.exe", "ab" * 32, start, start + 60, agent_pids=[2964])
    assert [m["pid"] for m in tree["members"]] == [4072]


def test_the_samples_name_is_a_last_resort_only_when_nothing_else_finds_it_and_the_note_says_so(tdc, monkeypatch):
    start = 1795773600.0
    monkeypatch.setattr(tdc, "_is_sysmon_running", lambda: True)
    monkeypatch.setattr(tdc, "_read_sysmon_events", lambda **kw: _tree_events(start))
    tree = tdc._net_sample_tree("x.exe", "ab" * 32, start, start + 60, agent_pids=[])
    assert 4072 in {m["pid"] for m in tree["members"]}
    assert "last resort" in tree["note"] and "x.exe" in tree["note"] and tree["complete"] is False


def test_a_sample_whose_start_is_not_in_the_map_gives_an_empty_tree_that_says_so(tdc, monkeypatch):
    start = 1795773600.0
    monkeypatch.setattr(tdc, "_is_sysmon_running", lambda: True)
    monkeypatch.setattr(tdc, "_read_sysmon_events", lambda **kw: _tree_events(start))
    tree = tdc._net_sample_tree("y.exe", "", start, start + 60)
    assert tree["members"] == [] and "y.exe" in tree["note"]


def test_a_tree_without_sysmon_says_sysmon_is_not_running(tdc, monkeypatch):
    start = 1795773600.0
    monkeypatch.setattr(tdc, "_is_sysmon_running", lambda: False)
    monkeypatch.setattr(tdc, "_read_sysmon_events", lambda **kw: pytest.fail("Sysmon is not running"))
    tree = tdc._net_sample_tree("x.exe", "", start, start + 60)
    assert "Sysmon is not running" in tree["note"] and tree["complete"] is False


def test_a_tree_whose_sysmon_read_fails_raises_with_the_reason(tdc, monkeypatch):
    monkeypatch.setattr(tdc, "_is_sysmon_running", lambda: True)
    monkeypatch.setattr(tdc, "_read_sysmon_events", lambda **kw: [{"error": "Sysmon event query timed out"}])
    with pytest.raises(RuntimeError, match="timed out"):
        tdc._net_sample_tree("x.exe", "", 0.0, 60.0)


# --- processes the sample started through WMI or a scheduled task (G8, Ruling 179, S304) ----------------------------

_SCHEDULE_SVCHOST = r"C:\Windows\system32\svchost.exe -k netsvcs -p -s Schedule"
_WMIPRVSE = r"C:\Windows\system32\wbem\wmiprvse.exe -secured -Embedding"


def _eid1(pid, ts, image, commandline, ppid, parent_image, parent_commandline="", hashes=""):
    """A ProcessCreate record the way ``_read_sysmon_events`` hands it over (Sysmon EID 1's fields)."""
    return {"event_id": 1, "type": "ProcessCreate", "pid": str(pid), "timestamp": ts, "image": image,
            "commandline": commandline, "parent_pid": str(ppid), "parent_image": parent_image,
            "parent_commandline": parent_commandline, "user": r"DESKTOP\user", "integrity": "Medium",
            "hashes": hashes}


def _sample_events(start):
    return [
        _eid1(2964, _iso(start - 3600), r"C:\DetonatorAgent\DetonatorAgent.exe", "DetonatorAgent.exe", 1,
              r"C:\Windows\System32\services.exe"),
        _eid1(1400, _iso(start - 7200), r"C:\Windows\System32\svchost.exe", _SCHEDULE_SVCHOST, 700,
              r"C:\Windows\System32\services.exe", r"C:\Windows\system32\services.exe"),
        _eid1(1500, _iso(start - 7200), r"C:\Windows\System32\svchost.exe",
              r"C:\Windows\system32\svchost.exe -k DcomLaunch -p", 700, r"C:\Windows\System32\services.exe"),
        _eid1(4072, _iso(start + 5), r"C:\Users\Public\x.exe", r'"C:\Users\Public\x.exe"', 2964,
              r"C:\DetonatorAgent\DetonatorAgent.exe", "DetonatorAgent.exe"),
    ]


def _tree_of(tdc, monkeypatch, events, start):
    monkeypatch.setattr(tdc, "_is_sysmon_running", lambda: True)
    monkeypatch.setattr(tdc, "_read_sysmon_events", lambda **kw: list(events))
    tree = tdc._net_sample_tree("x.exe", "", start, start + 120, agent_pids=[2964])
    return {m["pid"]: (m["process"], m["why"]) for m in tree["members"]}, tree


def test_a_program_the_sample_scheduled_with_schtasks_is_in_its_tree_as_task_with_its_children(tdc, monkeypatch):
    start = 1795773600.0
    events = _sample_events(start) + [
        _eid1(4110, _iso(start + 8), r"C:\Windows\System32\schtasks.exe",
              r'schtasks.exe /create /tn "OneDrive Update" /tr "C:\Users\Public\Libraries\upd.exe -k" /sc minute '
              r'/mo 1 /f', 4072, r"C:\Users\Public\x.exe", r'"C:\Users\Public\x.exe"'),
        _eid1(4200, _iso(start + 61), r"C:\Users\Public\Libraries\upd.exe", r'"C:\Users\Public\Libraries\upd.exe" -k',
              1400, r"C:\Windows\System32\svchost.exe", _SCHEDULE_SVCHOST),
        _eid1(4210, _iso(start + 62), r"C:\Windows\System32\cmd.exe", r"cmd.exe /c whoami", 4200,
              r"C:\Users\Public\Libraries\upd.exe", r'"C:\Users\Public\Libraries\upd.exe" -k'),
    ]
    members, tree = _tree_of(tdc, monkeypatch, events, start)
    assert members == {4072: ("x.exe", "sample"), 4110: ("schtasks.exe", "child"),
                       4200: ("upd.exe", "task"), 4210: ("cmd.exe", "child")}
    assert tree["complete"] is True


def test_a_program_the_sample_started_through_wmic_or_win32_process_is_in_its_tree_as_wmi(tdc, monkeypatch):
    start = 1795773600.0
    events = _sample_events(start) + [
        _eid1(4110, _iso(start + 8), r"C:\Windows\System32\wbem\WMIC.exe",
              r'wmic process call create "C:\ProgramData\svc\loader.exe /q"', 4072, r"C:\Users\Public\x.exe"),
        _eid1(3300, _iso(start + 8.5), r"C:\Windows\System32\wbem\WmiPrvSE.exe", _WMIPRVSE, 1500,
              r"C:\Windows\System32\svchost.exe", r"C:\Windows\system32\svchost.exe -k DcomLaunch -p"),
        _eid1(4300, _iso(start + 9), r"C:\ProgramData\svc\loader.exe", r"C:\ProgramData\svc\loader.exe /q", 3300,
              r"C:\Windows\System32\wbem\WmiPrvSE.exe", _WMIPRVSE),
        _eid1(4400, _iso(start + 20), r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
              "powershell.exe -nop -c \"Invoke-CimMethod -ClassName Win32_Process -MethodName Create "
              "-Arguments @{CommandLine='rundll32.exe C:\\ProgramData\\svc\\k.dll,Start'}\"", 4300,
              r"C:\ProgramData\svc\loader.exe"),
        _eid1(4500, _iso(start + 21), r"C:\Windows\System32\rundll32.exe",
              r"rundll32.exe C:\ProgramData\svc\k.dll,Start", 3300, r"C:\Windows\System32\wbem\WmiPrvSE.exe",
              _WMIPRVSE),
    ]
    members, _ = _tree_of(tdc, monkeypatch, events, start)
    assert members[4300] == ("loader.exe", "wmi") and members[4500] == ("rundll32.exe", "wmi")
    assert members[4400] == ("powershell.exe", "child")
    assert 3300 not in members                                  # the WMI host itself is Windows', not the sample's


def test_a_task_registered_in_an_encoded_powershell_command_links_its_program_started_by_taskhostw(tdc, monkeypatch):
    start = 1795773600.0
    script = ("$a = New-ScheduledTaskAction -Execute 'C:\\Users\\Public\\beacon.exe'; "
              "Register-ScheduledTask -TaskName Sync -Action $a -Trigger (New-ScheduledTaskTrigger -AtLogOn)")
    encoded = base64.b64encode(script.encode("utf-16-le")).decode()
    events = _sample_events(start) + [
        _eid1(4110, _iso(start + 8), r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
              "powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand " + encoded, 4072,
              r"C:\Users\Public\x.exe"),
        _eid1(4120, _iso(start + 9), r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
              "powershell.exe -c Start-ScheduledTask -TaskName Sync", 4072, r"C:\Users\Public\x.exe"),
        _eid1(4200, _iso(start + 10), r"C:\Windows\System32\taskhostw.exe", "taskhostw.exe", 1400,
              r"C:\Windows\System32\svchost.exe", _SCHEDULE_SVCHOST),
        _eid1(4250, _iso(start + 10.2), r"C:\Users\Public\beacon.exe", r"C:\Users\Public\beacon.exe", 4200,
              r"C:\Windows\System32\taskhostw.exe", "taskhostw.exe"),
    ]
    members, _ = _tree_of(tdc, monkeypatch, events, start)
    assert members[4250] == ("beacon.exe", "task")
    assert 4200 not in members                                  # taskhostw is the scheduler's


def test_wmi_and_task_children_that_no_command_of_the_tree_created_are_not_the_samples(tdc, monkeypatch):
    # Ruling 179: Windows' own tasks and WMI calls must never become the sample's
    start = 1795773600.0
    events = _sample_events(start) + [
        _eid1(4110, _iso(start + 8), r"C:\Windows\System32\schtasks.exe",
              r'schtasks /create /tn U /tr "C:\Users\Public\upd.exe" /sc onlogon', 4072, r"C:\Users\Public\x.exe"),
        _eid1(4115, _iso(start + 8.5), r"C:\Windows\System32\cmd.exe", r"cmd /c echo helper.exe > C:\t.txt", 4072,
              r"C:\Users\Public\x.exe"),
        # a Windows task the sample did not name
        _eid1(4200, _iso(start + 30), r"C:\Windows\System32\MusNotification.exe", "MusNotification.exe", 1400,
              r"C:\Windows\System32\svchost.exe", _SCHEDULE_SVCHOST),
        # named only by a command that schedules nothing
        _eid1(4210, _iso(start + 31), r"C:\Users\Public\helper.exe", r"C:\Users\Public\helper.exe", 1400,
              r"C:\Windows\System32\svchost.exe", _SCHEDULE_SVCHOST),
        # the scheduled program's name, but started by an svchost that is not the Task Scheduler
        _eid1(4220, _iso(start + 32), r"C:\Users\Public\upd.exe", r"C:\Users\Public\upd.exe", 1500,
              r"C:\Windows\System32\svchost.exe", r"C:\Windows\system32\svchost.exe -k DcomLaunch -p"),
        # a WMI child no command of the tree asked for
        _eid1(4230, _iso(start + 33), r"C:\Windows\System32\wbem\unsecapp.exe", "unsecapp.exe -Embedding", 3300,
              r"C:\Windows\System32\wbem\WmiPrvSE.exe", _WMIPRVSE),
        # a namesake of the scheduled program started by the scheduler BEFORE the sample scheduled it
        _eid1(4240, _iso(start + 6), r"C:\Other\upd.exe", r"C:\Other\upd.exe", 1400,
              r"C:\Windows\System32\svchost.exe", _SCHEDULE_SVCHOST),
        # a name that only contains the scheduled program's name
        _eid1(4250, _iso(start + 34), r"C:\Windows\System32\pd.exe", "pd.exe", 1400,
              r"C:\Windows\System32\svchost.exe", _SCHEDULE_SVCHOST),
    ]
    members, tree = _tree_of(tdc, monkeypatch, events, start)
    assert set(members) == {4072, 4110, 4115}
    assert tree["complete"] is True


def test_a_scheduler_child_whose_svchost_started_before_the_read_is_known_by_its_parents_command_line(tdc, monkeypatch):
    # the Schedule service's svchost runs since boot: its own ProcessCreate is not in the session's read
    start = 1795773600.0
    events = [e for e in _sample_events(start) if e["pid"] != "1400"] + [
        _eid1(4110, _iso(start + 8), r"C:\Windows\System32\schtasks.exe",
              r"schtasks /run /tn Upd", 4072, r"C:\Users\Public\x.exe"),
        _eid1(4111, _iso(start + 7), r"C:\Windows\System32\schtasks.exe",
              r"schtasks /create /tn Upd /tr C:\Users\Public\upd.exe /sc once /st 23:59", 4072,
              r"C:\Users\Public\x.exe"),
        _eid1(4200, _iso(start + 9), r"C:\Users\Public\upd.exe", r"C:\Users\Public\upd.exe", 1400,
              r"C:\Windows\System32\svchost.exe", _SCHEDULE_SVCHOST),
        _eid1(4210, _iso(start + 9.5), r"C:\Users\Public\upd.exe", r"C:\Users\Public\upd.exe", 1501,
              r"C:\Windows\System32\svchost.exe", ""),         # no parent command line: not known as the scheduler
    ]
    members, _ = _tree_of(tdc, monkeypatch, events, start)
    assert members[4200] == ("upd.exe", "task") and 4210 not in members


def test_a_members_own_program_is_not_a_name_its_command_line_gives(tdc, monkeypatch):
    # review I1: "cmd.exe /c schtasks ..." named cmd.exe, so every cmd.exe a Windows task started joined the tree
    start = 1795773600.0
    events = _sample_events(start) + [
        _eid1(4110, _iso(start + 8), r"C:\Windows\System32\cmd.exe",
              r'C:\Windows\System32\cmd.exe /c schtasks /create /tn U /tr C:\Users\Public\upd.exe /sc onlogon',
              4072, r"C:\Users\Public\x.exe"),
        _eid1(4120, _iso(start + 9), r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
              'powershell.exe -c "Register-ScheduledTask -TaskName V -Action (New-ScheduledTaskAction -Execute '
              'C:\\Users\\Public\\v.exe)"', 4072, r"C:\Users\Public\x.exe"),
        _eid1(4200, _iso(start + 30), r"C:\Windows\System32\cmd.exe",
              r"C:\Windows\system32\cmd.exe /d /c C:\Windows\system32\silcollector.cmd publish", 1400,
              r"C:\Windows\System32\svchost.exe", _SCHEDULE_SVCHOST),
        _eid1(4210, _iso(start + 31), r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
              r"powershell.exe -ExecutionPolicy Restricted -Command Write-Host 'Final result: 1';", 1400,
              r"C:\Windows\System32\svchost.exe", _SCHEDULE_SVCHOST),
    ]
    members, _ = _tree_of(tdc, monkeypatch, events, start)
    assert set(members) == {4072, 4110, 4120}


def test_a_well_known_host_a_task_starts_is_the_samples_only_when_its_arguments_were_scheduled(tdc, monkeypatch):
    # review I1: powershell.exe named in /tr is not enough, a Windows task runs powershell.exe too
    start = 1795773600.0
    events = _sample_events(start) + [
        _eid1(4110, _iso(start + 8), r"C:\Windows\System32\schtasks.exe",
              r'schtasks /create /tn Upd /sc minute /tr "powershell.exe -nop -w hidden -c iex(gc C:\Users\Public\s.txt)"',
              4072, r"C:\Users\Public\x.exe"),
        _eid1(4200, _iso(start + 60), r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
              r'"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -nop -w hidden -c iex(gc C:\Users\Public\s.txt)',
              1400, r"C:\Windows\System32\svchost.exe", _SCHEDULE_SVCHOST),
        _eid1(4210, _iso(start + 61), r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
              r"powershell.exe -ExecutionPolicy Restricted -Command Write-Host 'Final result: 1';", 1400,
              r"C:\Windows\System32\svchost.exe", _SCHEDULE_SVCHOST),
        _eid1(4220, _iso(start + 62), r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
              r"powershell.exe", 1400, r"C:\Windows\System32\svchost.exe", _SCHEDULE_SVCHOST),
    ]
    members, _ = _tree_of(tdc, monkeypatch, events, start)
    assert members[4200] == ("powershell.exe", "task")
    assert 4210 not in members and 4220 not in members


def test_a_wmi_query_of_win32_process_starts_nothing(tdc, monkeypatch):
    # review I2: recon through Win32_Process is no start
    start = 1795773600.0
    events = _sample_events(start) + [
        _eid1(4110, _iso(start + 8), r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
              "powershell.exe -c \"Get-CimInstance Win32_Process -Filter \\\"Name='notepad.exe'\\\" | "
              "Select-Object ProcessId,CreationDate\"", 4072, r"C:\Users\Public\x.exe"),
        _eid1(4120, _iso(start + 9), r"C:\Windows\System32\wbem\WMIC.exe",
              "wmic process where name='mmc.exe' get processid", 4072, r"C:\Users\Public\x.exe"),
        _eid1(4300, _iso(start + 10), r"C:\Windows\System32\notepad.exe", "notepad.exe", 3300,
              r"C:\Windows\System32\wbem\WmiPrvSE.exe", _WMIPRVSE),
        _eid1(4310, _iso(start + 11), r"C:\Windows\System32\mmc.exe", "mmc.exe", 3300,
              r"C:\Windows\System32\wbem\WmiPrvSE.exe", _WMIPRVSE),
    ]
    members, _ = _tree_of(tdc, monkeypatch, events, start)
    assert set(members) == {4072, 4110, 4120}


@pytest.mark.parametrize("call", [
    "([wmiclass]'root\\cimv2:Win32_Process').Create('C:\\Users\\Public\\w.exe')",
    "Invoke-WmiMethod -Class Win32_Process -Name Create -ArgumentList C:\\Users\\Public\\w.exe",
    "Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine='C:\\Users\\Public\\w.exe'}",
])
def test_each_way_of_creating_a_process_through_win32_process_links_it(tdc, monkeypatch, call):
    start = 1795773600.0
    events = _sample_events(start) + [
        _eid1(4110, _iso(start + 8), r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
              'powershell.exe -c "%s"' % call, 4072, r"C:\Users\Public\x.exe"),
        _eid1(4300, _iso(start + 10), r"C:\Users\Public\w.exe", r"C:\Users\Public\w.exe", 3300,
              r"C:\Windows\System32\wbem\WmiPrvSE.exe", _WMIPRVSE),
    ]
    members, _ = _tree_of(tdc, monkeypatch, events, start)
    assert members[4300] == ("w.exe", "wmi")


@pytest.mark.parametrize("call", [
    "Invoke-CimMethod -ClassName Win32_Process -MethodName GetOwner -Filter \"Name='w.exe'\"",
    "Invoke-WmiMethod -Class Win32_Process -Name Terminate -Filter \"Name='w.exe'\"",
    "Get-CimInstance Win32_Process -Filter \"Name='w.exe'\" | Invoke-CimMethod -MethodName Terminate",
])
def test_a_win32_process_method_that_is_no_create_does_not_link_what_wmi_started(tdc, monkeypatch, call):
    """B2 re-review / final review M7: GetOwner or Terminate plus a name in the command line pulled a WMI child into
    the tree."""
    start = 1795773600.0
    events = _sample_events(start) + [
        _eid1(4110, _iso(start + 8), r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
              'powershell.exe -c "%s"' % call, 4072, r"C:\Users\Public\x.exe"),
        _eid1(4300, _iso(start + 10), r"C:\Users\Public\w.exe", r"C:\Users\Public\w.exe", 3300,
              r"C:\Windows\System32\wbem\WmiPrvSE.exe", _WMIPRVSE),
    ]
    members, _ = _tree_of(tdc, monkeypatch, events, start)
    assert 4300 not in members and 4110 in members


def test_a_create_named_before_the_class_still_links_it(tdc, monkeypatch):
    start = 1795773600.0
    call = "Invoke-CimMethod -MethodName Create -ClassName Win32_Process -Arguments @{CommandLine='C:\\Users\\Public\\w.exe'}"
    events = _sample_events(start) + [
        _eid1(4110, _iso(start + 8), r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
              'powershell.exe -c "%s"' % call, 4072, r"C:\Users\Public\x.exe"),
        _eid1(4300, _iso(start + 10), r"C:\Users\Public\w.exe", r"C:\Users\Public\w.exe", 3300,
              r"C:\Windows\System32\wbem\WmiPrvSE.exe", _WMIPRVSE),
    ]
    members, _ = _tree_of(tdc, monkeypatch, events, start)
    assert members[4300] == ("w.exe", "wmi")


def test_a_members_command_line_is_searched_once_per_way_however_many_children_wmi_and_the_scheduler_have(
        tdc, monkeypatch):
    """Final review M5: the searches were run again for every candidate and every pass, and a crafted 32 K command
    line costs 0.2-0.3 s each; the stop could stay `stopping` for minutes."""
    start = 1795773600.0
    events = _sample_events(start) + [
        _eid1(4110, _iso(start + 8), r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
              'powershell.exe -c "' + "x" * 2000 + '"', 4072, r"C:\Users\Public\x.exe")]
    for n in range(40):
        events.append(_eid1(5000 + n, _iso(start + 10 + n), r"C:\Windows\System32\w%d.exe" % n, "w%d.exe" % n, 3300,
                            r"C:\Windows\System32\wbem\WmiPrvSE.exe", _WMIPRVSE))
        events.append(_eid1(6000 + n, _iso(start + 10 + n), r"C:\Windows\System32\t%d.exe" % n, "t%d.exe" % n, 1400,
                            r"C:\Windows\System32\svchost.exe", _SCHEDULE_SVCHOST))
    searched = []

    class Counting:
        def __init__(self, pattern):
            self.pattern = pattern

        def search(self, text):
            searched.append(self.pattern.pattern[:10])
            return self.pattern.search(text)

    monkeypatch.setattr(tdc, "_NET_STARTS_BY_WMI", Counting(tdc._NET_STARTS_BY_WMI))
    monkeypatch.setattr(tdc, "_NET_STARTS_A_TASK", Counting(tdc._NET_STARTS_A_TASK))
    members, _ = _tree_of(tdc, monkeypatch, events, start)
    assert set(members) == {4072, 4110}
    assert len(searched) <= 2 * len(members), len(searched)


def test_a_quoted_encoded_command_is_decoded_too(tdc, monkeypatch):
    # review M4
    start = 1795773600.0
    script = "Register-ScheduledTask -TaskName S -Action (New-ScheduledTaskAction -Execute 'C:\\Users\\Public\\q.exe')"
    encoded = base64.b64encode(script.encode("utf-16-le")).decode()
    events = _sample_events(start) + [
        _eid1(4110, _iso(start + 8), r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
              'powershell.exe -enc "%s"' % encoded, 4072, r"C:\Users\Public\x.exe"),
        _eid1(4200, _iso(start + 10), r"C:\Users\Public\q.exe", r"C:\Users\Public\q.exe", 1400,
              r"C:\Windows\System32\svchost.exe", _SCHEDULE_SVCHOST),
    ]
    members, _ = _tree_of(tdc, monkeypatch, events, start)
    assert members[4200] == ("q.exe", "task")


def test_the_module_runner_knows_the_hosts_tdcs_own_update_check_contacts(client, tdc, monkeypatch):
    monkeypatch.setattr(tdc, "_net_runner", None)
    hosts = tdc._net_session_runner().own_hosts
    assert {"api.github.com", "raw.githubusercontent.com", "download.sysinternals.com"} <= set(hosts)


def test_the_module_runner_is_given_the_tree_of_the_sample(client, tdc, monkeypatch):
    monkeypatch.setattr(tdc, "_net_runner", None)
    assert tdc._net_session_runner().tree_provider is tdc._net_sample_tree


# --- one beacon, two sources, counted once (G18, S490-497) ----------------------------------------------------------

def test_a_sessions_check_in_and_the_sysmon_beacon_to_the_same_fake_address_count_once(client, tdc, machine, monkeypatch):
    """G18: in the isolated mode we are why the check-ins succeed, so one beacon loop is a ``c2_checkin`` of the
    session (its pid observed in the TCP table) and a Sysmon ``c2_beaconing`` of the same process to the same
    198.18 address. The check-in absorbs the beacon, which stays listed beside it: 4.0, not 7.0 (MALICIOUS).
    Observed by its pid, the check-in needs no second signal."""
    sample_pid = 4242
    machine.ops_.images[sample_pid] = r"C:\Users\Public\evil.exe"
    assert _started(client, process="evil.exe", sha256=SAMPLE)["running"] is True
    guest = machine.diverter.state()["address"]
    address = machine.address_for("c2.evil")
    assert address.startswith("198.18.")
    base = time.time()
    for i in range(8):
        sport = 49700 + i
        machine.ops_.tcp_owners[(guest, sport, address, 80)] = sample_pid
        conn = machine.servers["http"].begin_exchange((address, 80), (guest, sport), ts=base + 60 * i)
        conn.feed(b"POST /gate.php HTTP/1.1\r\nHost: c2.evil\r\nContent-Length: 11\r\n\r\nid=42&st=ok")
        conn.close()
    stopped = _stop(client)[1]
    report = client.get("/api/network/report?id=" + stopped["report_id"]).get_json()
    checkins = [f for f in report["evidence_findings"] if f["kind"] == "c2_checkin"]
    assert checkins and all(f["pid"] == sample_pid and f["process"] == "evil.exe" for f in checkins), checkins
    d = _verdict_with_sysmon_beacon(client, tdc, monkeypatch, ip=address)
    assert d["network"]["id"] == stopped["report_id"]
    ev = d["memory_evidence"]
    assert [(f["kind"], f["process"]) for f in ev["findings"]] == [("c2_checkin", "evil.exe")]
    checkin = ev["findings"][0]
    assert checkin.get("attribution") != "assumed" and checkin["pid"] == sample_pid
    assert checkin["addresses"] == [address] and checkin["score"] == 4.0
    assert checkin["absorbed"] == [{"kind": "c2_beaconing", "source": "sysmon-network"}]
    assert [(f["kind"], f.get("superseded_by")) for f in ev["suppressed"]] == [("c2_beaconing", "c2_checkin")]
    assert ev["score"] == 4.0


# --- the start and the stop in the background (Ruling 187, V1) --------------------------------------------------

def test_the_background_work_waits_until_the_answer_has_been_sent(tdc, monkeypatch):
    """The 202 must be out before the rule and the adapter change: the work starts when the server closes the answer
    (``call_on_close``), and after `_NET_ANSWER_WAIT_S` at the latest."""
    monkeypatch.setattr(tdc, "_NET_ANSWER_WAIT_S", 30.0)
    ran = threading.Event()
    with tdc.app.test_request_context("/api/network/session", method="POST"):
        response = tdc._net_accepted({"phase": "starting"}, ran.set)
    assert response.status_code == 202 and response.headers["Connection"] == "close"
    assert not ran.wait(0.3), "the work ran before the answer was sent"
    response.close()                                    # what the server does once the body is written
    assert ran.wait(5)
    _settle()
    monkeypatch.setattr(tdc, "_NET_ANSWER_WAIT_S", 0.05)
    late = threading.Event()
    with tdc.app.test_request_context("/api/network/session", method="POST"):
        tdc._net_accepted({}, late.set)                 # never closed: it runs anyway, a moment later
    assert late.wait(5)
    _settle()


def test_a_stop_while_the_session_is_still_starting_is_409_and_a_stop_that_fails_says_so_in_the_status(client, machine):
    release = threading.Event()
    real = machine.run_start

    def slow():
        release.wait(10)
        return real()

    machine.run_start = slow
    client.post(SESSION, json={"mode": "isolated"})
    try:
        r = client.delete(SESSION)
        assert r.status_code == 409 and r.get_json()["busy"] is True
        assert client.get(SESSION).get_json()["phase"] == "starting"
    finally:
        release.set()
        _settle()
    real_end = machine._end

    def broken(reason):
        real_end(reason)
        raise KeyError("boom")

    machine._end = broken
    assert _stop(client)[0].status_code == 202
    got = client.get(SESSION).get_json()
    assert got["phase"] == "idle" and "KeyError" in got["last_stop_error"]
    assert machine.ops_.rules == {} and machine.ops_.cas == {}


def test_a_baseline_from_a_session_learns_its_names_and_not_its_addresses(client, tdc, tmp_path, monkeypatch):
    # Ruling 199: every session hands out 198.18.1.1 to its first name again; learned, it hid the sample's
    report = _stored_session(tdc, monkeypatch, tmp_path)
    events = na._session_events()
    monkeypatch.setattr(tdc.net_analyze, "analyze_pcap",
                        lambda *a, **k: {"format": "pcap", "events": [dict(e) for e in events], "errors": []})
    r = client.post("/api/network/baseline/capture", json={"report": report["id"]})
    assert r.status_code == 200
    body = r.get_json()
    assert body["added"] == 3 and body["skipped_fake_internet"] == 5
    assert {item["dest"] for item in body["learned"]} == {"www.msftconnecttest.com"}
    assert body["baseline"]["resolvers"] == []
    assert not tdc._net_baseline.knows_event({"type": "conn", "dest": "198.18.1.1", "port": 443})
