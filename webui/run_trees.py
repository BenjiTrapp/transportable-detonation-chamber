"""Saved run trees: the store behind ``webui/run_results/<submission id>.json``.

While a submitted sample runs, a watcher in ``app.py`` reads the new Sysmon events, keeps those of the sample's
process tree (``tree_events``) and adds them to the run's record (``merge_events``), so the Graph tab can draw the
tree days later from the same raw events it would read live. This module does not import ``app``: the process map
and the PID resolver it needs are passed in.

A record is written beside its file, flushed to the disk and only then put in its place, with ten attempts against
the ``PermissionError`` another program holding the file for a moment raises on Windows (the pattern of
``submissions.json``). Beyond ``limit`` records the least recently written ones are deleted.
"""

import datetime
import json
import os
import re
import threading
import time

RUN_EIDS = (1, 3, 5, 8, 11, 12, 13, 14, 17, 18, 22)

_REPLACE_ATTEMPTS = 10
_REPLACE_PAUSE = 0.05
_ID = re.compile(r"^[A-Za-z0-9_-]+$")


def _epoch(ts):
    """Epoch seconds of an ISO timestamp (naive = local time), or None."""
    if not ts:
        return None
    text = re.sub(r"(\.\d{6})\d+", r"\1", str(ts).strip().replace("Z", "+00:00"))
    try:
        return datetime.datetime.fromisoformat(text).timestamp()
    except ValueError:
        return None


class RunTreeStore:
    def __init__(self, directory, limit=200):
        self.directory = directory
        self.limit = limit
        self._lock = threading.Lock()

    def _path(self, submission_id):
        if not isinstance(submission_id, str) or not _ID.match(submission_id):
            return None
        return os.path.join(self.directory, submission_id + ".json")

    def save(self, record):
        path = self._path(record.get("submission_id"))
        if path is None:
            raise ValueError(f"not a submission id: {record.get('submission_id')!r}")
        with self._lock:
            os.makedirs(self.directory, exist_ok=True)
            tmp = path + ".tmp"
            try:
                with open(tmp, "w", encoding="utf-8") as f:
                    json.dump(record, f)
                    f.flush()
                    os.fsync(f.fileno())
                for attempt in range(1, _REPLACE_ATTEMPTS + 1):
                    try:
                        os.replace(tmp, path)
                        break
                    except PermissionError:
                        if attempt == _REPLACE_ATTEMPTS:
                            raise
                        time.sleep(_REPLACE_PAUSE)
            except BaseException:
                try:
                    os.remove(tmp)
                except OSError:
                    pass
                raise
            self._prune()

    def _prune(self):
        """Delete the least recently written records beyond `limit`, judged by file time so no record is read."""
        names = [n for n in os.listdir(self.directory) if n.endswith(".json")]
        if len(names) <= self.limit:
            return
        dated = []
        for name in names:
            try:
                dated.append((os.stat(os.path.join(self.directory, name)).st_mtime_ns, name))
            except OSError:
                pass
        dated.sort(reverse=True)
        for _, name in dated[self.limit:]:
            try:
                os.remove(os.path.join(self.directory, name))
            except OSError:
                pass

    def load(self, submission_id):
        path = self._path(submission_id)
        if path is None:
            return None
        try:
            with open(path, encoding="utf-8") as f:
                record = json.load(f)
        except (OSError, ValueError):
            return None
        return record if isinstance(record, dict) else None

    def mtime_ns(self, submission_id):
        """When the record of `submission_id` was last written (st_mtime_ns), None when there is none."""
        path = self._path(submission_id)
        if path is None:
            return None
        try:
            return os.stat(path).st_mtime_ns
        except OSError:
            return None

    def _records(self):
        """Every readable record, newest submission first."""
        try:
            names = os.listdir(self.directory)
        except OSError:
            return []
        records = []
        for name in names:
            if not name.endswith(".json"):
                continue
            record = self.load(name[:-len(".json")])
            if record is not None and record.get("submission_id") == name[:-len(".json")]:
                records.append(record)
        records.sort(key=lambda r: _epoch(r.get("started_at")) or 0, reverse=True)
        return records

    def all(self):
        return self._records()

    def watching(self):
        return [r for r in self._records() if r.get("state") == "watching"]


def new_record(submission, now):
    started = (submission.get("agent_started_at") or submission.get("timestamp")
               or datetime.datetime.fromtimestamp(now).isoformat())
    return {
        "submission_id": submission.get("id"),
        "sha256": submission.get("sha256"),
        "filename": submission.get("filename"),
        "agent_pid": submission.get("agent_pid"),
        "started_at": started,
        "state": "watching",
        "ended_reason": None,
        "last_read": None,
        "quiet_since": None,
        "ancestors": [],
        "events": [],
        "alerts": {},
    }


def _identity(event):
    if event.get("record_id") is not None:
        return ("record", event["record_id"])
    return ("event", event.get("event_id"), event.get("timestamp"), event.get("pid"), event.get("image"))


def merge_events(record, events):
    """Append the events the record does not hold yet; returns how many were new."""
    seen = {_identity(e) for e in record["events"]}
    added = 0
    for event in events:
        ident = _identity(event)
        if ident in seen:
            continue
        seen.add(ident)
        record["events"].append(event)
        added += 1
    return added


def tree_events(events, root_key, process_map_from, *, instances_from):
    """The events of `root_key`'s instance and its descendants, in their order.

    `process_map_from(events, alert_procs={})` builds the process map (``app._process_map_from``) and
    `instances_from(proc_map)` its PID resolver (``app._PidInstances``). An event belongs to the instance its PID
    named at its time, so a later holder of a tree PID stays out. A remote thread (EID 8) is kept when its source
    or its target is in the tree; the outside end does not join the tree.
    """
    proc_map = process_map_from(events, alert_procs={})
    if root_key not in proc_map:
        return []
    tree = {root_key}
    queue = [root_key]
    while queue:
        for child in proc_map[queue.pop()].get("children", []):
            if child not in tree:
                tree.add(child)
                queue.append(child)
    instances = instances_from(proc_map)

    def in_tree(pid, ts):
        return pid not in (None, "") and instances.resolve(str(pid), ts) in tree

    kept = []
    for event in events:
        eid = event.get("event_id")
        if eid not in RUN_EIDS:
            continue
        ts = event.get("timestamp")
        if eid == 8:
            source = event.get("source_pid") if event.get("source_pid") is not None else event.get("pid")
            if in_tree(source, ts) or in_tree(event.get("target_pid"), ts):
                kept.append(event)
        elif in_tree(event.get("pid"), ts):
            kept.append(event)
    return kept
