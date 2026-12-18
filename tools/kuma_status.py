#!/usr/bin/python3
# SPDX-FileCopyrightText: 2026 casareanderson
# SPDX-License-Identifier: MIT
"""Uptime Kuma status for LabLink's Monitors screen.

Kuma's database also holds notification passwords and tokens, so the helper
account never reads it. A root timer runs

    kuma_status.py export /path/to/kuma.db /path/to/monitors.json

which writes only names, states and times. The helper's "monitors" command
turns that file into the reply the Cardputer shows (see reply()).
"""
import calendar
import json
import os
import sqlite3
import sys
import tempfile
import time
from pathlib import Path

STALE = 300          # seconds: an older export, or a silent Kuma, is an error
MAX_MONITORS = 60
MAX_ALERTS = 12
MAX_BOXES = 16
DOWN, UP, PENDING, MAINTENANCE = range(4)
ORDER = {DOWN: 0, PENDING: 1, MAINTENANCE: 2, UP: 3}


def epoch(text):
    """Kuma stores UTC as 'YYYY-MM-DD HH:MM:SS.mmm'."""
    return calendar.timegm(time.strptime(str(text).replace("T", " ")[:19], "%Y-%m-%d %H:%M:%S"))


def label(text):
    clean = "".join(c if " " <= c <= "~" else "?" for c in str(text))
    return " ".join(clean.split())[:24].strip() or "?"


def collect(db):
    # mode=ro: this can never change Kuma's data.
    con = sqlite3.connect(Path(db).resolve().as_uri() + "?mode=ro", uri=True, timeout=10)
    try:
        monitors, newest = [], 0
        for ident, name in con.execute("SELECT id, name FROM monitor WHERE active = 1 ORDER BY name").fetchall():
            last = con.execute("SELECT status, time FROM heartbeat WHERE monitor_id = ? "
                               "ORDER BY time DESC LIMIT 1", (ident,)).fetchone()
            if last is None:
                continue
            change = con.execute("SELECT time FROM heartbeat WHERE monitor_id = ? AND important = 1 "
                                 "ORDER BY time DESC LIMIT 1", (ident,)).fetchone()
            newest = max(newest, epoch(last[1]))
            monitors.append([str(name), int(last[0]), epoch(change[0] if change else last[1])])
        alerts = [[str(name), int(status), epoch(when)] for name, status, when in con.execute(
            "SELECT m.name, h.status, h.time FROM heartbeat h JOIN monitor m ON m.id = h.monitor_id "
            "WHERE h.important = 1 AND h.status IN (0, 1) AND h.time > datetime('now', '-30 days') "
            "ORDER BY h.time DESC LIMIT ?", (MAX_ALERTS,))]
    finally:
        con.close()
    return {"at": int(time.time()), "newest": newest, "monitors": monitors, "alerts": alerts}


def export(db, out):
    """Replace the file in one step, keeping its folder's permissions model:
    readable by root and the output file's existing group only."""
    data = json.dumps(collect(db), separators=(",", ":"))
    out = Path(out)
    group = out.stat().st_gid if out.exists() else out.parent.stat().st_gid
    handle, name = tempfile.mkstemp(dir=out.parent, prefix=".monitors.")
    try:
        with os.fdopen(handle, "w", encoding="ascii") as stream:
            stream.write(data)
            os.fchown(stream.fileno(), -1, group)
            os.fchmod(stream.fileno(), 0o640)
        os.replace(name, out)
    except BaseException:
        os.unlink(name)
        raise


def reply(path, now=None, boxes=()):
    """Return (exit code, text) for the "monitors" command.

    boxes: (name, label, can_reboot, can_wake, [Kuma check names]) for each
    machine this helper can act on. Each check then points at its box, so the
    Cardputer can offer to reboot or wake it. The helper still decides: it
    must check the name itself when "reboot NAME" or "wake NAME" arrives.
    """
    now = time.time() if now is None else now
    try:
        with open(path, encoding="ascii") as stream:
            data = json.load(stream)
        if now - data["at"] > STALE:
            return 1, "KUMA_EXPORT_STALE"
        if now - data["newest"] > STALE:
            return 1, "KUMA_SILENT"

        def minutes(when):
            return min(99999, max(0, int((now - when) // 60)))

        boxes = list(boxes)[:MAX_BOXES]
        box_of = {check: str(i) for i, box in enumerate(boxes) for check in box[4]}
        lines = ["MONITORS 1"]
        for name, text, can_reboot, can_wake, _ in boxes:
            lines.append(f"T {'r' if can_reboot else '-'}{'w' if can_wake else '-'} {name} {label(text)}")
        monitors = sorted(data["monitors"], key=lambda m: (ORDER.get(m[1], 1), m[0].lower()))
        for name, state, since in monitors[:MAX_MONITORS]:
            lines.append(f"M {state if state in ORDER else PENDING} {minutes(since)} {box_of.get(name, '-')} {label(name)}")
        for name, state, when in data["alerts"][:MAX_ALERTS]:
            lines.append(f"A {UP if state == UP else DOWN} {minutes(when)} - {label(name)}")
        return 0, "\n".join(lines + ["END"])
    except FileNotFoundError:
        return 1, "KUMA_NOT_SET_UP"
    except (OSError, ValueError, KeyError, TypeError, IndexError):
        return 1, "KUMA_EXPORT_UNREADABLE"


if __name__ == "__main__":
    if len(sys.argv) != 4 or sys.argv[1] != "export":
        sys.exit("usage: kuma_status.py export KUMA_DB OUTPUT_JSON")
    export(sys.argv[2], sys.argv[3])
