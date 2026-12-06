#!/usr/bin/env python3
"""Verify the licence notice files against the THIRD_PARTY.md notice map.

Reads THIRD_PARTY.md (single source of truth), extracts every ``licenses/``
notice file and its expected SHA-256 from the map table, then confirms each
file exists and hashes to the stated value. Fails (exit 1) on any mismatch,
missing file, or extra notice file that the map does not mention.

Run directly:  python3 tools/verify_licences.py
Used by tools/package_release.py before the release archive is built.
"""
import hashlib
import re
import sys
from pathlib import Path


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def parse_third_party_map(text):
    """Yield ``(component, {notice_file: sha256})`` for the notice map table.

    Table columns: Component | Version | Upstream | Licence | Notice (in
    licenses/) | Notice SHA-256. A row may name two notice files and two hashes
    separated by '; ' (e.g. the LGPL core notice + the canonical LGPL text);
    both positions are paired.
    """
    rows = []
    for line in text.splitlines():
        if not line.strip().startswith("|"):
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) < 6:
            continue
        component = cells[0]
        if not component or component.startswith("---") or component == "Component":
            continue
        notices = re.findall(r"licenses/[A-Za-z0-9_.\-]+\.txt", cells[4])
        hashes = re.findall(r"[\da-f]{64}", cells[5])
        if not notices:
            continue
        if len(notices) != len(hashes):
            raise ValueError(
                "%s: %d notice file(s) but %d hash(es) in row" %
                (component, len(notices), len(hashes)))
        rows.append((component, dict(zip(notices, hashes))))
    return rows


def verify(root):
    root = Path(root)
    third_party = root / "THIRD_PARTY.md"
    if not third_party.is_file():
        raise AssertionError("THIRD_PARTY.md missing at repository root")
    text = third_party.read_text(encoding="utf-8")
    rows = parse_third_party_map(text)
    if len(rows) < 15:
        raise AssertionError("THIRD_PARTY.md notice map table looks incomplete (%d rows)" % len(rows))

    expected = {}
    for component, mapping in rows:
        for notice, digest in mapping.items():
            if notice in expected and expected[notice] != digest:
                raise AssertionError("%s listed twice with different hashes" % notice)
            expected[notice] = digest

    lic_dir = root / "licenses"
    if not lic_dir.is_dir():
        raise AssertionError("licenses/ directory missing")
    notices_on_disk = sorted(
        p.relative_to(root).as_posix() for p in lic_dir.iterdir() if p.is_file())
    if set(notices_on_disk) != set(expected):
        missing = sorted(set(expected) - set(notices_on_disk))
        extra = sorted(set(notices_on_disk) - set(expected))
        raise AssertionError(
            "licenses/ does not match THIRD_PARTY.md map; missing=%s extra=%s" % (missing, extra))

    problems = []
    for notice, digest in sorted(expected.items()):
        path = root / notice
        if not path.is_file():
            problems.append("%s: file missing" % notice)
            continue
        actual = sha256(path)
        if actual != digest:
            problems.append("%s: sha256 %s != expected %s" % (notice, actual, digest))
    if problems:
        raise AssertionError("; ".join(problems))

    return sorted(expected)


if __name__ == "__main__":
    try:
        verified = verify(Path(__file__).resolve().parents[1])
    except (AssertionError, OSError, ValueError) as exc:
        print("FAIL: %s" % exc, file=sys.stderr)
        sys.exit(1)
    print("OK: verified %d notice files against THIRD_PARTY.md" % len(verified))
