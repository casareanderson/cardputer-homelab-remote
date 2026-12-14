"""Reference tests for src/wake/update_util.h.

The firmware keeps these helpers free of Arduino so the native CI tests can
exercise the C++ directly. This module mirrors them in Python and locks the
same vectors, so the update row (version + size) and the /bkp pruning
(keep the two newest backups) can be checked without flashing a device.
"""
import unittest


def compare_versions(a, b):
    i = j = 0
    while i < len(a) or j < len(b):
        x = y = 0
        while i < len(a) and a[i] != ".":
            x = x * 10 + int(a[i]); i += 1
        while j < len(b) and b[j] != ".":
            y = y * 10 + int(b[j]); j += 1
        if x != y:
            return -1 if x < y else 1
        if i < len(a): i += 1
        if j < len(b): j += 1
    return 0


def format_size(size):
    def one(value, unit):
        tenths = int(value * 10 + 0.5)
        if tenths % 10:
            return f"{tenths // 10}.{tenths % 10}{unit}"
        return f"{tenths // 10}{unit}"
    if size >= 1024 * 1024:
        return one(size / (1024.0 * 1024.0), "MB")
    if size >= 1024:
        return one(size / 1024.0, "KB")
    return f"{size}B"


def backup_version(name):
    base = name.rsplit("/", 1)[-1]
    prefix, suffix = "LabLink-", ".bin"
    if len(base) <= len(prefix) + len(suffix) or not base.startswith(prefix) or not base.endswith(suffix):
        return ""
    return base[len(prefix):len(base) - len(suffix)]


def delete_oldest(versions):
    remove = [False] * len(versions)
    if len(versions) <= 2:
        return remove
    best1 = best2 = -1
    for i, version in enumerate(versions):
        if best1 < 0 or compare_versions(version, versions[best1]) > 0:
            best2 = best1; best1 = i
        elif best2 < 0 or compare_versions(version, versions[best2]) > 0:
            best2 = i
    for i in range(len(versions)):
        remove[i] = i != best1 and i != best2
    return remove


class UpdateUtilTests(unittest.TestCase):
    def test_compare_versions(self):
        self.assertEqual(compare_versions("1", "2"), -1)
        self.assertEqual(compare_versions("2", "1"), 1)
        self.assertEqual(compare_versions("2026.12.10.1", "2026.12.10.1"), 0)
        self.assertGreater(compare_versions("2026.12.11.5", "2026.12.10.1"), 0)
        self.assertLess(compare_versions("2026.12.9", "2026.12.10"), 0)
        self.assertGreater(compare_versions("2026.12.10.1", "2026.12.10"), 0)
        self.assertGreater(compare_versions("1.2.3", "1.2"), 0)

    def test_format_size(self):
        for size, expected in [
            (0, "0B"), (1023, "1023B"), (1024, "1KB"), (1536, "1.5KB"),
            (524288, "512KB"), (1048576, "1MB"), (1677721, "1.6MB"),
            (3 * 1024 * 1024, "3MB"),
        ]:
            with self.subTest(size=size):
                self.assertEqual(format_size(size), expected)

    def test_backup_version(self):
        self.assertEqual(backup_version("LabLink-2026.12.10.1.bin"), "2026.12.10.1")
        self.assertEqual(backup_version("/bkp/LabLink-2026.12.11.5.bin"), "2026.12.11.5")
        for name in ["LabLink.bin", "foo.bin", "LabLink-2026.12.10.1", "LabLink-.bin"]:
            with self.subTest(name=name):
                self.assertEqual(backup_version(name), "")

    def test_delete_oldest_keeps_two_newest(self):
        self.assertEqual(delete_oldest([]), [])
        self.assertEqual(delete_oldest(["1", "2"]), [False, False])
        self.assertEqual(delete_oldest(["1", "2", "3"]), [True, False, False])
        self.assertEqual(
            delete_oldest(["2026.12.9", "2026.12.10", "2026.12.11", "2026.12.12"]),
            [True, True, False, False])
        # Order on the card is not sorted by version.
        self.assertEqual(
            delete_oldest(["2026.12.12", "2026.12.9", "2026.12.11"]),
            [False, True, False])


if __name__ == "__main__":
    unittest.main()
