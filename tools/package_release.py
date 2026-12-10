#!/usr/bin/env python3
"""Package an unprovisioned build; inspect the actual flash map before merging."""
import hashlib
import json
import shutil
import struct
import subprocess
import sys
import tarfile
from pathlib import Path

import verify_licences


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def main():
    root = Path(__file__).resolve().parents[1]
    verify_licences.verify(root)  # fail packaging if a notice file drifts
    build = root / ".pio/build/cardputer_wake"
    dest = root / "dist"
    dest.mkdir(exist_ok=True)
    metadata_path = dest / "metadata.local.json"
    pio = Path(sys.executable).with_name("pio")
    subprocess.run([str(pio), "project", "metadata", "--json-output", "--json-output-path",
                    str(metadata_path)], cwd=root, check=True, stdout=subprocess.DEVNULL)
    metadata = json.loads(metadata_path.read_text())["cardputer_wake"]
    extra = metadata["extra"]
    app_offset = int(extra["application_offset"], 0)
    assert app_offset == 0x10000, "Unsupported application layout: inspect before packaging"
    images = [(int(x["offset"], 0), Path(x["path"])) for x in extra["flash_images"]]
    assert sorted(offset for offset, _ in images) == [0, 0x8000, 0xE000]
    images.append((app_offset, build / "firmware.bin"))
    images.sort()
    for i, (offset, path) in enumerate(images):
        assert path.is_file() and path.stat().st_size > 0
        if i:
            previous_offset, previous = images[i - 1]
            assert previous_offset + previous.stat().st_size <= offset, "Flash image overlap"

    app = dest / "cardputer-app-preserves-vault.bin"
    factory = dest / "cardputer-factory-clears-vault.bin"
    shutil.copy2(build / "firmware.bin", app)
    # The same app image under the name M5Launcher shows ("LabLink"): Launcher names
    # each app after its file. Byte-identical to the preserves-vault image.
    launcher = dest / "LabLink.bin"
    shutil.copy2(app, launcher)
    shutil.copy2(build / "firmware.elf", dest / "cardputer.elf")
    packages = Path(metadata["cxx_path"]).parent.parent.parent
    esptool = packages / "tool-esptoolpy/esptool.py"
    command = [sys.executable, str(esptool), "--chip", "esp32s3", "merge_bin", "-o", str(factory)]
    for offset, path in images:
        command.extend([hex(offset), str(path)])
    subprocess.run(command, check=True)

    # The merged image includes erased bytes in the actual NVS partition. A full
    # write of this particular image therefore clears the stored credential vault.
    partition_data = (build / "partitions.bin").read_bytes()
    nvs = []
    for i in range(0, len(partition_data) - 31, 32):
        magic, kind, subtype, offset, size, label, flags = struct.unpack(
            "<HBBII16sI", partition_data[i:i + 32])
        if magic == 0x50AA and kind == 1 and subtype == 2:
            nvs.append((offset, size))
    assert len(nvs) == 1, "Expected one NVS partition"
    nvs_offset, nvs_size = nvs[0]
    data = factory.read_bytes()
    assert 0 <= nvs_offset < nvs_offset + nvs_size <= app_offset
    assert data[nvs_offset:nvs_offset + nvs_size] == b"\xff" * nvs_size
    assert data[app_offset:app_offset + app.stat().st_size] == app.read_bytes()

    flash_map = {
        "chip": "esp32s3", "environment": "cardputer_wake",
        "app": {"file": app.name, "offset": hex(app_offset), "preserves_nvs": True},
        "factory": {"file": factory.name, "offset": "0x0", "overwrites_nvs": True},
        "nvs": {"offset": hex(nvs_offset), "size": hex(nvs_size)},
        "components": [{"offset": hex(offset), "file": path.name, "sha256": sha256(path)}
                       for offset, path in images],
    }
    (dest / "flash-map.json").write_text(json.dumps(flash_map, indent=2) + "\n")

    # Do not ship generated depfiles/databases containing the builder's paths,
    # nor Python caches or any provisioned secret that is gitignored.
    def archive_filter(info):
        name = Path(info.name).name
        if name.endswith(".d") or name.startswith(".sconsign") or name in ("idedata.json", "firmware.map"):
            return None
        if name == ".git" or name == "__pycache__" or name.endswith(".pyc"):
            return None
        if name in ("site_config.h", "secrets.yaml", "bridge-key.yaml", "wake.json") \
                or name.endswith(".pem") or name.endswith(".vault"):
            return None
        return info

    with tarfile.open(dest / "cardputer-link-materials.tar.gz", "w:gz") as archive:
        archive.add(build, arcname="build", filter=archive_filter)
        archive.add(root / ".pio/libdeps/cardputer_wake", arcname="library-sources",
                    filter=archive_filter)
        archive.add(root / "licenses", arcname="licenses", filter=archive_filter)
        for name in ["LICENSE", "platformio.ini", "requirements-build.lock", "THIRD_PARTY.md"]:
            archive.add(root / name, arcname=name)
        # Owner source and build documentation so the package is self-contained.
        for name in ["src", "watchdog", "tools", "examples",
                     "README.md", "SETUP.md", "SECURITY.md", "VALIDATION.md"]:
            path = root / name
            if path.exists():
                archive.add(path, arcname=Path("app-source") / name, filter=archive_filter)
        # Arduino core/library/variant sources actually used by this build
        # (framework-arduinoespressif32 3.20016.0 / arduino-esp32 2.0.16).
        # SDK executables and precompiled libraries are not redistributed.
        framework = packages / "framework-arduinoespressif32"
        for name in ["boards.txt", "package.json", "platform.txt",
                     "cores", "libraries", "variants"]:
            path = framework / name
            if path.exists():
                archive.add(path, arcname=Path("arduino-core-source") / name,
                            filter=archive_filter)

    log = dest / "build.log"
    if log.exists():
        log.write_text(log.read_text().replace(str(root), "${PROJECT_DIR}")
                       .replace(str(packages), "${PLATFORMIO_PACKAGES_DIR}")
                       .replace(str(Path(sys.executable).parent.parent), "${BUILD_VENV}"))
    metadata_path.unlink()
    files = sorted(p for p in dest.iterdir() if p.is_file() and p.name != "SHA256SUMS")
    (dest / "SHA256SUMS").write_text("".join(sha256(p) + "  " + p.name + "\n" for p in files))
    assert launcher.read_bytes() == app.read_bytes(), "LabLink.bin differs from the app image"
    print("Packaged application (also as LabLink.bin), merged factory image, flash map, link materials and checksums.")
    print("Factory image overwrites NVS/vault; app-only requires the matching existing layout.")


if __name__ == "__main__":
    main()
