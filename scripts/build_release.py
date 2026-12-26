#!/usr/bin/env python3
"""Build zero-dependency macOS release archives for CodeLeash (pure stdlib)."""

from __future__ import annotations

import hashlib
import os
import re
import tarfile
import zipfile
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DIST_DIR = PROJECT_ROOT / "dist"

INCLUDE_PATHS = (
    "README.md",
    "pyproject.toml",
    "config.example.json",
    "scripts/install_mac.sh",
    "scripts/uninstall_agent.sh",
    "src",
    "templates",
)

EXCLUDED_NAMES = {"__pycache__", ".DS_Store"}
EXCLUDED_SUFFIXES = (".pyc", ".pyo")


def read_version() -> str:
    init_file = PROJECT_ROOT / "src" / "codeleash" / "__init__.py"
    text = init_file.read_text(encoding="utf-8")
    match = re.search(r'__version__\s*=\s*["\']([^"\']+)["\']', text)
    if not match:
        raise RuntimeError(f"Could not find __version__ in {init_file}")
    return match.group(1)


def collect_files() -> list[Path]:
    collected: list[Path] = []
    for rel in INCLUDE_PATHS:
        target = PROJECT_ROOT / rel
        if not target.exists():
            continue
        if target.is_file():
            collected.append(target)
            continue
        for root, dirs, files in os.walk(target):
            dirs[:] = sorted(d for d in dirs if d not in EXCLUDED_NAMES)
            for fname in sorted(files):
                if fname in EXCLUDED_NAMES or fname.endswith(EXCLUDED_SUFFIXES):
                    continue
                collected.append(Path(root) / fname)
    return sorted(set(collected))


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def build_tar_gz(archive_path: Path, prefix: str, files: list[Path]) -> None:
    with tarfile.open(archive_path, "w:gz") as tf:
        for file_path in files:
            rel = file_path.relative_to(PROJECT_ROOT).as_posix()
            arcname = f"{prefix}/{rel}"
            info = tf.gettarinfo(str(file_path), arcname=arcname)
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            if rel.startswith("scripts/") and rel.endswith(".sh"):
                info.mode = 0o755
            else:
                info.mode = 0o644
            with file_path.open("rb") as fh:
                tf.addfile(info, fh)


def build_zip(archive_path: Path, prefix: str, files: list[Path]) -> None:
    with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for file_path in files:
            rel = file_path.relative_to(PROJECT_ROOT).as_posix()
            arcname = f"{prefix}/{rel}"
            zinfo = zipfile.ZipInfo(arcname)
            zinfo.compress_type = zipfile.ZIP_DEFLATED
            perm = 0o755 if (rel.startswith("scripts/") and rel.endswith(".sh")) else 0o644
            zinfo.external_attr = (0o100000 | perm) << 16
            zf.writestr(zinfo, file_path.read_bytes())


def main() -> int:
    version = read_version()
    prefix = f"codeleash-v{version}"
    DIST_DIR.mkdir(parents=True, exist_ok=True)
    files = collect_files()

    tar_path = DIST_DIR / f"{prefix}-macos.tar.gz"
    zip_path = DIST_DIR / f"{prefix}-macos.zip"
    sums_path = DIST_DIR / "SHA256SUMS.txt"

    build_tar_gz(tar_path, prefix, files)
    build_zip(zip_path, prefix, files)

    checksums = [
        f"{sha256_file(tar_path)}  {tar_path.name}",
        f"{sha256_file(zip_path)}  {zip_path.name}",
    ]
    sums_path.write_text("\n".join(checksums) + "\n", encoding="utf-8")

    print(f"Built CodeLeash v{version} release artifacts ({len(files)} files packaged):")
    for artifact in (tar_path, zip_path, sums_path):
        print(f"  - {artifact.relative_to(PROJECT_ROOT)} ({artifact.stat().st_size:,} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
