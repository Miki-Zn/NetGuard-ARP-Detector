"""Synchronous, byte-based JSONL retention. One writer per destination."""

import os
import stat
from pathlib import Path
from typing import BinaryIO

SLOTS = frozenset(f"{i}.jsonl" for i in range(1, 51))


def check_regular(path: Path) -> None:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_nlink != 1
        or getattr(info, "st_file_attributes", 0) & 1024
    ):
        raise ValueError("Log destination must be a regular, unlinked file")


def archive(path: Path) -> Path:
    return path.with_name(path.name + ".rotation")


def check_archive(path: Path) -> None:
    folder = archive(path)
    if not os.path.lexists(folder):
        return
    if (
        not folder.is_dir()
        or folder.is_symlink()
        or getattr(folder.lstat(), "st_file_attributes", 0) & 1024
    ):
        raise ValueError("Invalid rotation directory")
    marker = folder / "netguard-v1"
    check_regular(marker)
    if not marker.is_file() or marker.stat().st_size != 0:
        raise ValueError("Unmanaged rotation directory")
    for child in folder.iterdir():
        if child != marker and child.name not in SLOTS:
            raise ValueError("Unexpected file in rotation directory")
        check_regular(child)


class RotatingLog:
    def __init__(self, path: Path, max_bytes: int, backups: int) -> None:
        self.path = path
        self.limit = max_bytes
        self.backups = backups
        self.rotations = 0
        check_regular(path)
        check_archive(path)
        self.stream: BinaryIO = path.open("ab")

    def _roll(self) -> None:
        folder = archive(self.path)
        check_regular(self.path)
        check_archive(self.path)
        self.stream.close()
        if not folder.exists():
            folder.mkdir(mode=0o700)
            (folder / "netguard-v1").touch(exist_ok=False)
        # Newest file first. Expire only numbered slots inside our managed directory.
        for child in folder.glob("*.jsonl"):
            if int(child.stem) >= self.backups:
                child.unlink()
        for i in range(self.backups - 1, 0, -1):
            old = folder / f"{i}.jsonl"
            if old.exists():
                old.replace(folder / f"{i + 1}.jsonl")
        self.path.replace(folder / "1.jsonl")
        self.stream = self.path.open("xb")
        self.rotations += 1

    def write(self, text: str) -> int:
        raw = text.encode("utf8")
        size = self.stream.tell()
        if size and size + len(raw) > self.limit:
            self._roll()
        self.stream.write(raw)
        return len(text)

    def flush(self) -> None:
        self.stream.flush()

    def close(self) -> None:
        self.stream.close()
