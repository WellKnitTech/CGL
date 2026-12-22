"""Zip extraction that cannot escape the destination (zip-slip safe)."""
import zipfile
from pathlib import Path

def safe_zip_extract(zip_path: Path, target: Path) -> None:
    target = target.resolve()
    target.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zip_path, "r") as zf:
        for member in zf.infolist():
            dest = (target / member.filename).resolve()
            if dest != target and target not in dest.parents:
                raise ValueError(f"unsafe archive member: {member.filename}")
        zf.extractall(target)
