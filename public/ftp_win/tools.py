"""Pure helpers for the Windows mill (no CLI state)."""
import hashlib, logging, subprocess
from pathlib import Path

def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

def verify_file_sha256(path: Path, allowed, label: str = "file") -> bool:
    """Fail-closed SHA256 check: True only if the digest is in ``allowed``."""
    if not path.is_file():
        return False
    digest = file_sha256(path).lower()
    allowed = {h.lower() for h in allowed}
    if digest not in allowed:
        logging.error(f"{label} SHA256 mismatch for {path}: got {digest}, expected one of {sorted(allowed)}")
        return False
    return True

def verify_kroll_sha256(path: Path, allowed) -> bool:
    return verify_file_sha256(path, allowed, label="Kroll_Batch.reb")

def get_hayabusa_version(exe_path: Path) -> str:
    try:
        result = subprocess.run([str(exe_path), "--version"], capture_output=True, text=True, timeout=8)
        if result.returncode == 0 and result.stdout:
            return result.stdout.strip().splitlines()[0]
    except Exception:
        pass
    return "unknown"

def decode_subprocess_output(blob):
    if blob is None: return ""
    if isinstance(blob, str): return blob
    return blob.decode("utf-8", errors="replace")

def run_command(cmd, description, verbose=False, truncate=500):
    try:
        result = subprocess.run(cmd, check=True, capture_output=True, text=False)
        return True, decode_subprocess_output(result.stdout), decode_subprocess_output(result.stderr)
    except subprocess.CalledProcessError as e:
        stdout = decode_subprocess_output(e.stdout); stderr = decode_subprocess_output(e.stderr)
        logging.error(f"{description} failed with exit code {e.returncode}")
        if verbose:
            if stdout.strip(): logging.error(f"{description} STDOUT: {stdout.strip()}")
            if stderr.strip(): logging.error(f"{description} STDERR: {stderr.strip()}")
        else:
            snippet = (stderr or stdout).strip().replace("\n", " ")
            if snippet: logging.error(f"{description} STDERR (truncated): {snippet[:truncate]}")
        return False, stdout, stderr
    except Exception as e:
        logging.error(f"{description} failed: {e}")
        return False, "", str(e)
