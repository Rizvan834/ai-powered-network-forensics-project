"""Integrity records for local forensic analysis (not a complete chain of custody)."""
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path


def sha256(path):
    with Path(path).open("rb") as stream:
        digest = hashlib.sha256()
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
        return digest.hexdigest()


def write_manifest(source, before, output, mode, files, parameters):
    source, output = Path(source), Path(output)
    after = sha256(source)
    if before != after:
        raise RuntimeError("Input file changed during analysis; results must not be trusted.")
    manifest = {
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "mode": mode, "input_filename": source.name,
        "input_size_bytes": source.stat().st_size,
        "input_sha256_before": before, "input_sha256_after": after,
        "input_unchanged": True, "parameters": parameters,
        "outputs": {Path(f).name: sha256(f) for f in files},
        "scope": "Hashes verify file integrity; this is not a complete legal chain of custody."
    }
    dest = output / "integrity_manifest.json"
    dest.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return dest
