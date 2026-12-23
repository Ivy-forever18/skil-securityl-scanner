#!/usr/bin/env python3
"""Download only the metadata layer of the gated ClawHub dataset.

The full dataset contains untrusted Skill files.  This downloader intentionally
retrieves only README and CSV metadata; it never retrieves or executes a Skill.
Set HF_TOKEN after accepting the dataset's access terms on Hugging Face.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path


REPO = "Younger2025/clawhub-skills-dataset"
FILES = ("README.md", "summary.csv", "missing_files.csv", "metadata/skills.csv",
         "metadata/versions.csv", "metadata/audit.csv")


def load_token() -> str | None:
    token = os.environ.get("HF_TOKEN")
    if token:
        return token
    token_file = Path.home() / ".cache/huggingface/token"
    return token_file.read_text().strip() if token_file.is_file() else None


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def download(relative_path: str, destination: Path, revision: str, token: str) -> dict:
    url = f"https://huggingface.co/datasets/{REPO}/resolve/{revision}/{relative_path}?download=true"
    request = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}", "User-Agent": "skill-security-fyp/0.1"})
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_suffix(destination.suffix + ".part")
    try:
        with urllib.request.urlopen(request, timeout=120) as response, temporary.open("wb") as sink:
            while chunk := response.read(1024 * 1024):
                sink.write(chunk)
            resolved_revision = response.headers.get("X-Repo-Commit")
    except urllib.error.HTTPError as exc:
        temporary.unlink(missing_ok=True)
        if exc.code in (401, 403):
            raise RuntimeError("Access denied. Accept the dataset terms, then export HF_TOKEN with a read token.") from exc
        raise RuntimeError(f"Download failed for {relative_path}: HTTP {exc.code}") from exc
    temporary.replace(destination)
    return {"path": relative_path, "bytes": destination.stat().st_size, "sha256": sha256(destination), "resolved_revision": resolved_revision}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=Path("data/raw/clawhub_20260824"))
    parser.add_argument("--revision", default="main")
    parser.add_argument("--force", action="store_true", help="re-download files already present")
    args = parser.parse_args()
    token = load_token()
    if not token:
        sys.exit("HF_TOKEN is not set. Create a Hugging Face read token after accepting dataset access terms.")

    records = []
    for relative_path in FILES:
        target = args.output / relative_path
        if target.exists() and not args.force:
            records.append({"path": relative_path, "bytes": target.stat().st_size, "sha256": sha256(target), "status": "existing"})
            continue
        print(f"Downloading {relative_path} …", file=sys.stderr)
        records.append(download(relative_path, target, args.revision, token) | {"status": "downloaded"})

    provenance = {"dataset": REPO, "requested_revision": args.revision, "files": records,
                  "safety": "metadata only; no Skill content downloaded or executed"}
    (args.output / "PROVENANCE.json").write_text(json.dumps(provenance, indent=2) + "\n")
    print(json.dumps(provenance, indent=2))


if __name__ == "__main__":
    main()
