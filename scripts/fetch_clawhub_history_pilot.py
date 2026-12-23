#!/usr/bin/env python3
"""Verify and selectively fetch complete historical Skill packages for a pilot.

Requires a Hugging Face read token in HF_TOKEN.  By default it only queries the
remote file tree and writes an availability report.  Use --download only after
reviewing that report.  Downloaded Skills are untrusted data and are never run.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path, PurePosixPath


REPO = "Younger2025/clawhub-skills-dataset"


def load_token() -> str | None:
    token = os.environ.get("HF_TOKEN")
    if token:
        return token
    token_file = Path.home() / ".cache/huggingface/token"
    return token_file.read_text().strip() if token_file.is_file() else None


def request(url: str, token: str) -> urllib.request.Request:
    return urllib.request.Request(url, headers={"Authorization": f"Bearer {token}", "User-Agent": "skill-security-fyp/0.1"})


def open_with_retry(req: urllib.request.Request, timeout: int, attempts: int = 5):
    """Open a request, retrying transient proxy/server failures."""
    for attempt in range(1, attempts + 1):
        try:
            return urllib.request.urlopen(req, timeout=timeout)
        except urllib.error.HTTPError as exc:
            transient = exc.code == 429 or 500 <= exc.code < 600
            if not transient or attempt == attempts:
                raise
        except (urllib.error.URLError, TimeoutError, ConnectionError):
            if attempt == attempts:
                raise
        delay = 2 ** (attempt - 1)
        print(f"Transient download error; retrying in {delay}s ({attempt}/{attempts})", file=sys.stderr)
        time.sleep(delay)


def remote_files(prefix: str, revision: str, token: str) -> list[dict]:
    quoted = urllib.parse.quote(prefix, safe="/")
    url = f"https://huggingface.co/api/datasets/{REPO}/tree/{revision}/{quoted}?recursive=true&expand=false"
    with open_with_retry(request(url, token), timeout=60) as response:
        payload = json.load(response)
    if not isinstance(payload, list):
        raise RuntimeError(f"Unexpected tree response for {prefix}")
    return payload


def safe_relative(remote_path: str, prefix: str) -> Path:
    if not remote_path.startswith(prefix):
        raise ValueError(f"remote path outside requested directory: {remote_path}")
    suffix = remote_path.removeprefix(prefix).lstrip("/")
    parts = PurePosixPath(suffix).parts
    if not parts or any(part in ("", ".", "..") for part in parts):
        raise ValueError(f"unsafe remote path: {remote_path}")
    return Path(*parts)


def fetch_file(remote_path: str, local_path: Path, revision: str, token: str) -> None:
    quoted = urllib.parse.quote(remote_path, safe="/")
    url = f"https://huggingface.co/datasets/{REPO}/resolve/{revision}/{quoted}?download=true"
    local_path.parent.mkdir(parents=True, exist_ok=True)
    temporary = local_path.with_suffix(local_path.suffix + ".part")
    with open_with_retry(request(url, token), timeout=120) as response, temporary.open("wb") as sink:
        while chunk := response.read(1024 * 1024):
            sink.write(chunk)
    temporary.replace(local_path)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", type=Path, default=Path("data/derived/clawhub/pilot_30.csv"))
    parser.add_argument("--output", type=Path, default=Path("data/derived/clawhub/history_availability.csv"))
    parser.add_argument("--cache", type=Path, default=Path("data/cache/clawhub_history"))
    parser.add_argument("--revision", default="main")
    parser.add_argument("--max-package-bytes", type=int, default=5_000_000)
    parser.add_argument("--workers", type=int, default=8, help="parallel file downloads")
    parser.add_argument("--download", action="store_true", help="download verified packages after writing the availability report")
    args = parser.parse_args()
    token = load_token()
    if not token:
        sys.exit("HF_TOKEN is not set. Do not paste it into this script; export it in your terminal.")

    with args.manifest.open(encoding="utf-8", newline="") as source:
        pilot = list(csv.DictReader(source))
    report: list[dict[str, str]] = []
    downloads: list[tuple[dict[str, str], list[dict]]] = []
    for item in pilot:
        prefix = item["history_path"].rstrip("/")
        row = dict(item)
        try:
            entries = remote_files(prefix, args.revision, token)
            files = [entry for entry in entries if entry.get("type") == "file"]
            remote_paths = {str(entry.get("path", "")) for entry in files}
            has_complete = f"{prefix}/.complete" in remote_paths
            has_skill_md = f"{prefix}/SKILL.md" in remote_paths
            complete = has_complete and has_skill_md
            package_bytes = sum(int(entry.get("size") or 0) for entry in files)
            row.update({"remote_status": "complete" if complete else "incomplete", "remote_file_count": str(len(files)),
                        "remote_total_bytes": str(package_bytes), "has_complete_marker": str(has_complete).lower(),
                        "has_skill_md": str(has_skill_md).lower(), "error": ""})
            if complete and package_bytes <= args.max_package_bytes:
                downloads.append((item, files))
            elif complete:
                row["error"] = f"exceeds max-package-bytes ({args.max_package_bytes})"
        except urllib.error.HTTPError as exc:
            row.update({"remote_status": "unavailable", "remote_file_count": "", "remote_total_bytes": "", "has_complete_marker": "", "error": f"HTTP {exc.code}"})
        report.append(row)

    args.output.parent.mkdir(parents=True, exist_ok=True)
    fields = list(pilot[0]) + ["remote_status", "remote_file_count", "remote_total_bytes", "has_complete_marker", "has_skill_md", "error"]
    with args.output.open("w", encoding="utf-8", newline="") as sink:
        writer = csv.DictWriter(sink, fieldnames=fields)
        writer.writeheader()
        writer.writerows(report)
    print(f"Wrote {args.output}; {len(downloads)} packages are complete and within the size limit.")

    if not args.download:
        return
    tasks: list[tuple[str, Path]] = []
    for item, files in downloads:
        prefix = item["history_path"].rstrip("/") + "/"
        root = args.cache / item["publisher"] / item["slug"] / f"v{item['version']}"
        for entry in files:
            remote_path = str(entry["path"])
            local_path = root / safe_relative(remote_path, prefix)
            if not local_path.exists():
                tasks.append((remote_path, local_path))
    print(f"Downloading {len(tasks)} missing files with {args.workers} workers.")
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = {pool.submit(fetch_file, remote, local, args.revision, token): remote for remote, local in tasks}
        completed = 0
        for future in as_completed(futures):
            future.result()
            completed += 1
            if completed % 50 == 0 or completed == len(tasks):
                print(f"Downloaded {completed}/{len(tasks)} files")


if __name__ == "__main__":
    main()
