#!/usr/bin/env python3
"""Build a metadata-only index of complete ClawHub history packages.

The dataset's `history/` directory is a partial archive.  Querying its tree is
much cheaper than downloading Skill content and prevents random samples from
being dominated by 404s.  The output lists only paths ending in `.complete`.
"""

from __future__ import annotations

import argparse
import csv
import http.client
import json
import os
import string
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path


REPO = "Younger2025/clawhub-skills-dataset"


def load_token() -> str | None:
    token = os.environ.get("HF_TOKEN")
    if token:
        return token
    token_file = Path.home() / ".cache/huggingface/token"
    return token_file.read_text().strip() if token_file.is_file() else None


def next_url(link_header: str | None) -> str | None:
    if not link_header:
        return None
    for segment in link_header.split(","):
        if 'rel="next"' in segment:
            start, end = segment.find("<"), segment.find(">")
            if start >= 0 and end > start:
                return segment[start + 1:end]
    return None


def index_bucket(bucket: str, revision: str, token: str) -> tuple[str, list[str], int]:
    root = urllib.parse.quote(f"history/skill_files/{bucket}", safe="/")
    url = f"https://huggingface.co/api/datasets/{REPO}/tree/{revision}/{root}?recursive=true&expand=false"
    complete_dirs: set[str] = set()
    skillmd_dirs: set[str] = set()
    pages = 0
    while url:
        req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}", "User-Agent": "skill-security-fyp/0.1"})
        for attempt in range(1, 6):
            try:
                with urllib.request.urlopen(req, timeout=120) as response:
                    payload = json.load(response)
                    next_page = next_url(response.headers.get("Link"))
                break
            except urllib.error.HTTPError as exc:
                if exc.code == 404 and pages == 0:
                    return bucket, [], 0
                if not (exc.code == 429 or 500 <= exc.code < 600) or attempt == 5:
                    raise
            except (urllib.error.URLError, TimeoutError, ConnectionError, http.client.IncompleteRead):
                if attempt == 5:
                    raise
            delay = 2 ** (attempt - 1)
            print(f"Bucket {bucket} page {pages + 1} interrupted; retrying in {delay}s", file=sys.stderr)
            time.sleep(delay)
        url = next_page
        if not isinstance(payload, list):
            raise RuntimeError(f"Unexpected Hugging Face tree response for bucket {bucket}")
        for row in payload:
            if row.get("type") != "file":
                continue
            path = str(row.get("path", ""))
            if path.endswith("/.complete"):
                complete_dirs.add(path.removesuffix("/.complete"))
            elif path.endswith("/SKILL.md"):
                skillmd_dirs.add(path.removesuffix("/SKILL.md"))
        pages += 1
    usable = [path + "/.complete" for path in complete_dirs & skillmd_dirs]
    return bucket, usable, pages


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=Path("data/derived/clawhub/history_complete_index.csv"))
    parser.add_argument("--revision", default="main")
    parser.add_argument("--workers", type=int, default=6)
    args = parser.parse_args()
    token = load_token()
    if not token:
        sys.exit("HF_TOKEN is not set. Export a Hugging Face read token in your terminal.")

    paths: list[str] = []
    pages = 0
    buckets = list(string.ascii_lowercase + string.digits + "_")
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = {pool.submit(index_bucket, bucket, args.revision, token): bucket for bucket in buckets}
        for future in as_completed(futures):
            bucket, bucket_paths, bucket_pages = future.result()
            paths.extend(bucket_paths)
            pages += bucket_pages
            print(f"Indexed bucket {bucket}: {len(bucket_paths)} complete packages with SKILL.md in {bucket_pages} pages", file=sys.stderr)

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", encoding="utf-8", newline="") as sink:
        writer = csv.DictWriter(sink, fieldnames=["history_path"])
        writer.writeheader()
        for path in sorted(paths):
            writer.writerow({"history_path": path.removesuffix("/.complete") + "/"})
    print(json.dumps({"complete_packages_with_skillmd": len(paths), "pages": pages, "output": str(args.output)}, indent=2))


if __name__ == "__main__":
    main()
