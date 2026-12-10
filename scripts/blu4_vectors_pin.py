#!/usr/bin/env python3
"""Copy the BLU4 contract v1 vectors from a Predator checkout at one commit, and pin them.

    python scripts/blu4_vectors_pin.py --predator ../predator --commit <sha> --out tests/fixtures/blu4-contract-v1

Reads ``tools/blu4-vectors`` from the commit itself (git archive), never the working tree, then
writes ``PIN.json`` with the commit and the SHA-256 of the manifest. The conformance test refuses
any vendored file whose bytes differ from that manifest.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import shutil
import subprocess
import tarfile
from pathlib import Path

SKIP = {"generate.mjs", "crosscheck.mjs", "count_provisional.py"}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--predator", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    commit = subprocess.run(["git", "-C", args.predator, "rev-parse", args.commit + "^{commit}"],
                            check=True, capture_output=True, text=True).stdout.strip()
    archive = subprocess.run(["git", "-C", args.predator, "archive", "--format=tar", commit, "tools/blu4-vectors"],
                             check=True, capture_output=True).stdout
    out = Path(args.out)
    shutil.rmtree(out, ignore_errors=True)
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        for member in tar.getmembers():
            if not member.isfile():
                continue
            relative = Path(member.name).relative_to("tools/blu4-vectors")
            if relative.name in SKIP:
                continue
            target = out / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(tar.extractfile(member).read())
    manifest = (out / "manifest.json").read_bytes()
    pin = {"source_repo": "https://github.com/AetherAi4/Predator", "source_commit": commit,
           "source_path": "tools/blu4-vectors", "manifest_sha256": hashlib.sha256(manifest).hexdigest()}
    (out / "PIN.json").write_text(json.dumps(pin, indent=2) + "\n")
    print(f"pinned {commit} into {out}")


if __name__ == "__main__":
    main()
