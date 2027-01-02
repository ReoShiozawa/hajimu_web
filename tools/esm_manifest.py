#!/usr/bin/env python3
"""At *review/build time*, produce SHA-256 pins for explicitly named modules."""
import argparse
import hashlib
import json
from pathlib import Path
import re

SEGMENT = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*", re.ASCII)


def generate(root, names):
    if not 1 <= len(names) <= 128 or len(set(names)) != len(names):
        raise ValueError("expected 1..128 distinct module names")
    result = []
    remaining = 8 * 1024 * 1024
    root = root.resolve(strict=True)
    for name in sorted(names):
        if not (len(name) < 256 and name.endswith(".mjs")
                and all(SEGMENT.fullmatch(part) for part in name.split("/"))):
            raise ValueError(f"unsupported relative module name: {name!r}")
        path = root
        for part in name.split("/"):
            path /= part
            if path.is_symlink():
                raise ValueError(f"symbolic link: {name!r}")
        if not path.is_file():
            raise ValueError(f"not a regular file: {name!r}")
        with path.open("rb") as fp:
            data = fp.read(min(1024 * 1024, remaining) + 1)
        if len(data) > min(1024 * 1024, remaining):
            raise ValueError("module size budget exceeded")
        remaining -= len(data)
        result.append([name, hashlib.sha256(data).hexdigest()])
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("names", nargs="+")
    args = parser.parse_args()
    try:
        pins = generate(args.root, args.names)
    except (OSError, ValueError) as exc:
        parser.exit(1, f"manifest not generated: {exc}\n")
    print(json.dumps(pins, ensure_ascii=True, separators=(",", ":")))
