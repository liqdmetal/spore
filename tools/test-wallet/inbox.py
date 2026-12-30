#!/usr/bin/env python3
"""Atomic, list-only inbox for isolated Spore test wallets."""
import json
import os
from pathlib import Path
import sys
import tempfile

LIMIT = 1 << 20


def read(stream):
    raw = stream.read(LIMIT + 1)
    if len(raw) > LIMIT:
        raise ValueError
    return json.loads(raw)


def validate(data, network):
    if network not in ("zano", "namada") or data.get("network") != network:
        raise ValueError
    key = "history" if network == "zano" else "notes"
    if set(data) != {"network", key}:
        raise ValueError
    rows = data[key]
    if key == "history":
        if set(rows) != {"transfers"}:
            raise ValueError
        rows = rows["transfers"]
    if not isinstance(rows, list):
        raise ValueError
    for row in rows:
        if type(row.get("height")) is not int or row["height"] <= 0:
            raise ValueError


def main():
    os.umask(0o077)
    root = Path(__file__).resolve().parent
    if sys.argv[1:2] == ["--import"] and len(sys.argv) == 3:
        network = sys.argv[2]
        data = read(sys.stdin.buffer)
        validate(data, network)
        raw = json.dumps(data, separators=(",", ":")).encode()
        if len(raw) > LIMIT:
            raise ValueError
        with tempfile.TemporaryDirectory(dir=root) as temp:
            path = Path(temp) / "pending"
            path.write_bytes(raw)
            os.replace(path, root / (network + ".inbox"))
        return
    request = read(sys.stdin.buffer)
    network = os.environ["SPORE_TEST_NETWORK"]
    if (len(sys.argv) != 1 or request["action"] != "list" or
            network not in ("zano", "namada") or request["network"] != network):
        raise ValueError
    with (root / (network + ".inbox")).open("rb") as stream:
        data = read(stream)
    validate(data, network)
    sys.stdout.write(json.dumps(data, separators=(",", ":")))


if __name__ == "__main__":
    try:
        main()
    except Exception:
        sys.exit("Test inbox refused request or snapshot.")
