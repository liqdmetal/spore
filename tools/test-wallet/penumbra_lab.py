#!/usr/bin/env python3
"""Single-use pcli bridge for TestEncryptedDelivery on a private local devnet."""
import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time


def require(ok):
    if not ok:
        raise ValueError("lab check failed")


def comet(path):
    client = http.client.HTTPConnection("127.0.0.1", 28657, timeout=5)
    try:
        client.request("GET", path)
        response = client.getresponse()
        require(response.status == 200)
        return json.loads(response.read(4 << 20))["result"]
    finally:
        client.close()


def wallet(who, *args):
    return subprocess.run(
        ["./pcli", "--home", str(Path.cwd() / who), "--grpc-url",
         "http://127.0.0.1:28680", *args],
        check=True, capture_output=True, timeout=90).stdout.decode()


def receive(chain, memo):
    # Only the dedicated v2.0.6 lab's human-readable output is supported.
    history = wallet("bob", "view", "list-tx-hashes")
    for line in history.splitlines():
        fields = line.split()
        if not fields or fields[-1] != memo:
            continue
        require(len(fields) == 4 and fields[0].isdigit())
        height, txid, _, received = fields
        block = comet("/block?height=" + height)["block"]
        require(block["header"]["chain_id"] == chain)
        require(block["header"]["height"] == height)
        for encoded in block["data"]["txs"]:
            tx = base64.b64decode(encoded, validate=True)
            if hashlib.sha256(tx).hexdigest() == txid:
                require(b"spore:e2:" not in tx)
                return received
        raise ValueError("missing transaction")
    return None


def main():
    os.umask(0o077)
    root = Path(os.environ["SPORE_PENUMBRA_LAB"])
    require(root.is_absolute())
    os.chdir(root)
    chain = os.environ["SPORE_PENUMBRA_CHAIN"]
    require(re.fullmatch(r"spore-penumbra-lab-[a-z0-9]+", chain))
    status = comet("/status")
    require(status["node_info"]["network"] == chain)
    require(int(status["sync_info"]["latest_block_height"]) > 0)
    memo = sys.stdin.read(152)
    require(re.fullmatch(r"spore:e2:(?:[a-zA-Z0-9_-]{99}|[a-zA-Z0-9_-]{142})", memo))
    if sys.argv[1:] == ["--verify"]:
        require(receive(chain, memo) == memo)
        return
    require(len(sys.argv) == 1)
    address = wallet("bob", "view", "address", "0").strip()
    require(address.startswith("penumbra1") and address != wallet("alice", "view", "address", "0").strip())
    require(receive(chain, memo) is None)
    Path("attempt").touch(exist_ok=False)
    wallet("alice", "tx", "send", "1penumbra", "--to", address, "--memo", memo)
    for _ in range(12):
        received = receive(chain, memo)
        if received:
            sys.stdout.write(received)
            return
        time.sleep(2)
    raise ValueError("not confirmed")


if __name__ == "__main__":
    try:
        main()
    except Exception:
        sys.exit("Penumbra lab check failed. Inspect wallet history before any further send.")
