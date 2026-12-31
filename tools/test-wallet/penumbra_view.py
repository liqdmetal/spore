#!/usr/bin/env python3
"""Test-only Spore adapter for a private Penumbra v2.0.6 lab."""
import base64
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

VIEW = "penumbra.view.v1.ViewService/"
APP = "penumbra.core.app.v1.QueryService/AppParameters"
MEMO = re.compile(r"spore:e2:(?:[A-Za-z0-9_-]{99}|[A-Za-z0-9_-]{142})")


def require(ok):
    if not ok:
        raise ValueError("lab precondition failed")


def rpc(port, method, **args):
    exe = os.environ["SPORE_GRPCURL"]
    require(Path(exe).is_absolute() and 0 < port < 65536)
    cmd = [exe, "-plaintext", "-max-time", "6", "-d", json.dumps(args),
           f"127.0.0.1:{port}", method]
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as proc:
        data = proc.stdout.read((4 << 20) + 1)
        if len(data) > 4 << 20:
            proc.kill()
            raise ValueError("reduce lab scan window")
        require(proc.wait(timeout=8) == 0)
    return data.decode()


def records(stream, chain, own, start, tip, outgoing=False):
    decoder = json.JSONDecoder()
    offset = 0
    while offset < len(stream):
        if stream[offset].isspace():
            offset += 1
            continue
        item, offset = decoder.raw_decode(stream, offset)
        tx = item["txInfo"]
        height = int(tx["height"])
        body = tx["view"]["bodyView"]
        require(body["transactionParameters"]["chainId"] == chain)
        text = body.get("memoView", {}).get("visible", {}).get("plaintext", {}).get("text", "")
        if not start <= height <= tip or not MEMO.fullmatch(text):
            continue
        actions = body["actionViews"]
        spends = [a["spend"] for a in actions if "spend" in a]
        outputs = [a["output"] for a in actions if "output" in a]
        if not spends or len(outputs) not in (1, 2) or len(actions) != len(spends) + len(outputs):
            continue
        if outgoing:
            if not all("visible" in s for s in spends):
                continue
        else:
            if not all("opaque" in s for s in spends):
                continue
            visible = [o["visible"] for o in outputs if "visible" in o]
            if len(visible) != 1 or any(not ({"visible", "opaque"} & o.keys()) for o in outputs):
                continue
            decoded = visible[0]["note"]["address"].get("decoded", {})
            if decoded.get("address", {}).get("inner") != own:
                continue
        digest = base64.b64decode(tx["id"]["inner"], validate=True)
        require(len(digest) == 32)
        yield dict(txid=digest.hex(), height=height, memo_text=text)


def main():
    os.umask(0o077)
    q = json.load(sys.stdin)
    require(q["network"] == "penumbra" and q["action"] in ("list", "status", "post"))
    chain = os.environ["SPORE_PENUMBRA_CHAIN"]
    require(re.fullmatch(r"spore-penumbra-lab-[a-z0-9]+", chain))
    port = int(os.environ["SPORE_PENUMBRA_VIEW_PORT"])
    require(json.loads(rpc(port, APP))["appParameters"]["chainId"] == chain)
    own = json.loads(rpc(port, VIEW + "AddressByIndex", addressIndex={}))["address"]["inner"]
    require(own == os.environ["SPORE_PENUMBRA_VIEW_ADDRESS"])

    def height():
        h = int(json.loads(rpc(port, VIEW + "Status"))["fullSyncHeight"])
        require(h > 0)
        return h

    def history(first, last, outgoing=False):
        if first > last:
            return []
        require(first > 0 and last - first < 1024)
        data = rpc(port, VIEW + "TransactionInfo", startHeight=str(first - 1),
                   endHeight=str(last + 1))
        return list(records(data, chain, own, first, last, outgoing))

    tip = height()
    if q["action"] == "status":
        return dict(height=tip, address=os.environ["SPORE_TEST_ADDRESS"])
    if q["action"] == "list":
        start = max(1, int(q.get("min_height", 0)), int(os.environ["SPORE_LAB_START"]))
        return dict(notes=history(start, tip))

    root = Path(os.environ["SPORE_PENUMBRA_LAB"])
    require(root.is_absolute() and q["to"] == os.environ["SPORE_TEST_RECIPIENT"])
    require(MEMO.fullmatch(q["comment"]) and q["to"] != os.environ["SPORE_TEST_ADDRESS"])
    require(json.loads(rpc(28680, APP))["appParameters"]["chainId"] == chain)
    cli = [str(root / "pcli"), "--home", str(root / "alice"),
           "--grpc-url", "http://127.0.0.1:28680"]
    address = subprocess.check_output(cli + ["view", "address", "--base64", "0"],
                                      timeout=5, stderr=subprocess.DEVNULL)
    require(address.decode().strip() == own)
    # One paid attempt per private trial directory, even on ambiguous timeout.
    (root / "spore-post.attempt").touch(exist_ok=False)
    subprocess.run(cli + ["tx", "send", "1penumbra", "--to", q["to"], "--memo", q["comment"]],
                   capture_output=True, check=True, timeout=55)
    for _ in range(8):
        matches = [r for r in history(tip + 1, height(), True) if r["memo_text"] == q["comment"]]
        if matches:
            require(len(matches) == 1)
            return dict(txid=matches[0]["txid"])
        time.sleep(1)
    raise ValueError("check transaction history")


if __name__ == "__main__":
    try:
        print(json.dumps(dict(network="penumbra", **main())))
    except Exception:
        sys.exit("Penumbra lab request failed. Inspect wallet history before retrying.")
