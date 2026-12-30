#!/usr/bin/env python3
"""Single-request Spore test wallet. No automatic retries or mainnet mode."""
import base64
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import time


def require(ok):
    if not ok:
        raise ValueError("wallet precondition failed")


def local(port, path, body=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    try:
        conn.request("GET" if body is None else "POST", path, body, headers or {})
        response = conn.getresponse()
        require(response.status == 200)
        data = response.read(2**20 + 1)
        require(len(data) <= 2**20)
        return json.loads(data)
    finally:
        conn.close()


def b64(data):
    return base64.b64encode(data).rstrip(b"=")


def zano(q):
    node = local(12111, "/getinfo", b'{"flags":4294967295}')
    require(node["status"] == "OK" and "[testnet-" in node["version"])
    secret = Path(os.environ["SPORE_ZANO_JWT_FILE"]).read_bytes().strip()
    require(len(secret) >= 32)

    def rpc(method, **params):
        body = json.dumps(dict(jsonrpc="2.0", id="spore", method=method, params=params)).encode()
        claims = dict(exp=int(time.time()) + 60, salt=secrets.token_hex(32),
                      body_hash=hashlib.sha256(body).hexdigest())
        signed = b64(b'{"alg":"HS256","typ":"JWT"}') + b"." + b64(json.dumps(claims).encode())
        token = signed + b"." + b64(hmac.digest(secret, signed, "sha256"))
        reply = local(12119, "/json_rpc", body, {"Zano-Access-Token": token.decode(),
                                               "Content-Type": "application/json"})
        require(reply.get("id") == "spore" and not reply.get("error"))
        return reply["result"]

    address = rpc("getaddress")["address"]
    require(address == os.environ["SPORE_TEST_ADDRESS"])
    if q["action"] == "status":
        return dict(address=address, height=node["height"])
    if q["action"] == "list":
        rows = []
        total = None
        while True:
            page = rpc("get_recent_txs_and_info3", offset=len(rows), count=50,
                       order="FROM_BEGIN_TO_END", exclude_unconfirmed=True,
                       exclude_mining_txs=False)
            if total is None:
                total = page["total_transfers"]
            require(0 <= total <= 10000 and page["total_transfers"] == total)
            batch = page.get("transfers", [])
            require(len(batch) == min(total - len(rows), 50))
            rows.extend(batch)
            if batch:
                require(page["last_item_index"] == len(rows) - 1)
            if len(rows) == total:
                break
        return dict(history=dict(transfers=[dict(tx_hash=x.get("tx_hash"), height=x.get("height"),
                    comment=x["comment"], is_mining=x.get("is_mining", False),
                    is_service=x.get("is_service", False), subtransfers_by_pid=x["subtransfers_by_pid"])
                    for x in rows if x.get("comment", "").startswith("spore:e2:")]))
    require(q["to"] != address and re.fullmatch(r"Zx[1-9A-HJ-NP-Za-km-z]{95}", q["to"]))
    require(re.fullmatch(r"spore:e2:(?:[A-Za-z0-9_-]{99}|[A-Za-z0-9_-]{142})", q["comment"]))
    require(node["height"] == node["max_net_seen_height"] and node["synchronized_connections_count"] > 0)
    require(rpc("getbalance")["unlocked_balance"] >= 110000000000)
    tx = rpc("transfer", destinations=[dict(address=q["to"], amount=100000000000)],
             fee=10000000000, mixin=10, comment=q["comment"])
    return dict(txid=tx["tx_hash"])


def lab_notes(chain, first, tip):
    """Local single-validator fixture only, one transaction and MASP section per block."""
    import tomllib
    scanner = Path(os.environ["SPORE_LAB_SCANNER"])
    require(scanner.is_absolute())
    with (Path(os.environ["NAMADA_BASE_DIR"]) / chain / "wallet.toml").open("rb") as f:
        encoded = tomllib.load(f)["view_keys"][os.environ["SPORE_LAB_SOURCE"]]
    # Decode the wallet's own Bech32m field, never a peer-supplied key.
    require(encoded.startswith("zvknam1") and len(encoded) == 284)
    alphabet = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    bits = "".join(format(alphabet.index(c), "05b") for c in encoded[7:-6])
    key = int(bits[:1352], 2).to_bytes(169, "big")
    first = max(first, int(os.environ["SPORE_LAB_START"]), 1)
    require(tip - first < 1024)
    notes = []
    for height in range(first, tip + 1):
        block = local(27657, f"/block?height={height}")["result"]["block"]
        require(block["header"]["chain_id"] == chain and int(block["header"]["height"]) == height)
        rows = block["data"]["txs"]
        if not rows:
            continue
        require(len(rows) == 1)
        data = base64.b64decode(rows[0], validate=True)
        # Namada v201.0.12 Borsh section tag followed by the MASPv5 header.
        tag = bytes.fromhex("04020000000a27a726a675ffe9")
        if tag not in data:
            continue
        require(data.count(tag) == 1)
        result = local(27657, f"/block_results?height={height}")["result"]
        if result["txs_results"][0]["code"] != 0:
            continue
        event, = [e for e in result["end_block_events"] if e["type"] == "tx/applied"]
        attrs = {a["key"]: a["value"] for a in event["attributes"]}
        if attrs["code"] != "0":
            continue
        inner, = json.loads(attrs["batch"]).values()
        if "Ok" not in inner or inner["Ok"]["vps_result"]["rejected_vps"]:
            continue
        tx = data[data.index(tag) + 1:]
        raw = subprocess.run([str(scanner)], input=height.to_bytes(4, "little") + key + tx,
                             capture_output=True, check=True, timeout=8).stdout
        while raw:
            size = raw[0] + 1
            require(size in (75, 107) and len(raw) >= size)
            memo = (b"\xffSPORE" + raw[:size]).ljust(512, b"\0")
            notes.append(dict(height=height, txid=attrs["hash"],
                              shielded_memo=base64.b64encode(memo).decode()))
            raw = raw[size:]
    return notes


def namada(q):
    chain = os.environ["SPORE_LAB_CHAIN"]
    require(re.fullmatch(r"spore-lab\.[a-f0-9]{20}", chain))
    status = local(27657, "/status")["result"]
    require(status["node_info"]["network"] == chain and not status["sync_info"]["catching_up"])
    if q["action"] == "status":
        return dict(address=os.environ["SPORE_TEST_ADDRESS"], height=int(status["sync_info"]["latest_block_height"]))
    if q["action"] == "list":
        return dict(notes=lab_notes(chain, q.get("min_height", 1), int(status["sync_info"]["latest_block_height"])))
    memo = base64.b64decode(q["shielded_memo"], validate=True)
    require(memo.startswith(b"\xffSPORE") and len(memo) in (81, 113) and memo[6] == len(memo)-7)
    require(re.fullmatch(r"znam1[a-z0-9]{75}", q["to"]))
    cli = Path(os.environ["SPORE_LAB_CLIENT"])
    require(cli.is_absolute() and b"SPORE_TEST_MEMO" in cli.read_bytes())
    base = [str(cli), "--base-dir", os.environ["NAMADA_BASE_DIR"], "--chain-id", chain]
    node = ["--node", "http://127.0.0.1:27657"]
    source = os.environ["SPORE_LAB_SOURCE"]
    subprocess.run(base + ["shielded-sync", "--viewing-keys", source] + node,
                   check=True, capture_output=True, timeout=20)
    profile = os.environ.get("SPORE_LAB_PAYMENT", "standard")
    require(profile in ("standard", "small"))
    amount, gas = ("0.05", "50000") if profile == "small" else ("0.2", "100000")
    with tempfile.NamedTemporaryFile() as f:
        f.write(memo)
        f.flush()
        tx = subprocess.run(base + ["transfer", "--source", source, "--target", q["to"],
                            "--amount", amount, "--token", "nam", "--gas-limit", gas] + node,
                            check=True, capture_output=True, timeout=65,
                            env=dict(os.environ, SPORE_TEST_MEMO=f.name))
    require(b"successfully applied" in tx.stdout)
    return dict(txid=re.search(rb"Transaction batch ([a-fA-F0-9]{64}) was applied", tx.stdout)[1].decode())


def main():
    require(sys.argv[1:] in ([], ["--list-only"]))
    q = json.load(sys.stdin)
    if sys.argv[1:]:
        require(q["action"] == "list")
    require(q["network"] == os.environ["SPORE_TEST_NETWORK"])
    require(q["action"] in ("status", "list", "post"))
    if q["action"] == "post":
        require(q["to"] and q["to"] == os.environ["SPORE_TEST_RECIPIENT"])
    reply = {"zano": zano, "namada": namada}[q["network"]](q)
    print(json.dumps(dict(reply, network=q["network"])))


if __name__ == "__main__":
    try:
        main()
    except Exception:
        sys.exit("Wallet operation failed. Check history before resubmitting.")
