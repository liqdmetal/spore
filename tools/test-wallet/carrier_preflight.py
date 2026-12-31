#!/usr/bin/env python3
"""Read-only lab checks. No keys, faucet, signing or broadcast methods."""
import argparse
import json
import re
import sys
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, Request, build_opener

ALEO = "https://api.explorer.provable.com/v1/testnet"
AZTEC = "https://aztec-testnet.drpc.org"
ROLLUP = "0x1f435a7f2da358caf887a470faeee7d5d5f4efba"


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def request(url, method=None):
    data = None
    if method:
        data = json.dumps(dict(jsonrpc="2.0", id=1, method=method, params=[])).encode()
    req = Request(url, data=data, headers={"Content-Type": "application/json",
                                          "User-Agent": "Spore-Testnet-Preflight/1.0"})
    with build_opener(NoRedirect).open(req, timeout=12) as res:
        payload = res.read(16 << 20)
        if len(payload) == 16 << 20:
            raise ValueError("response too large")
        result = json.loads(payload)
    if method:
        if result.get("id") != 1 or result.get("error") or result.get("jsonrpc") != "2.0":
            raise ValueError("RPC failed")
        return result["result"]
    return result


def height(value):
    if type(value) is not int or value < 1:
        raise ValueError("invalid height")
    return value


def aleo(address=None):
    meta = request(ALEO + "/block/latest")["header"]["metadata"]
    if type(meta["network"]) is not int or meta["network"] != 1:
        raise ValueError("wrong Aleo network")
    result = dict(height=height(meta["height"]))
    try:
        request(ALEO + "/program/spore_mailbox.aleo")
    except HTTPError as exc:
        if exc.code != 404 or json.loads(exc.read(4096)).get("message") != "Program not found":
            raise
        result["program"] = "absent"
    else:
        raise ValueError("program already exists, verify deployment before continuing")
    if address is not None:
        if not re.fullmatch("aleo1[a-z0-9]{58}", address):
            raise ValueError("invalid public address")
        amount = request(ALEO + "/program/credits.aleo/mapping/account/" + address)
        if amount is not None and not re.fullmatch(r"[0-9]+u64", amount):
            raise ValueError("unknown balance format")
        result["public_microcredits"] = int(amount[:-3]) if amount is not None else 0
    return result


def aztec():
    info = request(AZTEC, "node_getNodeInfo")
    if (info["nodeVersion"], info["l1ChainId"], info["rollupVersion"],
            info["l1ContractAddresses"]["rollupAddress"]) != ("6.2.0", 11155111, 679261766, ROLLUP):
        raise ValueError("unexpected Aztec testnet version or rollup")
    return dict(height=height(request(AZTEC, "node_getBlockNumber")), version=info["nodeVersion"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--aleo-address", help="Optional public test address disclosed to Provable")
    args = parser.parse_args()
    failed = False
    for name, check in [("aleo", lambda: aleo(args.aleo_address)), ("aztec", aztec)]:
        try:
            print(json.dumps({name: check()}))
        except Exception as error:
            print(name, "preflight failed", type(error).__name__, file=sys.stderr)
            failed = True
    sys.exit(int(failed))
