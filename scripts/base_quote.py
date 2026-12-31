"""Read-only ETH quote for Spore's legacy Base contract creation. Requires cast."""
import argparse
from decimal import Decimal
import hashlib
import json
from pathlib import Path
import subprocess

ORACLE = "0x420000000000000000000000000000000000000f"
PIN = "4110358c6fe39050fd2231c8e5784958b4572ab555a92368f417b0f15edccbdf"


def cast(*args):
    return subprocess.check_output(["cast", *args], text=True, timeout=30).strip()


def quantity(n):
    return "0x" + n.to_bytes((n.bit_length() + 7) // 8, "big").hex()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rpc", default="https://mainnet.base.org")
    parser.add_argument("--nonce", type=int, default=0, help="assumed deployer nonce")
    args = parser.parse_args()
    if not 0 <= args.nonce < 2**64:
        parser.error("invalid nonce")
    code = bytes.fromhex((Path(__file__).resolve().parents[1] / "tools/mycelium.bin").read_text())
    if hashlib.sha256(code).hexdigest() != PIN:
        raise SystemExit("Unexpected creation code. Verify the pinned artifact.")
    rpc = ["--rpc-url", args.rpc]
    if cast("chain-id", *rpc) != "8453":
        raise SystemExit("Expected Base mainnet (8453)")
    block = cast("block-number", *rpc)
    price = int(cast("gas-price", *rpc))
    data = "0x" + code.hex()
    gas = int(cast("estimate", *rpc, "--create", data))
    if min(price, gas) <= 0:
        raise SystemExit("Invalid gas quote")
    # Unsigned legacy EIP-155 signing payload. The oracle adds signature overhead.
    fields = [quantity(args.nonce), quantity(price), quantity(gas),
              "0x", "0x", data, quantity(8453), "0x", "0x"]
    unsigned = cast("to-rlp", json.dumps(fields))

    def fee(method, value):
        return int(cast("call", *rpc, "--block", block, ORACLE, method, str(value)).split()[0])

    l1 = fee("getL1Fee(bytes)(uint256)", unsigned)
    operator = fee("getOperatorFee(uint256)(uint256)", gas)
    total = gas * price + l1 + operator
    print(f"Base 8453, oracle block {block}, assumed nonce {args.nonce}, no sender specified")
    print(f"L2 execution {gas} gas x {price} wei, L1 data {l1} wei, operator {operator} wei")
    print(f"Deployment estimate {total} wei ({Decimal(total).scaleb(-18):.18f} ETH)")


if __name__ == "__main__":
    main()
