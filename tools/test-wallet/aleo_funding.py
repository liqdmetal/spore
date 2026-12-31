"""Read-only Linux testnet receipt scan for a fresh, never-spent Leo profile."""
import argparse
import os
from pathlib import Path
import re
import subprocess
import time

from carrier_preflight import ALEO, height, request


def credit_records(start, tip):
    previous = None
    for first in range(start, tip + 1, 20):
        last = min(first + 19, tip)
        blocks = (request(f"{ALEO}/blocks?start={first}&end={last}") if first != last
                  else [request(f"{ALEO}/block/{first}")])
        if len(blocks) != last - first + 1:
            raise ValueError("incomplete history")
        for n, block in enumerate(blocks, first):
            meta = block["header"]["metadata"]
            if (height(meta["height"]) != n or meta["network"] != 1 or not block["block_hash"]
                    or (previous is not None and block["previous_hash"] != previous)):
                raise ValueError("wrong chain or discontinuous history")
            previous = block["block_hash"]
            for item in block["transactions"]:
                if item["status"] == "rejected":
                    continue
                if item["status"] != "accepted":
                    raise ValueError("unknown transaction status")
                tx = item["transaction"]
                if tx["type"] == "deploy":
                    continue
                for transition in tx["execution"]["transitions"]:
                    if transition["program"] == "credits.aleo":
                        for output in transition["outputs"]:
                            if output["type"] == "record":
                                yield output["value"]
        time.sleep(0.25)


def received(profile, ciphertext):
    config = (profile / ".env").read_text().splitlines()
    if "NETWORK=testnet" not in config or not ciphertext.startswith("record1"):
        raise ValueError("expected a testnet wallet and record")
    key, = [x.split("=", 1)[1].strip('"') for x in config if x.startswith("PRIVATE_KEY=")]
    fd = os.memfd_create("leo-funding")
    try:
        os.write(fd, key.encode())
        os.lseek(fd, 0, 0)
        result = subprocess.run(
            ["leo", "account", "decrypt", "-n", "testnet", "-f", f"/proc/self/fd/{fd}",
             "-c", ciphertext], capture_output=True, text=True, pass_fds=(fd,), timeout=15)
    finally:
        os.close(fd)
    output = result.stdout + result.stderr
    if result.returncode:
        if "Failed to decrypt the record ciphertext" in output:
            return False
        raise ValueError("Leo decryption unavailable")
    address = (profile / "address").read_text().strip()
    if not re.fullmatch("aleo1[a-z0-9]{58}", address) or address not in output:
        raise ValueError("profile mismatch")
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile", type=Path)
    parser.add_argument("start", type=int)
    args = parser.parse_args()
    start = height(args.start)
    tip = height(request(ALEO + "/block/latest")["header"]["metadata"]["height"])
    if not start <= tip < start + 2000:
        raise ValueError("choose a recent window of at most 2000 blocks")
    total = matches = 0
    for value in credit_records(start, tip):
        total += 1
        matches += received(args.profile, value)
    print(f"Blocks {start} through {tip}. Checked {total} private credit outputs, {matches} matches.")


if __name__ == "__main__":
    main()
