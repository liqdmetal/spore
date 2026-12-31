"""Local Linux check of a saved Leo test vector. Never signs or broadcasts."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess

VECTOR = bytes([2, 0, *range(1, 65), *([255] * 8), *range(1, 33)])


def decrypt(profile, ciphertext, recipient):
    config = (profile / ".env").read_text().splitlines()
    if "NETWORK=testnet" not in config:
        raise ValueError("expected a disposable testnet profile")
    key, = [line.split("=", 1)[1].strip('"') for line in config if line.startswith("PRIVATE_KEY=")]
    fd = os.memfd_create("leo-test")
    try:
        os.write(fd, key.encode())
        os.lseek(fd, 0, 0)
        result = subprocess.run(
            ["leo", "account", "decrypt", "-n", "testnet", "-f", f"/proc/self/fd/{fd}",
             "-c", ciphertext], pass_fds=(fd,), capture_output=True, text=True, timeout=15)
    finally:
        os.close(fd)
    output = result.stdout + result.stderr
    values = bytes(map(int, re.findall(r"(\d+)u8\.private", output)))
    if recipient:
        address = (profile / "address").read_text().strip()
        if result.returncode or values != VECTOR or not address or address not in output:
            raise ValueError("recipient record mismatch")
    elif not result.returncode or values or "Failed to decrypt the record ciphertext" not in output:
        raise ValueError("expected explicit rejection of unrelated key")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profiles", type=Path)
    parser.add_argument("transaction", type=Path)
    args = parser.parse_args()
    transition, = json.loads(args.transaction.read_text())["execution"]["transitions"]
    if (transition["program"], transition["function"]) != ("spore_mailbox.aleo", "deliver"):
        raise ValueError("unexpected transition")
    record, = transition["outputs"]
    if record["type"] != "record" or not record["value"].startswith("record1"):
        raise ValueError("expected encrypted record")
    for name in ("bob", "observer", "alice"):
        decrypt(args.profiles / name, record["value"], name == "bob")
    print("Bob recovered the exact vector. Observer and sender decryption rejected.")


if __name__ == "__main__":
    main()
