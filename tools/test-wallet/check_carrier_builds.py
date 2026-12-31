"""Verify lab build interfaces before preparing a wallet trial. No network access."""
import argparse
import json
from pathlib import Path


def check_aleo(program):
    expected = [
        "program spore_mailbox.aleo;",
        "record Envelope:",
        "owner as address.private;",
        "pointer as [u8; 106u32].private;",
        "function deliver:",
        "input r0 as address.private;",
        "input r1 as [u8; 106u32].private;",
    ]
    lines = [line.strip() for line in program.splitlines() if line.strip()]
    if lines[:len(expected)] != expected or any(".public" in line for line in lines):
        raise ValueError("unexpected Aleo record or public input/output")
    outputs = [line for line in lines if line.startswith("output ")]
    if len(outputs) != 1 or not outputs[0].endswith(" as Envelope.record;"):
        raise ValueError("unexpected Aleo output")


def check_aztec(artifact):
    deliver, = [f for f in artifact["functions"] if f["name"] == "deliver"]
    if (deliver["custom_attributes"] != ["abi_private"] or deliver["is_unconstrained"] is not False
            or not deliver["verification_key"]):
        raise ValueError("expected a constrained private function with a verification key")
    args = deliver["abi"]["parameters"]
    if [arg["name"] for arg in args] != ["inputs", "recipient", "pointer"] or any(
            arg["visibility"] != "private" for arg in args):
        raise ValueError("unexpected Aztec arguments")
    if args[-1]["type"] != dict(kind="array", length=106,
                                type=dict(kind="integer", sign="unsigned", width=8)):
        raise ValueError("unexpected Aztec pointer")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("program", type=Path)
    parser.add_argument("artifact", type=Path)
    args = parser.parse_args()
    check_aleo(args.program.read_text())
    check_aztec(json.loads(args.artifact.read_text()))
    print("Aleo record and Aztec private function interfaces match the lab format.")
