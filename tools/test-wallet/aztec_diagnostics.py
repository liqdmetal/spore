"""Compare a forced Aztec mailbox build to an independent one-field event."""
import argparse
from collections import Counter
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent
CONTROL = """use aztec::macros::aztec;

#[aztec]
pub contract EventControl {
    use aztec::{
        macros::{events::event, functions::external},
        messages::delivery::MessageDelivery,
        protocol::address::AztecAddress,
    };

    #[event]
    struct Envelope {
        pointer: Field,
    }

    #[external("private")]
    fn deliver(recipient: AztecAddress, pointer: Field) {
        let message = self.emit(Envelope { pointer });
        message.deliver_to(recipient, MessageDelivery::onchain_constrained());
    }
}
"""


def build(folder):
    result = subprocess.run(
        ["aztec-nargo", "compile", "--force", "--deny-warnings"],
        cwd=folder, env={**os.environ, "NO_COLOR": "1"},
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=240)
    text = re.sub(r"\x1b\[[0-9;]*m", "", result.stdout)
    locations = Counter(re.findall(
        r"(?m)^bug: Brillig function call isn't properly covered by a manual constraint\s*"
        r"[^\n]*/aztec/src/([^\s]+\.nr:\d+:\d+)", text))
    print(folder.name, "exit", result.returncode, "Brillig diagnostics", sum(locations.values()))
    for path, count in sorted(locations.items()):
        print(count, path)
    if result.returncode and (not locations or
                              f"Aborting due to {sum(locations.values())} previous errors" not in text):
        raise RuntimeError("Unexpected compiler failure. Inspect a forced build locally.")
    return result.returncode, locations


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--export-control", type=Path,
                        help="Save the standalone reproducer to a new directory before compiling")
    args = parser.parse_args()
    print(subprocess.check_output(["aztec-nargo", "--version"], text=True).strip())
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        for name in ("aztec_mailbox", "aztec_wire"):
            dest = base / name
            shutil.copytree(ROOT / name / "src", dest / "src")
            shutil.copyfile(ROOT / name / "Nargo.toml", dest / "Nargo.toml")
        control = base / "control"
        (control / "src").mkdir(parents=True)
        dependency, = [line for line in (base / "aztec_mailbox/Nargo.toml").read_text().splitlines()
                       if line.startswith("aztec = ")]
        (control / "Nargo.toml").write_text(
            '[package]\nname = "control"\ntype = "contract"\n\n[dependencies]\n' + dependency + "\n")
        (control / "src/main.nr").write_text(CONTROL)
        if args.export_control:
            shutil.copytree(control, args.export_control)
        code, mailbox = build(base / "aztec_mailbox")
        other, reference = build(control)
        if mailbox and mailbox == reference:
            print("The one-field control reproduces all reported locations and counts.")
        if code or other or mailbox or reference:
            raise SystemExit("Strict compilation failed. Keep deployment blocked.")


if __name__ == "__main__":
    main()
