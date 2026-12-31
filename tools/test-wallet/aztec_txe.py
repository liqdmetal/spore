"""Run local Aztec event tests in a disposable workspace, never deploy to a node."""
from pathlib import Path
import shutil
import subprocess
import tempfile


def main():
    source = Path(__file__).resolve().parent
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for name in ("aztec_mailbox", "aztec_test", "aztec_wire"):
            shutil.copytree(source / name / "src", root / name / "src")
            shutil.copyfile(source / name / "Nargo.toml", root / name / "Nargo.toml")
        (root / "Nargo.toml").write_text(
            '[workspace]\nmembers = ["aztec_mailbox", "aztec_test", "aztec_wire"]\n')
        subprocess.run(["aztec", "test"], cwd=root, check=True)


if __name__ == "__main__":
    main()
