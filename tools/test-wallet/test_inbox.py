import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


class TestInbox(unittest.TestCase):
    def test_list_only(self):
        with tempfile.TemporaryDirectory() as root:
            exe = shutil.copy(Path(__file__).with_name("inbox.py"), root)
            for network in ("namada", "zano"):
                with self.subTest(network=network):
                    def run(data, *args):
                        return subprocess.run(
                            [sys.executable, exe, *args], capture_output=True,
                            env=dict(os.environ, SPORE_TEST_NETWORK=network),
                            input=json.dumps(data).encode(), timeout=5)

                    query = dict(network=network, action="list")
                    self.assertNotEqual(run(query).returncode, 0)
                    rows = [dict(height=42)]
                    page = dict(network=network)
                    if network == "zano":
                        page["history"] = dict(transfers=rows)
                    else:
                        page["notes"] = rows
                    self.assertEqual(run(page, "--import", network).returncode, 0)
                    for bad in [dict(page, network="other"), dict(page, extra=True),
                                dict(page, extra="x" * (1 << 20))]:
                        self.assertNotEqual(run(bad, "--import", network).returncode, 0)
                    rows[0]["height"] = 0
                    self.assertNotEqual(run(page, "--import", network).returncode, 0)
                    rows[0]["height"] = 42
                    for action in ("status", "post"):
                        self.assertNotEqual(run(dict(query, action=action)).returncode, 0)
                    self.assertEqual(json.loads(run(query).stdout), page)


if __name__ == "__main__":
    unittest.main()
