import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import housefire


def reply(height, seconds=0, chain=housefire.CHAIN, syncing=False):
    stamp = datetime.now(timezone.utc) - timedelta(seconds=seconds)
    return {"node_info": {"network": chain}, "sync_info": {
        "latest_block_height": str(height), "latest_block_hash": f"{height:064x}",
        "latest_block_time": stamp.isoformat(), "catching_up": syncing}}


class TestHousefire(unittest.TestCase):
    def check(self, *responses):
        with patch.object(housefire, "status", side_effect=responses), patch("time.sleep"):
            return housefire.check("https://example.invalid")

    def test_advancing(self):
        self.assertEqual(self.check(reply(4, 15), reply(5)), "advancing 4 -> 5")

    def test_fail_closed(self):
        for responses in [(reply(4), reply(4)), (reply(4), reply(5, 10)),
                          (reply(4), reply(5, chain="other")), (reply(4, 181),),
                          (reply(4, -60),), (reply(4, syncing=True),), ({},),
                          ("HTTP 403",), (housefire.ssl.SSLError(),)]:
            with self.subTest(responses=responses):
                self.assertFalse(self.check(*responses).startswith("advancing "))

    def test_private_inputs(self):
        for url in ["http://host", "https://user:password@host", "https://host/?key=abc"]:
            with self.assertRaises(ValueError):
                housefire.status(url)


if __name__ == "__main__":
    unittest.main()
