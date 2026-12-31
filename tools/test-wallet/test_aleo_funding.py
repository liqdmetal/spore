import unittest
from unittest.mock import patch

import aleo_funding as scan


def block(number, previous):
    tx = {"execution": {"transitions": [
        {"program": "other.aleo", "outputs": [{"type": "record", "value": "ignore"}]},
        {"program": "credits.aleo", "outputs": [
            {"type": "public"}, {"type": "record", "value": str(number)}]},
    ]}, "type": "execute"}
    return {"header": {"metadata": {"height": number, "network": 1}},
            "previous_hash": str(previous), "block_hash": str(number),
            "transactions": [{"status": s, "transaction": tx} for s in ("accepted", "rejected")]}


class ScanTests(unittest.TestCase):
    @patch("aleo_funding.time.sleep")
    def test_page_and_singleton(self, _sleep):
        first = [block(i, i - 1) for i in range(1, 21)]
        with patch.object(scan, "request", side_effect=[first, block(21, 20)]):
            self.assertEqual(list(scan.credit_records(1, 21)), list(map(str, range(1, 22))))
        with patch.object(scan, "request", side_effect=[first, block(21, 19)]):
            with self.assertRaises(ValueError):
                list(scan.credit_records(1, 21))

    def test_bad_range(self):
        one = block(1, 0)
        for bad in [[one], [one, one], [one, block(2, 0)]]:
            with patch.object(scan, "request", return_value=bad), self.assertRaises(ValueError):
                list(scan.credit_records(1, 2))
        one["header"]["metadata"]["network"] = 0
        with patch.object(scan, "request", return_value=one), self.assertRaises(ValueError):
            list(scan.credit_records(1, 1))


if __name__ == "__main__":
    unittest.main()
