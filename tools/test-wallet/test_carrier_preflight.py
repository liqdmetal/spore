import io
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

import carrier_preflight as check


def missing():
    return HTTPError(check.ALEO, 404, "missing", {}, io.BytesIO(b'{"message":"Program not found"}'))


class PreflightTests(unittest.TestCase):
    def test_aleo_network_and_name(self):
        for network in (0, True, 1):
            block = {"header": {"metadata": {"network": network, "height": 123}}}
            with patch.object(check, "request", side_effect=[block, "already deployed"]) as call:
                with self.assertRaises(ValueError):
                    check.aleo()
                self.assertEqual(call.call_count, 2 if type(network) is int and network == 1 else 1)

    def test_aleo_balance(self):
        block = {"header": {"metadata": {"network": 1, "height": 123}}}
        for amount, expected in [(None, 0), ("1234u64", 1234)]:
            with patch.object(check, "request", side_effect=[block, missing(), amount]):
                self.assertEqual(check.aleo("aleo1" + "a"*58)["public_microcredits"], expected)
        with patch.object(check, "request", side_effect=[block, missing()]) as call:
            with self.assertRaises(ValueError):
                check.aleo("not-an-address")
            self.assertEqual(call.call_count, 2)

    def test_aztec_network_pins(self):
        info = dict(nodeVersion="6.2.0", l1ChainId=11155111, rollupVersion=679261766,
                    l1ContractAddresses=dict(rollupAddress=check.ROLLUP))
        with patch.object(check, "request", side_effect=[info, 42]):
            self.assertEqual(check.aztec()["height"], 42)
        for change in [dict(l1ChainId=1), dict(nodeVersion="other"), dict(rollupVersion=1),
                       dict(l1ContractAddresses=dict(rollupAddress="other"))]:
            with patch.object(check, "request", return_value={**info, **change}) as call:
                with self.assertRaises(ValueError):
                    check.aztec()
                call.assert_called_once()


if __name__ == "__main__":
    unittest.main()
