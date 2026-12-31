import base64
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import penumbra_view as view

CHAIN = "spore-penumbra-lab-test"
MEMO = "spore:e2:" + "A" * 142
VISIBLE = {"output": {"visible": {"note": {"address": {
    "decoded": {"address": {"inner": "own"}}}}}}}
HIDDEN = {"output": {"opaque": {}}}
SPEND = {"spend": {"opaque": {}}}


def transaction(actions, height=7, text=MEMO):
    body = {"transactionParameters": {"chainId": CHAIN}, "actionViews": actions,
            "memoView": {"visible": {"plaintext": {"text": text}}}}
    return json.dumps({"txInfo": {"height": str(height), "view": {"bodyView": body},
                                  "id": {"inner": base64.b64encode(bytes(32)).decode()}}})


class ViewTests(unittest.TestCase):
    def test_resume_and_replay(self):
        calls = []

        def fetch(first, last):
            calls.append((first, last))
            yield dict(txid=f"{first:064x}", height=first, memo_text=MEMO)
            if len(calls) == 2:
                raise TimeoutError

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "cache"

            def scan(minimum=1, tip=1500, chain=CHAIN, own="own", start=1):
                return view.indexed(root, chain, own, start, minimum, tip, fetch)

            with self.assertRaises(TimeoutError):
                scan(1000)
            with self.assertRaisesRegex(ValueError, "catching up"):
                scan(1000)
            self.assertEqual([x["height"] for x in scan(1000)], [1025, 1281])
            self.assertEqual([x["height"] for x in scan()], list(range(1, 1501, 256)))
            self.assertEqual(calls, [(1, 256), (257, 512), (257, 512), (513, 768),
                                     (769, 1024), (1025, 1280), (1281, 1500)])
            self.assertEqual((root / "inbox.sqlite").stat().st_mode & 0o777, 0o600)
            for changes in (dict(chain="other"), dict(own="other"), dict(start=2), dict(tip=1499)):
                with self.assertRaises(ValueError):
                    scan(**changes)
            root.chmod(0o755)
            with self.assertRaises(ValueError):
                scan()

    def test_cached_list_rpc(self):
        calls = []

        def rpc(port, method, **args):
            if method == view.APP:
                return json.dumps({"appParameters": {"chainId": CHAIN}})
            if method == view.VIEW + "AddressByIndex":
                return '{"address":{"inner":"own"}}'
            if method == view.VIEW + "Status":
                return '{"fullSyncHeight":"300"}'
            self.assertEqual(method, view.VIEW + "TransactionInfo")
            calls.append(args)
            return transaction([SPEND, VISIBLE], 257)

        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {
            "SPORE_PENUMBRA_CACHE": tmp, "SPORE_LAB_START": "1",
            "SPORE_PENUMBRA_CHAIN": CHAIN, "SPORE_PENUMBRA_VIEW_ADDRESS": "own",
            "SPORE_PENUMBRA_VIEW_PORT": "28682",
        }), patch.object(view, "rpc", rpc):
            for minimum, count in [(258, 0), (257, 1), (1, 1)]:
                request = dict(network="penumbra", action="list", min_height=minimum)
                with patch("sys.stdin", io.StringIO(json.dumps(request))):
                    self.assertEqual(len(view.main()["notes"]), count)
            self.assertEqual(calls, [dict(startHeight="0", endHeight="257"),
                                     dict(startHeight="256", endHeight="301")])

    def test_stream_and_window(self):
        actions = [SPEND, VISIBLE, HIDDEN]
        stream = "\n".join(transaction(actions, h) for h in (6, 7, 8))
        rows = list(view.records(stream, CHAIN, "own", 7, 7))
        self.assertEqual(rows, [dict(height=7, memo_text=MEMO, txid="00" * 32)])
        self.assertFalse(list(view.records(stream, CHAIN, "other", 7, 7)))
        with self.assertRaises(ValueError):
            list(view.records(stream, "wrong", "own", 7, 7))
        with self.assertRaises(ValueError):
            list(view.records(stream + "{", CHAIN, "own", 7, 7))

    def test_ignore_change_and_ambiguous_actions(self):
        sent = transaction([{"spend": {"visible": {}}}, VISIBLE, HIDDEN])
        self.assertEqual(len(list(view.records(sent, CHAIN, "own", 1, 8, True))), 1)
        for item in [sent, transaction([SPEND, VISIBLE, VISIBLE]),
                     transaction([SPEND, VISIBLE, HIDDEN, HIDDEN]),
                     transaction([SPEND, VISIBLE, {"swap": {}}]),
                     transaction([SPEND, HIDDEN]), transaction([VISIBLE]),
                     transaction([SPEND, VISIBLE], text="unrelated")]:
            self.assertFalse(list(view.records(item, CHAIN, "own", 1, 8)))

    def test_ambiguous_submission_does_not_repeat(self):
        def rpc(port, method, **args):
            return json.dumps({"appParameters": {"chainId": CHAIN},
                               "address": {"inner": "own"}, "fullSyncHeight": "7"})

        request = json.dumps(dict(action="post", network="penumbra", comment=MEMO, to="bob"))
        with tempfile.TemporaryDirectory() as root, patch.dict(os.environ, {
            "SPORE_PENUMBRA_LAB": root, "SPORE_PENUMBRA_CHAIN": CHAIN,
            "SPORE_PENUMBRA_VIEW_PORT": "28683", "SPORE_PENUMBRA_VIEW_ADDRESS": "own",
            "SPORE_TEST_RECIPIENT": "bob", "SPORE_TEST_ADDRESS": "alice",
        }), patch.object(view, "rpc", rpc), patch.object(view.subprocess, "check_output",
             return_value=b"own"), patch.object(view.subprocess, "run", side_effect=TimeoutError) as send:
            for error in (TimeoutError, FileExistsError):
                with patch("sys.stdin", io.StringIO(request)), self.assertRaises(error):
                    view.main()
            send.assert_called_once()
            self.assertTrue((Path(root) / "spore-post.attempt").exists())


if __name__ == "__main__":
    unittest.main()
