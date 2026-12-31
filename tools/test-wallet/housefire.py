"""Read-only Housefire RPC liveness check. No wallet or transaction calls."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from http.client import HTTPSConnection, HTTPException
import json
import re
import socket
import ssl
import time
from urllib.parse import urlsplit

CHAIN = "housefire-alpaca.cc0d3e0c033be"


def status(url):
    p = urlsplit(url)
    if (p.scheme != "https" or not p.hostname or p.username is not None or
            p.query or p.fragment or p.password is not None):
        raise ValueError("use a public HTTPS base URL without credentials")
    conn = HTTPSConnection(p.hostname, p.port, timeout=7)
    try:
        conn.request("GET", p.path.rstrip("/") + "/status", headers={"Cache-Control": "no-cache"})
        response = conn.getresponse()
        if response.status != 200:
            return f"HTTP {response.status}"
        raw = response.read(65537)
        if len(raw) > 65536:
            return "oversized response"
        return json.loads(raw)["result"]
    finally:
        conn.close()


def sample(data, now):
    if data["node_info"]["network"] != CHAIN:
        return "wrong chain"
    sync = data["sync_info"]
    if sync["catching_up"] is not False:
        return "syncing"
    stamp = datetime.fromisoformat(sync["latest_block_time"].replace("Z", "+00:00"))
    if not -30 <= (now - stamp).total_seconds() <= 180:
        return "stale or future block"
    height = int(sync["latest_block_height"])
    digest = sync["latest_block_hash"]
    if height < 1 or not re.fullmatch("[0-9a-fA-F]{64}", digest):
        return "invalid block"
    return height, stamp, digest.lower()


def check(url):
    try:
        for i in range(2):
            data = status(url)
            if isinstance(data, str):
                return data
            block = sample(data, datetime.now(timezone.utc))
            if isinstance(block, str):
                return block
            if i == 0:
                first = block
                time.sleep(30)
        if block[0] <= first[0] or block[1] <= first[1] or block[2] == first[2]:
            return "no progress observed"
        return f"advancing {first[0]} -> {block[0]}"
    except socket.gaierror:
        return "DNS failure"
    except ssl.SSLError:
        return "TLS failure"
    except ConnectionRefusedError:
        return "connection refused"
    except TimeoutError:
        return "timeout"
    except (OSError, HTTPException, ValueError, TypeError, KeyError, AttributeError, OverflowError):
        return "invalid response or endpoint"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("urls", nargs="+", help="public Housefire HTTPS RPC base URLs")
    urls = list(dict.fromkeys(x.rstrip("/") for x in parser.parse_args().urls))
    with ThreadPoolExecutor(max_workers=5) as pool:
        results = list(pool.map(check, urls))
    for i, result in enumerate(results, 1):
        print(f"RPC {i}: {result}")
    return 0 if any(r.startswith("advancing ") for r in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
