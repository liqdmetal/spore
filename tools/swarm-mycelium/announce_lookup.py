# Used by tools/swarm-mycelium/wire.sh; see there.
"""Mycelium side of the wiring run: sign holder records for the given endpoints,
announce each across a diverse fabric, take one backend down, look the topic up,
and export what lookup returns for spore fetch -holder-records."""
import json, sys
from relay_substrate.adapters.memory import MemoryAdapter
from relay_substrate.fabric import SubstrateFabric
from relay_substrate.model import Capability
from relay_substrate.security import generate_keypair
from relay_substrate import spore_swarm as ss

topic, out_path, endpoints = sys.argv[1], sys.argv[2], sys.argv[3:]
fabric = SubstrateFabric([MemoryAdapter(n, Capability.DISCOVERY, f"operator-{n}") for n in ("nostr-a", "iroh-b", "waku-c")])
backends = ["nostr-a", "iroh-b", "waku-c"]
for i, ep in enumerate(endpoints):
    priv, _ = generate_keypair()
    rec = ss.make_record(topic=topic, endpoint=ep, operator_id=f"holder-op-{i}", asn=f"AS6450{i}", private_key_b64=priv)
    receipts = ss.announce(fabric, rec, backends, minimum_successes=2)
    print(f"announced {ep} on {len(receipts)} backends across {len({r.operator_domain for r in receipts})} operators")
fabric.adapter("nostr-a").up = False
print("backend nostr-a taken down")
found = ss.lookup(fabric, topic, backends)
print(f"lookup found {len(found)} verified record(s)")
json.dump(ss.export(found), open(out_path, "w"))
