"""Mints one key event log in both attachment framings, from a fixed salt.

    uv run --python 3.13 --with keri==2.0.0-dev3 mint-framings.py framings.json
    uv run --python 3.14 --with keri==2.1.0.dev3 mint-framings.py framings.json

keripy 2.0 exports a log with its signatures in a CESR 1.0 attachment group
(`-V`, signatures counted one by one under `-A`). keripy 2.1 exports the same
log in a CESR 2.0 group (`-C`, every count in quadlets, signatures under `-K`).
The events and signatures are the same bytes; only the wrapping moves.

Each run stores one side, under the framing it wrote, so running it with both
versions produces the pair. The log is replayed into keripy's own database and
read back with `clonePreIter`, which is the call a KERI agent exports through.

It holds what a real log holds: two witnesses and their receipts, anchored
seals, and a paired device whose rotation is signed in the longer big-index
form, once alone and once beside a second signature.
"""
import json, os, sys
from keri.app import habbing  # noqa: F401  (2.1 has to load this package first)
from keri.core import coring, eventing, signing
from keri.db import basing

STAMP = "2026-12-24T00:00:00.000000+00:00"
for module in [m for n, m in sys.modules.items() if n.startswith("keri")]:
    if hasattr(module, "nowIso8601"):  # some modules import the name itself
        module.nowIso8601 = lambda: STAMP

V2 = coring.Vrsn_2_0
JSON = "JSON"  # 2.1 writes CESR-native events unless told otherwise
SALT = signing.Salter(raw=b"0123456789abcdef")


def key(path, transferable=True):
    return SALT.signer(path=path, transferable=transferable, temp=True)


def commit(signer):
    """A next-key commitment, the way our wallets write it: SHA2-256."""
    return coring.Diger(ser=signer.verfer.qb64b, code=coring.MtrDex.SHA2_256).qb64


def seal(n):
    said = f"EAAAanchor{n:0>34}"
    return [{"i": said, "s": "0", "d": said}]


witnesses = [key(f"wit{n}", transferable=False) for n in range(2)]
o0, o1, o2 = key("own0"), key("own1"), key("own2")
j0, j1, j2 = key("join0"), key("join1"), key("join2")

events = []


def add(serder, *sigers):
    wigers = [w.sign(serder.raw, index=i) for i, w in enumerate(witnesses)]
    events.append((serder, list(sigers), wigers))
    return serder


icp = eventing.incept(
    keys=[o0.verfer.qb64], ndigs=[commit(o1)], isith="1", nsith="1", toad=2,
    wits=[w.verfer.qb64 for w in witnesses], version=V2, kind=JSON,
    code=coring.MtrDex.Blake3_256,
)
add(icp, o0.sign(icp.raw, index=0))
ixn = eventing.interact(pre=icp.pre, dig=icp.said, sn=1, data=seal(1), version=V2, kind=JSON)
add(ixn, o0.sign(ixn.raw, index=0))


def rotate(prior, sn, keys, ndigs, *signers):
    rot = eventing.rotate(
        pre=icp.pre, keys=[k.verfer.qb64 for k in keys], dig=prior.said, sn=sn,
        isith="1", ndigs=ndigs, nsith="1", toad=2,
        wits=[w.verfer.qb64 for w in witnesses], version=V2, kind=JSON,
    )
    return add(rot, *[s.sign(rot.raw, index=i, ondex=o) for s, i, o in signers])


# The owner's committed key admits a joiner nobody committed to. The joiner
# then rotates from the second slot, which only the big-index form can say.
pair = rotate(ixn, 2, [o1, j0], [commit(o2), commit(j1)], (o1, 0, 0))
again = rotate(pair, 3, [j1, o2], [commit(j2), commit(o0)], (j1, 0, 1), (o2, 1, 0))
last = eventing.interact(pre=icp.pre, dig=again.said, sn=4, data=seal(4), version=V2, kind=JSON)
add(last, o2.sign(last.raw, index=1))

with basing.openDB(name="mint-framings", temp=True) as db:
    kvy = eventing.Kevery(db=db, lax=False, local=False)
    for serder, sigers, wigers in events:
        kvy.processEvent(serder=serder, sigers=sigers, wigers=wigers)
        assert db.kevers[icp.pre].sn == serder.sn, f"refused at {serder.sn}"
    kel = "".join(bytes(m).decode() for m in db.clonePreIter(pre=icp.pre))

framing = {"-V": "cesr-1.0", "-C": "cesr-2.0"}[kel[icp.size:icp.size + 2]]
path = sys.argv[1]
out = json.load(open(path)) if os.path.exists(path) else {}
out["aid"] = icp.pre
out[framing] = kel
json.dump({k: out[k] for k in sorted(out)}, open(path, "w"), indent=1)
print(framing, icp.pre, "| events", len(events), "| bytes", len(kel))
