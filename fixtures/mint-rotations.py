"""Mints key event logs with rotations, with keripy 2.0.0-dev3, from a fixed salt.

    python mint-rotations.py rotations.json

Each case is a signed KERI 2.0 log, the shape the platform's KERIA writes, and
each is also replayed through keripy's own Kevery, whose verdict is stored
beside it. The verifier's answer is tested against keripy's, not against what
we expect keripy to say.

Valid cases cover every rotation a wallet makes: one device, a paired device
(a key nobody committed to joins the set, then that device rotates from the
second commitment slot), a signature listed after a current-only copy of it, a
recovery (the recovery key reveals slot 1, then the
new device takes over from slot 0), and a two-of-two commitment. Between them
they use all three next-key digest codes: SHA2-256 (`I`, what our wallets
write), BLAKE3-256 (`E`) and SHA3-256 (`H`).

Invalid cases are rotations nobody committed to, events after an identifier
committed to no next keys, and logs that do not start where their identifier
was made. The last three are written by hand, because
keripy will not build an event that breaks its own rules — which is the point.
"""
import json, sys
from keri.core import coring, eventing, signing
from keri.core.serdering import SerderKERI
from keri.db import basing

V2 = coring.Vrsn_2_0
SALT = signing.Salter(raw=b"0123456789abcdef")
SHA2, BLAKE3, SHA3 = coring.MtrDex.SHA2_256, coring.MtrDex.Blake3_256, coring.MtrDex.SHA3_256
B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


def key(path):
    return SALT.signer(path=path, temp=True)


def commit(signer, code):
    """A next-key commitment: the digest of the key's qb64 text."""
    return coring.Diger(ser=signer.verfer.qb64b, code=code).qb64


def seal(n):
    said = f"EAAAanchor{n:0>34}"
    return [{"i": said, "s": "0", "d": said}]


class Log:
    """Events in order, each with its controller signatures."""

    def __init__(self):
        self.events = []  # (serder or None, raw str, [sigers])

    def add(self, serder, *sigers):
        self.events.append((serder, serder.raw.decode(), list(sigers)))
        return serder

    def add_raw(self, raw, *sigers):
        self.events.append((None, raw, list(sigers)))

    def stream(self):
        out = ""
        for _, raw, sigers in self.events:
            out += raw + "-A" + B64[len(sigers) // 64] + B64[len(sigers) % 64]
            out += "".join(s.qb64 for s in sigers)
        return out

    def keripy(self, name):
        """Replay through keripy's Kevery; the first event it refuses, or none."""
        with basing.openDB(name=f"mint-{name}", temp=True) as db:
            kvy = eventing.Kevery(db=db, lax=False, local=False)
            for sn, (serder, raw, sigers) in enumerate(self.events):
                try:
                    if serder is None:
                        serder = SerderKERI(raw=raw.encode())
                    before = db.kevers.get(serder.pre)
                    before = before.sn if before else -1
                    kvy.processEvent(serder=serder, sigers=sigers)
                    after = db.kevers.get(serder.pre)
                    if after is None or after.sn <= before:
                        return f"rejected at event {sn}"
                except Exception as exc:  # keripy refuses by raising
                    return f"rejected at event {sn} ({type(exc).__name__})"
        return "accepted"


def incept(log, keys, ndigs, isith="1", nsith="1"):
    icp = eventing.incept(
        keys=[k.verfer.qb64 for k in keys], ndigs=ndigs, isith=isith,
        nsith=nsith, toad=0, wits=[], version=V2, code=BLAKE3,
    )
    return log.add(icp, *[k.sign(icp.raw, index=i) for i, k in enumerate(keys)])


def rotate(log, prior, sn, keys, ndigs, signers, isith="1", nsith="1"):
    """signers: (signer, index into the new keys, ondex or "only")."""
    rot = eventing.rotate(
        pre=prior.pre, keys=keys, dig=prior.said, sn=sn, isith=isith,
        ndigs=ndigs, nsith=nsith, toad=0, wits=[], version=V2,
    )
    sigers = [
        s.sign(rot.raw, index=i, only=True) if o == "only"
        else s.sign(rot.raw, index=i, ondex=o)
        for s, i, o in signers
    ]
    return log.add(rot, *sigers)


def interact(log, prior, sn, signer, index=0):
    ixn = eventing.interact(pre=prior.pre, dig=prior.said, sn=sn, data=seal(sn), version=V2)
    return log.add(ixn, signer.sign(ixn.raw, index=index))


def b64int(value, length):
    return "".join(B64[(value >> (6 * (length - 1 - i))) & 63] for i in range(length))


def handmade(fields, signer):
    """A KERI 2.0 event built by hand: correct size and SAID, any content."""
    fields = dict(fields, d="#" * 44)
    raw = json.dumps(fields, separators=(",", ":"))
    raw = raw.replace(fields["v"], fields["v"][:-5] + b64int(len(raw.encode()), 4) + ".", 1)
    said = coring.Diger(ser=raw.encode(), code=BLAKE3).qb64
    raw = raw.replace("#" * 44, said, 1)
    return raw, signer.sign(raw.encode(), index=0)


cases = {}


def case(name, expect, log, note):
    cases[name] = {
        "expect": expect,
        "note": note,
        "aid": json.loads(log.events[0][1])["i"],
        "keripy": log.keripy(name),
        "kel": log.stream(),
    }


# One device: the committed next key signs its own rotation (SHA2-256).
a0, a1, a2 = key("one0"), key("one1"), key("one2")
log = Log()
icp = incept(log, [a0], [commit(a1, SHA2)])
rot = rotate(log, icp, 1, [a1.verfer.qb64], [commit(a2, SHA2)], [(a1, 0, 0)])
interact(log, rot, 2, a1)
case("one-device", "valid", log, "the committed next key signs the rotation")
one_device = log

# The same rotation with a current-only copy of the signature placed first:
# the dual-index copy after it still reveals the commitment.
log = Log()
icp = incept(log, [a0], [commit(a1, SHA2)])
rot = rotate(log, icp, 1, [a1.verfer.qb64], [commit(a2, SHA2)], [(a1, 0, "only"), (a1, 0, 0)])
interact(log, rot, 2, a1)
case("signature-order", "valid", log, "a current-only copy first, the revealing copy second")

# A paired device (BLAKE3-256): the owner's committed key admits a joiner's key
# that nobody committed to, then the joiner rotates from the second slot.
o0, o1, o2 = key("own0"), key("own1"), key("own2")
j0, j1, j2 = key("join0"), key("join1"), key("join2")
log = Log()
icp = incept(log, [o0], [commit(o1, BLAKE3)])
pair = rotate(log, icp, 1, [o1.verfer.qb64, j0.verfer.qb64],
              [commit(o2, BLAKE3), commit(j1, BLAKE3)], [(o1, 0, 0)])
ixn = interact(log, pair, 2, j0, index=1)
again = rotate(log, ixn, 3, [j1.verfer.qb64, o1.verfer.qb64],
               [commit(j2, BLAKE3), commit(o2, BLAKE3)], [(j1, 0, 1)])
interact(log, again, 4, o1, index=1)
case("paired", "valid", log, "a new key joins; the joiner later rotates from slot 1")

# Recovery (SHA3-256): the recovery key committed beside the wallet's reveals
# slot 1, then the new device's key takes over from slot 0.
w0, w1, r1, n1, r2, n2, r3 = (key(p) for p in ("w0", "w1", "r1", "n1", "r2", "n2", "r3"))
log = Log()
icp = incept(log, [w0], [commit(w1, SHA3), commit(r1, SHA3)])
take = rotate(log, icp, 1, [r1.verfer.qb64], [commit(n1, SHA3), commit(r2, SHA3)], [(r1, 0, 1)])
back = rotate(log, take, 2, [n1.verfer.qb64], [commit(n2, SHA3), commit(r3, SHA3)], [(n1, 0, 0)])
interact(log, back, 3, n1)
case("recovery", "valid", log, "the recovery key reveals slot 1, then the new device slot 0")

# Two of two: both committed keys must sign (SHA2-256).
x0, y0, x1, y1, x2, y2 = (key(p) for p in ("x0", "y0", "x1", "y1", "x2", "y2"))
log = Log()
icp = incept(log, [x0, y0], [commit(x1, SHA2), commit(y1, SHA2)], isith="2", nsith="2")
rot = rotate(log, icp, 1, [x1.verfer.qb64, y1.verfer.qb64], [commit(x2, SHA2), commit(y2, SHA2)],
             [(x1, 0, 0), (y1, 1, 1)], isith="2", nsith="2")
log.add(*(lambda e: (e, x1.sign(e.raw, index=0), y1.sign(e.raw, index=1)))(
    eventing.interact(pre=rot.pre, dig=rot.said, sn=2, data=seal(2), version=V2)))
case("two-of-two", "valid", log, "two committed keys, both sign")

# One of two: the same commitment, one committed key signs. The new set asks
# for one signature, so only the prior next threshold can refuse it.
log = Log()
icp = incept(log, [x0, y0], [commit(x1, SHA2), commit(y1, SHA2)], isith="2", nsith="2")
rot = rotate(log, icp, 1, [x1.verfer.qb64, y1.verfer.qb64], [commit(x2, SHA2), commit(y2, SHA2)],
             [(x1, 0, 0)], isith="1", nsith="1")
interact(log, rot, 2, x1)
case("one-of-two", "invalid", log, "two committed keys were required, one signed")

# A rotation to a key nobody committed to, signed by that key.
f0 = key("forged0")
log = Log()
icp = incept(log, [a0], [commit(a1, SHA2)])
rot = rotate(log, icp, 1, [f0.verfer.qb64], [], [(f0, 0, 0)], nsith="0")
interact(log, rot, 2, f0)
case("uncommitted", "invalid", log, "the new key was never committed")

# The key in force rotates to itself: it signs, but was not the committed one.
log = Log()
icp = incept(log, [a0], [commit(a1, SHA2)])
rot = rotate(log, icp, 1, [a0.verfer.qb64], [commit(a2, SHA2)], [(a0, 0, 0)])
interact(log, rot, 2, a0)
case("current-key", "invalid", log, "the current key is not the committed next key")

# The committed key signs, but in the current-only form, which reveals no slot.
log = Log()
icp = incept(log, [a0], [commit(a1, SHA2)])
rot = rotate(log, icp, 1, [a1.verfer.qb64], [commit(a2, SHA2)], [(a1, 0, "only")])
interact(log, rot, 2, a1)
case("current-only-signature", "invalid", log, "a current-only signature reveals no commitment")

# Abandoned: a rotation that commits to no next keys ends the identifier, so
# the interaction after it must be refused.
log = Log()
icp = incept(log, [a0], [commit(a1, SHA2)])
rot = rotate(log, icp, 1, [a1.verfer.qb64], [], [(a1, 0, 0)], nsith="0")
interact(log, rot, 2, a1)
case("abandoned", "invalid", log, "nothing may follow a rotation that commits to no next keys")

# Non-transferable from its inception: no next keys, then an interaction.
log = Log()
icp = incept(log, [a0], [], nsith="0")
interact(log, icp, 1, a0)
case("non-transferable", "invalid", log, "nothing may follow an inception that commits to no next keys")

# By hand: an inception announcing another identifier.
victim = json.loads(one_device.events[0][1])
log = Log()
raw, sig = handmade(dict(victim, k=[f0.verfer.qb64], n=[]), f0)
log.add_raw(raw, sig)
case("borrowed-inception", "invalid", log, "the inception does not derive the identifier it names")

# By hand: a second inception later in a real log, chained to the event before.
log = Log()
for serder, raw, sigers in one_device.events:
    log.add_raw(raw, *sigers)
last = json.loads(one_device.events[-1][1])
fields = {k: v for k, v in victim.items() if k not in ("k", "n")}
fields = {"v": victim["v"], "t": "icp", "d": "", "i": victim["i"], "s": "3", "p": last["d"],
          "kt": "1", "k": [f0.verfer.qb64], "nt": "0", "n": [], "bt": "0", "b": [], "c": [], "a": []}
raw, sig = handmade(fields, f0)
log.add_raw(raw, sig)
case("second-inception", "invalid", log, "keys reset by a second inception")

# By hand: a log that opens with a rotation instead of an inception.
log = Log()
fields = {"v": victim["v"], "t": "rot", "d": "", "i": victim["i"], "s": "0", "p": victim["d"],
          "kt": "1", "k": [f0.verfer.qb64], "nt": "0", "n": [], "bt": "0", "br": [], "ba": [], "c": [], "a": []}
raw, sig = handmade(fields, f0)
log.add_raw(raw, sig)
case("rotation-first", "invalid", log, "a log must open with its inception")

json.dump(cases, open(sys.argv[1], "w"), indent=1)
for name, c in cases.items():
    print(f"{name:24} expect {c['expect']:8} keripy {c['keripy']}")
