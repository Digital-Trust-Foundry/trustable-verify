"""Mints key event logs and a credential signed with ECDSA P-384, with keripy
2.1.0.dev3, the first keripy that can.

    uv run --python 3.14 --with keri==2.1.0.dev3 mint-p384.py p384.json p384-issuer.json

`p384.json` holds signed logs. As in `rotations.json`, each one is replayed
through keripy's own Kevery and its verdict is stored beside it: the verifier's
answer is tested against keripy's, not against what we expect keripy to say.
Attachments hold the controller signatures alone, in the groups keripy 2.1 exports
them in: `-V` around `-A` for KERI 1.0 events, `-C` around `-K` for 2.0 ones.

`p384-issuer.json` holds two packages from one issuer, which moved from Ed25519
to P-384 between them. Both carry the log as it stood after the move.

The keys come from a fixed salt, so the events are the same on every run. The
P-384 signatures are not: keripy draws a random nonce for each.
"""
import json, sys
from keri import kering
from keri.app import habbing
from keri.core import coring, eventing, indexing, signing
from keri.core.serdering import SerderKERI
from keri.db import basing
from keri.vc import proving
from keri.vdr import eventing as veventing

V1, V2 = kering.Vrsn_1_0, kering.Vrsn_2_0
SALT = signing.Salter(raw=b"0123456789abcdef")
ED, EC = coring.MtrDex.Ed25519_Seed, coring.MtrDex.ECDSA_384r1_Seed
SHA2, BLAKE3 = coring.MtrDex.SHA2_256, coring.MtrDex.Blake3_256
IDX = indexing.IdrDex
B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
ORDER = int("ffffffffffffffffffffffffffffffffffffffffffffffff"
            "c7634d81f4372ddf581a0db248b0a77aecec196accc52973", 16)


def key(path, code=EC, transferable=True):
    return SALT.signer(path=path, code=code, transferable=transferable, temp=True)


def commit(signer, code=BLAKE3):
    """A next-key commitment: the digest of the key's qb64 text."""
    return coring.Diger(ser=signer.verfer.qb64b, code=code).qb64


def seal(n):
    said = f"EAAAanchor{n:0>34}"
    return [{"i": said, "s": "0", "d": said}]


def b64int(value, length):
    return "".join(B64[(value >> (6 * (length - 1 - i))) & 63] for i in range(length))


class Log:
    """Events in order, each with its signatures as the text a log carries."""

    def __init__(self, version=V2):
        self.version = version
        self.events = []  # (serder, [signature qb64])

    def add(self, serder, *sigs):
        self.events.append((serder, [s if isinstance(s, str) else s.qb64 for s in sigs]))
        return serder

    def stream(self):
        out = ""
        for serder, sigs in self.events:
            body = "".join(sigs)
            if self.version == V1:
                group = f"-A{b64int(len(sigs), 2)}{body}"
                framed = f"-V{b64int(len(group) // 4, 2)}{group}"
            else:
                group = f"-K{b64int(len(body) // 4, 2)}{body}"
                framed = f"-C{b64int(len(group) // 4, 2)}{group}"
            out += serder.raw.decode() + framed
        return out

    def keripy(self, name):
        """Replay through keripy's Kevery; the first event it refuses, or none."""
        with basing.openDB(name=f"mint-{name}", temp=True) as db:
            kvy = eventing.Kevery(db=db, lax=False, local=False)
            for sn, (serder, sigs) in enumerate(self.events):
                try:
                    before = db.kevers.get(serder.pre)
                    before = before.sn if before else -1
                    kvy.processEvent(serder=SerderKERI(raw=serder.raw),
                                     sigers=[indexing.Siger(qb64=s) for s in sigs])
                    after = db.kevers.get(serder.pre)
                    if after is None or after.sn <= before:
                        return f"rejected at event {sn}"
                except Exception as exc:  # keripy refuses by raising
                    return f"rejected at event {sn} ({type(exc).__name__})"
        return "accepted"

    def incept(self, keys, ndigs, isith="1", nsith="1", basic=False):
        icp = eventing.incept(
            keys=[k.verfer.qb64 for k in keys], ndigs=ndigs, isith=isith,
            nsith=nsith, toad=0, wits=[], version=self.version, kind="JSON",
            code=None if basic else BLAKE3,
        )
        return self.add(icp, *[k.sign(icp.raw, index=i) for i, k in enumerate(keys)])

    def rotate(self, prior, sn, keys, ndigs, signers, isith="1", nsith="1"):
        """signers: (signer, index, ondex or "only"), or a function of the event."""
        rot = eventing.rotate(
            pre=prior.pre, keys=[k.verfer.qb64 for k in keys], dig=prior.said, sn=sn,
            isith=isith, ndigs=ndigs, nsith=nsith, toad=0, wits=[],
            version=self.version, kind="JSON",
        )
        sigs = []
        for entry in signers:
            if callable(entry):
                sigs.append(entry(rot.raw))
                continue
            s, i, o = entry
            sigs.append(s.sign(rot.raw, index=i, only=True) if o == "only"
                        else s.sign(rot.raw, index=i, ondex=o))
        return self.add(rot, *sigs)

    def interact(self, prior, sn, *signers):
        ixn = eventing.interact(pre=prior.pre, dig=prior.said, sn=sn, data=seal(sn),
                                version=self.version, kind="JSON")
        return self.add(ixn, *[s(ixn.raw) if callable(s) else s.sign(ixn.raw, index=0)
                               for s in signers])


def as_code(signer, code, index, ondex):
    """The signer's signature under a code keripy would not have picked itself."""
    def sign(raw):
        body = signer.sign(raw, index=0, only=True).qb64[4:]
        width = 3 if code[0] == "3" else 1
        return code + b64int(index, width) + b64int(ondex, width) + body
    return sign


def with_s(signer, high):
    """A signature whose S is in the half of the range asked for. Both S and
    ORDER - S verify; keripy writes whichever the arithmetic gives."""
    def sign(raw):
        siger = signer.sign(raw, index=0)
        s = int.from_bytes(siger.raw[48:], "big")
        if (s > ORDER // 2) != high:
            s = ORDER - s
        return indexing.Siger(raw=siger.raw[:48] + s.to_bytes(48, "big"),
                              code=siger.code, index=0, ondex=0)
    return sign


def altered(signer):
    def sign(raw):
        text = signer.sign(raw, index=0).qb64
        return text[:60] + ("A" if text[60] != "A" else "B") + text[61:]
    return sign


cases = {}


def case(name, expect, log, note):
    cases[name] = {"expect": expect, "note": note, "aid": log.events[0][0].pre,
                   "keripy": log.keripy(name), "kel": log.stream()}


a0, a1 = key("one0", ED), key("one1", ED)
p2, p3, p4 = key("one2"), key("one3"), key("one4")
stranger = key("stranger")


def moved(version=V2, digest=BLAKE3, last=(p2,)):
    """Ed25519 to P-384 in the two rotations it takes: the first is signed by the
    Ed25519 key already committed to, the second by the new P-384 key."""
    log = Log(version)
    icp = log.incept([a0], [commit(a1, digest)])
    one = log.rotate(icp, 1, [a1], [commit(p2, digest)], [(a1, 0, 0)])
    two = log.rotate(one, 2, [p2], [commit(p3, digest)], [(p2, 0, 0)])
    log.interact(two, 3, *last)
    return log


case("moved", "valid", moved(), "Ed25519 to P-384 under one identifier")
case("moved-keri-1.0", "valid", moved(V1), "the same move in KERI 1.0 events")
case("moved-sha2", "valid", moved(digest=SHA2), "the same move with SHA2-256 commitments")
case("low-s", "valid", moved(last=(with_s(p2, False),)), "a signature with S in the lower half")
case("high-s", "valid", moved(last=(with_s(p2, True),)), "a signature with S in the upper half")
case("big-current-only", "valid", moved(last=(as_code(p2, IDX.ECDSA_384r1_Big_Crt_Sig, 0, 0),)),
     "the big current-only form")

log = Log()
icp = log.incept([p2], [commit(p3)])
ixn = log.interact(icp, 1, p2)
rot = log.rotate(ixn, 2, [p3], [commit(p4)], [(p3, 0, 0)])
log.interact(rot, 3, p3)
case("born", "valid", log, "an identifier that starts on P-384")

log = Log()
icp = log.incept([p2], [commit(p3)], basic=True)
log.interact(icp, 1, p2)
case("born-basic", "valid", log, "a basic identifier: the P-384 key itself")

log = Log()
log.incept([key("fixed", transferable=False)], [], nsith="0", basic=True)
case("born-basic-fixed", "valid", log, "a basic identifier that can never change keys")

# The signer stands in slot 1 of the commitments and slot 0 of the new keys.
# keripy writes the big form for that; the short one can say it too.
q2, q3 = key("two2"), key("two3")
for name, signer, note in (
    ("slot-moved", (q2, 0, 1), "a signer that moved slot, in the big form"),
    ("slot-moved-short", as_code(q2, IDX.ECDSA_384r1_Sig, 0, 1), "the same in the short form"),
):
    log = Log()
    icp = log.incept([a0], [commit(a1), commit(q2)])
    rot = log.rotate(icp, 1, [q2, a0], [commit(q3)], [signer])
    log.interact(rot, 2, q2)
    case(name, "valid", log, note)

log = Log()
icp = log.incept([a0], [commit(p2)])
rot = log.rotate(icp, 1, [p2], [commit(p3)], [(p2, 0, "only"), (p2, 0, 0)])
log.interact(rot, 2, p2)
case("signature-order", "valid", log, "a current-only copy first, the revealing copy second")

for name, expect, signers, note in (
    ("mixed-two-of-two", "valid", [(a1, 0, 0), (p2, 1, 1)], "one key of each algorithm, both sign"),
    ("mixed-one-of-two", "invalid", [(p2, 1, 1)], "two committed keys were required, one signed"),
):
    log = Log()
    icp = log.incept([a0, stranger], [commit(a1), commit(p2)], isith="2", nsith="2")
    log.rotate(icp, 1, [a1, p2], [commit(p3)], signers, isith="2" if expect == "valid" else "1")
    case(name, expect, log, note)

log = Log()
icp = log.incept([p2], [commit(p3)])
log.rotate(icp, 1, [stranger], [commit(p4)], [(stranger, 0, 0)])
case("uncommitted", "invalid", log, "a P-384 key nobody committed to")

log = Log()
icp = log.incept([p2], [commit(p3)])
log.rotate(icp, 1, [p3], [commit(p4)], [(p3, 0, "only")])
case("current-only-signature", "invalid", log, "a current-only signature reveals no commitment")

case("altered", "invalid", moved(last=(altered(p2),)), "one character of the signature changed")
case("another-key", "invalid", moved(last=(stranger,)), "signed by a different P-384 key")
case("ed25519-signature", "invalid", moved(last=(a1,)), "an Ed25519 signature under a P-384 key")

log = Log()
icp = log.incept([a0], [commit(a1)])
log.interact(icp, 1, p2)
case("p384-signature", "invalid", log, "a P-384 signature under an Ed25519 key")

case("current-only-names-slot", "invalid", moved(last=(as_code(p2, IDX.ECDSA_384r1_Crt_Sig, 0, 1),)),
     "a current-only signature that names a prior slot")

json.dump(cases, open(sys.argv[1], "w"), indent=1)
for name, c in cases.items():
    print(f"{name:26} expect {c['expect']:8} keripy {c['keripy']}")


# --- one issuer, a credential from before the move and one from after it -----

SCHEMA = "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao"
DT = "2026-12-30T08:00:00.000000+00:00"
STAMP = "2026-12-30T09:00:00.000Z"


def tel(event, serder):
    return {"event_type": event, "said": serder.said, "sn": "0",
            "timestamp": DT, "event": serder.raw.decode()}


with habbing.openHby(name="p384", base="", temp=True, salt=SALT.qb64) as hby:
    hab = hby.makeHab(name="issuer", icount=1, isith="1", ncount=1, nsith="1", toad=0, wits=[])
    vcp = veventing.incept(hab.pre, baks=[], toad=0, nonce="0AA90Ihcwnh7CqbOHMLOmwfz",
                           cnfg=[veventing.TraitDex.NoBackers], version=V1)
    hab.interact(data=[dict(i=vcp.pre, s="0", d=vcp.said)])

    def issue(content):
        cred = proving.credential(
            schema=SCHEMA, issuer=hab.pre, status=vcp.pre,
            data={"dt": DT, "content_hash": f"sha256:{content}",
                  "signature_policy": {"threshold": 1, "required_roles": [], "candidates": []}},
            version=V1,
        )
        iss = veventing.issue(vcdig=cred.said, regk=vcp.pre, dt=DT, version=V1)
        hab.interact(data=[dict(i=cred.said, s="0", d=iss.said)])
        return cred, iss

    before = issue("ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb")
    hab.rotate(ncode=EC)  # signed by the committed Ed25519 key, commits to P-384
    hab.rotate(ncode=EC)  # signed by the P-384 key
    after = issue("3e23e8160039594a33894f6564e1b1348bbd7a0088d42c4acb73eeaed59c009d")
    assert hab.kever.verfers[0].code == coring.MtrDex.ECDSA_384r1

    kel = bytes(hab.replay()).decode()
    packages = {
        name: {
            "schema_version": 1, "trustable_said": cred.said, "acdc_said": cred.said,
            "issuer_aid": hab.pre, "registry_id": vcp.pre,
            "cesr": cred.raw.decode(), "acdc": json.loads(cred.raw.decode()),
            "integrity": {"said_checkable": True}, "kel": kel, "packaged_at": STAMP,
            "tel": {"said": cred.said, "status": "issued", "tel_event_count": 1,
                    "tel_events": [tel("iss", iss)]},
            "registry_tel": {"tel_events": [tel("vcp", vcp)]},
            "credential_status": {"status": "issued", "said": cred.said, "as_of": STAMP},
        }
        for name, (cred, iss) in (("before", before), ("after", after))
    }
    json.dump(packages, open(sys.argv[2], "w"), indent=1)
    print("issuer", hab.pre, "events", hab.kever.sn + 1, "| before", before[0].said, "| after", after[0].said)
