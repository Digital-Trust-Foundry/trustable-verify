# Fixtures

Real packages, minted with keripy against a throwaway identifier that exists
nowhere but this directory. No tenant, no customer, no document — the credential
attests a hash of the letter `a`.

They are checked in deliberately. A verifier whose tests build their own inputs
proves only that it agrees with itself; these are the bytes the system actually
produces, frozen at package schema version 1, and a change that breaks them is a
compatibility break for anyone who archived a package.

- `issued.json` — a sealed credential, its registry inception and issuance both
  anchored in the issuer's signed key event log.
- `revoked.json` — the same credential after a revocation, likewise anchored.

- `multisig.json` — a credential naming a threshold of three, which cannot reach
  a verified verdict because a package carries no approval credentials.
- `legacy-no-policy.json` — a credential from before the signature policy was
  bound into the envelope. Not editable into existence: removing the field from
  a package breaks its identifier, which is what binding it was for.

- `approved.json` — a credential requiring two named signers, carrying both
  approval credentials with the evidence that proves them: each signer's own key
  event log and the registry history anchoring their approval's issuance. This
  is the case the product is built around, and it verifies.
- `approvals-rejected.json` — the same credential, with two approvals that must
  not count. Both are genuine, correctly signed credentials; one approves a
  different Trustable, and the other's issuance is sealed into nobody's key log.

- `keri-2.0-kel.json` — a key event log framed the KERI 2.0 way, which is what
  the platform's KERIA actually emits: `{"v":"KERICAACAAJSON<size>."`, with the
  size in base64 and the string closed by `.` rather than `_`. Every other
  fixture here is 1.0, and while they were the only ones a stream carrying 2.0
  events parsed as empty — the verifier reported that the issuer had no key
  state rather than that it could not read one. An inception and three
  interactions, each anchoring a seal, which is the shape a registry inception
  and a credential issuance leave behind.

- `acdc-2.0-approval.json` — one approval minted twice, once framed 2.0 the way
  a wallet-signed credential is and once 1.0 the way a server-issued one is,
  both carrying the `e.genesis` edge that says what they approve. The pair is
  the point: a reader that handles only one of them looks correct against
  whichever it was written for.

- `framings.json` — one witnessed key event log, exported twice: by keripy
  2.0.0-dev3, which wraps signatures in a CESR 1.0 attachment group, and by
  keripy 2.1.0.dev3, which wraps the same signatures in a CESR 2.0 one. A
  package archived before the move to 2.1 carries the first, one built after it
  carries the second, and a verifier has to read both. Minted by
  `mint-framings.py`, run once with each version.

- `p384.json` — key event logs signed with ECDSA P-384: an identifier that moves
  from Ed25519 and keeps its name, one that starts on P-384, sets that hold both
  algorithms, every form of the signature, and eight that must be refused. Each
  is stored with the verdict of keripy's own `Kevery`. Two of them differ only in
  the half of the range their last signature's S falls in: KERI accepts both.
- `p384-issuer.json` — two packages from one issuer, one issued before it moved
  to P-384 and one after. Both carry the log as it stood after the move.

`mint-p384.py` produces both. It needs keripy 2.1.0.dev3, the first version that
signs with P-384. The events are the same on every run and the P-384 signatures
are not, because each one is made with a random nonce.

`mint.py` produces `approved.json` and `approvals-rejected.json` from a fixed
salt, so a rerun reproduces the same bytes. `mint-keri-2.0.py` does the same for
`keri-2.0-kel.json`; it builds its events from `keri.core.eventing` directly
because `habbing` in this keripy build has no version knob, which is what a Hab
does underneath in any case. It needs keripy 2.0.0-dev3 — the
version the platform pins — and is here so the fixtures can be regenerated
rather than hand-edited, which is the one thing that would quietly turn them
into the verifier agreeing with itself.

`mint-acdc-2.0.py` produces `acdc-2.0-approval.json`. Run it under Python 3.13
with keripy on the library path:

    DYLD_LIBRARY_PATH=/opt/homebrew/lib \
      uv run --python 3.13 --with keri==2.0.0-dev3 mint-acdc-2.0.py

pysodium finds libsodium by name rather than through the wheel, so without that
path it imports and dies.
