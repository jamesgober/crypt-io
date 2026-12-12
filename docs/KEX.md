# Key exchange (`kex`, 1.12.0)

X25519 and a small handshake for links between services that already
share a secret. Feature `kex-x25519-pure`: pure Rust over
`curve25519-dalek`, no C compiler, no `std`.

This page covers what the handshake does, why it is built the way it
is, how to use it on a link, and the plan for a post-quantum hybrid
with ML-KEM-768.

---

## What it's for

You have two services (a media server and its workers, two nodes of a
cluster, a database and its standby) that share a secret from config.
Deriving the link keys straight from that secret works, but if the
secret ever leaks, every recorded session can be decrypted.

The handshake fixes that. Each side makes a fresh X25519 key for every
connection and throws it away afterwards. The session keys depend on
both the X25519 result and the shared secret:

- Someone without the shared secret can't get the keys, even if they
  sit in the middle of the connection.
- Someone who gets the shared secret later can't decrypt what they
  recorded before, because the X25519 keys are gone.

What it does not do: identify a peer by its own long-term key. Every
holder of the shared secret looks the same. If you need per-node
identity, sign the session id with each node's Ed25519 key (see
[Binding an identity](#binding-an-identity)), or use a full protocol
such as Noise or TLS.

---

## The derivation

```text
dh   = X25519(own ephemeral secret, peer ephemeral public)
       refused if all zero (low-order peer key)
prk  = HKDF-Extract(salt = psk, ikm = dh)                  HKDF-SHA256
okm  = HKDF-Expand(prk, info, 96)
info = "crypt-io kex x25519-psk v1"     26 bytes
       || initiator public key           32 bytes
       || responder public key           32 bytes
       || context                        the rest

okm[0..32]   initiator -> responder key
okm[32..64]  responder -> initiator key
okm[64..96]  session id (not secret)
```

The pre-shared key must be at least 32 bytes and the context must not
be empty. A peer that sends back this side's own public key is refused.

`tests/kex.rs` pins one full run of this derivation to values worked
out separately with Python's `hmac` and `hashlib`, so it can't change
by accident. It is frozen for 1.x; any change gets a new label (`v2`)
and both sides have to opt in.

### Why it's built this way

- **HKDF with the pre-shared key as salt.** HKDF-Extract is
  HMAC(psk, dh). Keyed by the pre-shared key it is a PRF, so the output
  is secret as long as the pre-shared key is. With the pre-shared key
  known, HMAC still works as an extractor over the X25519 result, so
  the output is secret as long as the X25519 exchange is. This is the
  same shape as TLS 1.3's PSK-DHE mode. HKDF-SHA256 is built in
  crypt-io (`src/hmac_core.rs`), so the feature pulls only `sha2` and
  `curve25519-dalek`.
- **Both public keys in the info.** Every key is tied to this exact
  exchange. Fixed-length keys before the context keep the encoding
  unambiguous without a length prefix.
- **A context string.** Two protocols that share one pre-shared key
  (say, a media link and an admin channel) never get the same keys.
  Put a protocol name and version in it: `b"media link v1"`.
- **One key per direction.** Each side can number its messages from 0
  with no risk of reusing a nonce under the other side's key, and a
  message reflected back to its sender doesn't open.
- **Low-order keys refused.** A peer key of low order makes the X25519
  result all zero, whatever the secret. RFC 7748 allows the check, and
  it is what Wycheproof calls a zero shared secret. All 31 such cases
  in the Wycheproof suite are refused; the other 487 must match.
- **No confirmation message.** The handshake itself can't tell whether
  the peer has the right pre-shared key. The first message sealed under
  the new keys does that: it opens only if both sides derived the same
  keys. This saves a round trip. It means the first open must be
  treated as part of the handshake: if it fails, drop the connection.

This is close to Noise's `NNpsk2` pattern, without the running
transcript hash (both public keys and the context go into the one
derivation instead).

---

## On a link

```text
initiator                                   responder
---------                                   ---------
hs = Handshake::new(Initiator)
send hs.public_key()          -- 32 bytes -->
                                            hs = Handshake::new(Responder)
                                            keys = hs.finish(&peer, psk, ctx)
                              <-- 32 bytes -- send hs.public_key()
                              <-- sealed ---- (may follow straight away)
keys = hs.finish(&peer, psk, ctx)
open the first sealed message
  -> fails: drop the connection
```

One round trip. The responder can send sealed data right after its
public key.

**Nonces.** With the 96-bit-nonce AEADs (ChaCha20-Poly1305,
AES-256-GCM through `KeyedCrypt` or `Crypt`), random nonces are fine
up to about 2^32 messages per key. A long-lived link that sends more
than that should use XChaCha20-Poly1305 or redo the handshake.

**Rekeying.** Run a new handshake per connection. For connections that
stay up for days, run a new one every hour or so; each run gives fresh
keys and forward secrecy from that point.

**Reconnects and replays.** Replaying an old initiator key to a
responder gets nowhere: the responder makes a fresh key, so the session
keys are new, and without the pre-shared key the attacker can't use
them.

### Binding an identity

If each node also has a long-term Ed25519 key, sign the session id
after the handshake and send the signature as the first sealed
message:

```rust,ignore
let proof = node_key.sign(keys.session_id());     // sign::Ed25519SigningKey
```

The peer checks it against the node's known public key. That ties the
session to the node, on top of the shared secret.

---

## Plain X25519

`X25519SecretKey::diffie_hellman` is RFC 7748 X25519 for protocols that
need the raw function. Any 32 bytes are a secret key (clamped when
used), and any 32 bytes are a public key (the top bit is ignored). The
result is refused when it is all zero. Don't use the result directly as
a key: hash it with both public keys first, the way the handshake does.

Checked against RFC 7748 sections 5.2 (including 1 and 1000
iterations) and 6.1, and all 518 Wycheproof X25519 cases.

What's wiped: crypt-io's copies of the secret key, the shared secret,
the HKDF output and the session keys, on drop (volatile writes).
Temporaries inside `curve25519-dalek`'s scalar multiplication live on
the stack and are not wiped by crypt-io.

---

## Post-quantum: X25519 + ML-KEM-768 (planned, not built)

A large enough quantum computer breaks X25519. Traffic recorded today
could be decrypted then, if the pre-shared key also leaks by then (with
the pre-shared key intact, the handshake keys are still out of reach).
The fix is to add a post-quantum KEM next to X25519 so the keys stay
safe if either one holds. This is the design; it is not in 1.12.0.

### Shape

A KEM is one-sided (one side publishes a key, the other encapsulates to
it), so the hybrid is two messages with different contents:

```text
initiator                                          responder
---------                                          ---------
e_i  = fresh X25519 key
(ek, dk) = fresh ML-KEM-768 key pair
send e_i.public || ek       -- 32 + 1184 bytes -->
                                                   e_r = fresh X25519 key
                                                   (ct, ss_kem) = Encaps(ek)
                                                   dh = X25519(e_r, e_i.public)
                            <-- 32 + 1088 bytes -- send e_r.public || ct
dh = X25519(e_i, e_r.public)
ss_kem = Decaps(dk, ct)
```

Derivation, both sides:

```text
prk  = HKDF-Extract(salt = psk, ikm = dh || ss_kem)
info = "crypt-io kex x25519-mlkem768-psk v1"
       || initiator X25519 public || responder X25519 public
       || SHA-256(ek) || SHA-256(ct)
       || context
okm  = HKDF-Expand(prk, info, 96)     same split as today
```

- **Both secrets in one extract.** HMAC over `dh || ss_kem` is secret
  if either input is (or if the pre-shared key is). This is the
  concatenation combiner TLS uses for its X25519MLKEM768 group.
- **Hashes of `ek` and `ct` in the info.** ML-KEM is IND-CCA, so this
  isn't needed for secrecy, but it ties the keys to the exact messages,
  as X-Wing does, and costs nothing.
- **Its own label.** The classic and hybrid modes can never produce the
  same keys.
- **No downgrade.** A side set up for the hybrid refuses a classic
  handshake; there is no negotiation that can quietly drop the KEM. A
  deployment that moves to the hybrid changes its context string (for
  example `media link v2`) and switches both ends.

### Planned API

```rust,ignore
// feature `kex-mlkem768-pure`
let hs = HybridHandshake::new()?;                       // initiator
let hello = hs.message();                               // 1216 bytes

let (reply, keys) = HybridHandshake::respond(&hello, &psk, ctx)?;   // responder; 1120-byte reply

let keys = hs.finish(&reply, &psk, ctx)?;               // initiator
```

`SessionKeys` stays the same type, so callers change only the handshake
calls and the message sizes.

### Before it ships

- Pick the ML-KEM-768 implementation: RustCrypto's `ml-kem` (pure
  Rust) is the first choice, if it fits the crate's MSRV rules at the
  time (it may need a newer Rust, as `sign-p256-pure` does), without
  pulling `ctutils` below 1.87 (RUSTSEC-2026-0385).
- Test against the FIPS 203 vectors (NIST ACVP), the Wycheproof ML-KEM
  suite, and a second implementation (AWS-LC's ML-KEM) in the tests.
- Refuse malformed `ek` and `ct` (wrong length, the FIPS 203 modulus
  check on `ek`).
- Pin the hybrid derivation to an independently computed vector, as
  the classic one is.
- Look again at X-Wing (draft-connolly-cfrg-xwing-kem): if it is an RFC
  by then, using it as the KEM inside this derivation may be simpler.
