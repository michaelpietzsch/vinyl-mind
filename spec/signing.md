# Keys and signatures

Every request of a station is signed with the station's own key, and every global model is signed with the
server's key. TLS protects the connection on top; the signatures make sure that a stolen request cannot be
replayed, that a leak of the server's database reveals nothing that would let anyone act as a station, and that a
station only ever uses models from the server it accepted.

## Algorithms

| `alg` | Key | For |
|---|---|---|
| `ML-DSA-87` | FIPS 204, the strongest parameter set, used pure (not pre-hashed) with an empty context (RFC 9964) | every new key. A quantum computer does not break it |
| `EdDSA` | Ed25519 (RFC 8032, RFC 8037) | stations that joined with it, and stations whose software cannot do ML-DSA yet, as long as the server accepts them |

**The algorithm belongs to the key.** The server records it when the key joins, the station when it accepts the
server's key, and both verify with the algorithm they recorded, never with one a message names. There is no
negotiation and no fallback: a station with an ML-DSA-87 key is never spoken to in Ed25519 again, and the other way
round. The server has one key of each algorithm. A station gets everything signed with the server key of its own
key's algorithm.

A server offers the algorithms in `keys` of `GET /v1/server`. A station takes `ML-DSA-87` if the server offers it
and the station can do it, and `EdDSA` otherwise. A server without `keys` (before version 0.2) knows only Ed25519.

## Encodings

| Item | `EdDSA` | `ML-DSA-87` |
|---|---|---|
| public key | the raw 32 bytes, base64url without padding (43 characters) | the raw 2592 bytes, base64url without padding (3456 characters) |
| signature | the raw 64 bytes, base64url without padding (86 characters) | the raw 4627 bytes, base64url without padding (6170 characters) |
| fingerprint | `SHA256:` followed by the SHA-256 of the raw public key in standard base64 without padding (43 characters). Similar to SSH fingerprints, but over the raw key, so `ssh-keygen` shows a different value | the same |
| private key, where it is stored | PKCS #8 with the 32-byte seed | PKCS #8 with the 32-byte seed alone (`[0]` in RFC 9881), never the expanded key |

An ML-DSA-87 signature makes a request header of about 6 KiB. A reverse proxy in front of the server must let a
header of that size through (nginx: `large_client_header_buffers`, by default 8 KiB per line, is enough; Caddy
needs nothing).

[`signing-vectors.json`](signing-vectors.json) holds test vectors for both algorithms: keys from fixed seeds with
their fingerprints and PKCS #8 form, a signed request with the exact message, the succession of the server key and
the proof of a change of key. ML-DSA signatures are randomised, so an implementation verifies the given ones and
compares only keys, fingerprints and messages.

One vector by hand, with the public key of test 1 in RFC 8032
(`d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a` in hex):

| | |
|---|---|
| public key, base64url | `11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo` |
| fingerprint | `SHA256:If4x36FUomFia/hUBG/SJxt77UtqvkWqWId+9H+XIbk` |

## Station keys

The station creates one key pair per server when it joins and keeps the private key to itself. Only the public key
goes to the server. A station can delete its key and join again; that makes it a new station.

## Signed requests

Every request to `/v1/...` except `GET /v1/server` and `GET /healthz` carries four headers:

| Header | Content |
|---|---|
| `Vinyl-Mind-Key` | fingerprint of the station key |
| `Vinyl-Mind-Timestamp` | Unix time in whole seconds |
| `Vinyl-Mind-Nonce` | at least 16 random bytes, base64url without padding (22 to 64 characters) |
| `Vinyl-Mind-Signature` | the station key's signature of the message below |

Next to them, `Vinyl-Mind-Client: <name>/<version>` names the client software. It is deliberately not part of the
signature: it serves compatibility (which versions a server accepts), and signing it would prove nothing, since the
station signs whatever it sends.

The signed message is these eight lines, UTF-8, joined with a single line feed, without a line feed at the end:

```
vinyl-mind-request-v2
<fingerprint of the server's key of the same algorithm, from GET /v1/server>
<method in capitals, e.g. PUT>
<path and query exactly as sent, e.g. /v1/models?feature_version=1>
<SHA-256 of the body in lowercase hex; the hash of the empty string for a request without body>
<the timestamp header>
<the nonce header>
<the key header>
```

The first line is `vinyl-mind-request-v2` for an ML-DSA-87 key and `vinyl-mind-request-v1` for an Ed25519 key.
Nothing else differs.

The server rejects a request whose timestamp is more than 300 seconds off its own clock, a nonce it has seen from
the same key within that window, a signature that does not verify, and a key that is unknown, still waiting for
approval (except for `GET /v1/me`, `PUT /v1/me/key` and `DELETE /v1/me`) or revoked. The server fingerprint in the
message binds a request to one server: a request recorded on one server is worthless on another.

The path is signed as the station sends it, so a reverse proxy in front of the server must pass the path on
unchanged. Serving Vinyl-Mind at the root of its own host name avoids any rewriting.

**Joining** (`POST /v1/join`) uses the same headers. The key header must be the fingerprint of the `public_key` in
the body, and the signature is verified with that key, which proves that the station holds the private key. A
public key that is a point of small order is refused: for those, one signature fits every message.

## Signed models

A global model is delivered as a JWS in compact serialisation (RFC 7515):

```
base64url(protected header) . base64url(payload) . base64url(signature)
```

- The protected header is `{"alg":"<algorithm>","typ":"vinyl-mind-model+json","kid":"<server fingerprint>"}`, with
  the algorithm of the server key that signs: `ML-DSA-87` (RFC 9964) or `EdDSA` (RFC 8037).
- The payload is the global model as UTF-8 JSON, valid against `v1/global-model.schema.json`.
- The signature covers `base64url(header) + "." + base64url(payload)`, as in every JWS.

A station verifies before it evaluates anything: `alg` is the algorithm of the server key it accepted, `typ` is
`vinyl-mind-model+json`, `kid` is the fingerprint of that key, the signature verifies with it, and the payload's
`server` field equals `kid`. Only then does it parse and validate the payload. A model that fails any of these
checks is discarded.

The station learns the server key from `GET /v1/server` when it joins and shows the fingerprint so that the user
can compare it with the one the operator publishes. Changing to another server, or a server that changed its key,
means accepting the new key explicitly, with one exception:

## From one server key to the next

A server that has had an Ed25519 key signs a statement with it that names its ML-DSA-87 key, the **succession** in
`keys` of `GET /v1/server`:

- a JWS as above with the header `{"alg":"EdDSA","typ":"vinyl-mind-succession+json","kid":"<fingerprint of the Ed25519 key>"}`
- and the payload `{"spec":"vinyl-mind/succession","from":"<that fingerprint>","to":"<fingerprint of the ML-DSA-87 key>","alg":"ML-DSA-87"}`.

A station that accepted the Ed25519 key may accept the ML-DSA-87 key without asking its user again if the
statement verifies with the key it accepted, `from` and `to` are the fingerprints it computed itself from the two
public keys, and `alg` is the algorithm of the new key. It then keeps the new key alone. A user who accepted the
Ed25519 fingerprint an operator published has with it accepted the server's ML-DSA-87 key.

The statement is as strong as Ed25519. It proves something as long as nobody can forge an Ed25519 signature, so a
station should move while that is the case, and an operator should publish the ML-DSA-87 fingerprint next to the
old one. A succession in the other direction does not exist.

## From one station key to the next

A station that joined with Ed25519 replaces its key with `PUT /v1/me/key` and stays the same station, with its
trust, its account and everything it sent:

```json
{"alg": "ML-DSA-87", "public_key": "<the new key>", "proof": "<signature with the new key>"}
```

The request itself is signed with the **old** key, as every other. The proof is the **new** key's signature of these
four lines, joined with a single line feed, without a line feed at the end, which shows that the station holds it:

```
vinyl-mind-key-v1
<fingerprint of the server's ML-DSA-87 key>
<fingerprint of the old station key>
<fingerprint of the new station key>
```

From the answer on, only the new key is known; the old one gets `401 unknown_key` and cannot join while the station
exists. The answer can be lost on the way, so a station

1. verifies the succession and stores the new private key **before** it sends the request,
2. should first find out whether a request with the longer signature arrives at all: a proxy on the way may refuse
   the header (usually with 431, 400 or a closed connection), and after the change the station could not even leave.
   `GET /v1/server` ignores the signature headers, so it answers `200` when a signature of the new size gets through,
3. forgets the old key only after an answer signed for the new one: the `200`, or a `GET /v1/me` with the new key
   that the server answers with `200`,
4. asks with the new key first when the old one suddenly gets `unknown_key` while a change is open.

The other direction does not exist: an ML-DSA-87 key is never replaced by an Ed25519 key.
