# Protocol (pairing version 2, prototype)

How the three parts talk: the **agent** (key-less, on the machine that
needs SSH), the **signer** (the approval page; holds the SSH key) and the
**relay** (carries opaque messages, sends the wake-up push, serves the
page). Design rationale is in [`DESIGN.md`](DESIGN.md); what each part can
and cannot do to the others is in [`THREAT_MODEL.md`](THREAT_MODEL.md).

Implementations: `core/src/{channel,pairing,relay}.rs`, `ios/ClavixCore` and
`web/lib/{channel,pairing,protocol,signer}.js`. They are kept in step by
shared vectors in `testdata/` and by end-to-end tests that run both.

Notation: `b64u` is base64url without padding; `string(x)` is the SSH
encoding (4-byte big-endian length, then the bytes); `||` concatenates.

## Keys

| Key | Held by | Use |
|---|---|---|
| SSH key, ECDSA P-256 | signer, wrapped under a passkey's PRF secret | signs the SSH login |
| HPKE key, P-256 | each side, one each | messages are encrypted to it |
| Ed25519 key | each side, one each | signs the messages it sends |
| Bearer tokens | agent, signer | authenticate to the relay, which stores their SHA-256 |

The agent's keys sit in its state file (mode 0600). The signer's HPKE and
Ed25519 keys are non-extractable `CryptoKey` objects in IndexedDB: the
page can use them before any user verification (it must decrypt a request
to display it) but cannot read them. Only the SSH key needs the passkey.

The SSH key is stored as `AES-256-GCM(key = HKDF-SHA256(PRF secret, salt =
32 zero bytes, info = "clavix-approve/v1/key-wrap"), aad = SSH public key
blob, plaintext = PKCS#8)`. The PRF input is
`"clavix-approve/v1/ssh-key"`. Any passkey with PRF support and user
verification works; nothing assumes a platform authenticator.

## The sealed channel

Every message between agent and signer, after pairing:

```
msg       = b64u( signature(64) || enc(65) || ciphertext )
enc, ciphertext = HPKE-Seal(recipient HPKE key, info, aad = header, JSON)
info      = "clavix-approve/v1 hpke" || sender Ed25519 key(32) || recipient HPKE key(65)
signature = Ed25519( "clavix-approve/v1 sig" || string(header) || string(enc) || string(ciphertext) )
```

HPKE is RFC 9180, base mode, single-shot, suite DHKEM(P-256, HKDF-SHA256)
/ HKDF-SHA256 / AES-128-GCM. The receiver verifies the signature under
the peer key recorded at pairing, then opens.

The header binds what the relay sees and could alter:

```
header = string("clavix-approve/v1") || string(kind) || string(field)…

request   kind "request",  fields: channel, signer id, request id, expiry (decimal seconds)
response  kind "response", fields: channel, signer id, request id
pairing   kind "pair",     fields: channel, signer id
```

## Pairing

Pairing protocol **version 2**. In person, once. The agent shows a
**pairing code**:

```
"cva2-" || b64u( channel id(16) || pairing secret(16) )
```

and prints it as a QR code of the app link

```
clavix-approve://pair?relay=<relay URL>#<code>
```

(the relay URL as is, except that characters a query cannot hold are
percent-encoded). The `clavix-approve` scheme belongs to the Clavix
Approve app, so the system camera hands the link to the app: the secret
never reaches a page, and above all not one the relay serves. The app
accepts that link or a bare code; the page only a pasted bare code, and
ignores any code in its address.

Version 1 codes (`cva1-`), hellos without `v: 2` and answers without
`v: 2` are refused, each with a message saying the other end must be
updated and the pairing made again. There is no compatibility mode.

Two values are derived from the secret with HKDF-SHA256 (no salt):
`info = "clavix-approve/v1/relay-pair"` gives the token the relay sees;
`info = "clavix-approve/v1/pair-mac"` gives a MAC key the relay never
sees (these two labels kept their `v1`). `mode` below is the text
`"sign"` or `"approve"`; `channel`, `signer id` and `label` are the bytes
of their text (the ids in lowercase hex).

1. Agent: draws a 32-byte nonce `nA` and keeps it to itself. Agent →
   relay, `POST /api/channels` (relay enrolment secret): channel id,
   SHA-256 of its own token and of the pairing token, and a `hello`:
   `b64u(JSON { v: 2, mode, label, kem, sig, commit, mac })` with
   `commit = SHA-256(string("clavix-approve/v2/pair-commit") || string(nA))` and
   `mac = HMAC-SHA256(mac key, string("clavix-approve/v2/pair-hello") || string(mode) || string(channel) || string(kem) || string(sig) || string(label) || string(commit))`.
2. Signer, given the code: fetches the hello with the pairing token and
   checks its MAC. It then **shows the user, before answering**, the
   relay's host, the machine's label (the agent's word) and the mode; any
   relay but the official one takes an explicit extra step (iOS app).
3. Signer: draws its own 32-byte nonce `nB`. Signer → relay,
   `POST …/pair`: a signer id, the SHA-256 of its new token, and
   `b64u( signer Ed25519 key(32) || sealed message )` with header kind
   `pair` and content `{ t: "pair", v: 2, key, comment, kem, nonce, mac }`,
   `nonce = b64u(nB)`,
   `mac = HMAC-SHA256(mac key, string("clavix-approve/v2/pair-answer") || string(mode) || string(channel) || string(signer id) || string(signer kem) || string(signer sig) || string(key blob) || string(nB) || string(agent kem) || string(agent sig) || string(commit))`.
   The pairing token works once.
4. Agent: opens it with the key in front, checks `v`, the MAC and the
   nonce's length, accepts only a key of the mode's type
   (`ecdsa-sha2-nistp256` in sign mode). Only then, agent → relay,
   `POST …/pair/reveal` (agent token) `{ signer, nonce: b64u(nA) }`.
5. Signer: long-polls `GET …/pair/reveal?wait=` with its own new token,
   gets `{ nonce }`, and checks `SHA-256(string("clavix-approve/v2/pair-commit") || string(nA)) = commit`.
   A mismatch means someone is in between: the signer revokes itself and
   stops.
6. Both display **six digits**: the first four bytes of
   `SHA-256(string("clavix-approve/v2/pair-digits") || string(mode) || string(channel) || string(signer id) || string(agent kem) || string(agent sig) || string(signer kem) || string(signer sig) || string(key blob) || string(nA) || string(nB))`
   as a big-endian integer modulo 10⁶. The agent saves the pairing only
   after the user confirms they match, and revokes the channel (first
   pairing) or the device (`--add`) when the user says they differ. The
   signer holds the pairing **unconfirmed** — it polls no request,
   registers no push token and answers nothing — until the user confirms
   on it too; "they differ" revokes the device there.

Why the digits hold even against a relay that learnt the secret: the
agent's hello fixes `nA` (through `commit`) before the relay sees any
answer, and the agent reveals `nA` only after the answer — keys and `nB` —
is fixed. A relay in the middle must pick the keys and nonce it gives
the agent before knowing `nA`, and the `nA` it reveals to the phone
before knowing `nB`: whatever it does, the two ends show the same digits
with probability 10⁻⁶, once per code, and every failed try is a refused
pairing the user sees.

Vectors: `testdata/pairing.json` gives, from a fixed secret, fixed HPKE
and identity keys and fixed nonces, the MAC key, the commitment, and for
each mode the hello MAC, then for each key type the answer MAC and the
six digits, with every transcript in hex. Made by
`tools/pairing-vectors.mjs` (node:crypto only), recomputed with Python's
standard library and OpenSSL by `tools/approve-vectors-check.sh`, and
checked by the Rust, JavaScript and Swift tests.

## Sign request (agent → signer)

Relay envelope: `{ id, to, exp, msg }` — `id` 32 hex digits, `to` the
signer id, `exp` an integer Unix time. `msg` is sealed and contains:

```
{ t: "sign", id, iat, exp,
  key:   b64u(SSH public key blob that must sign),
  data:  b64u(bytes to sign),
  flags: agent sign-request flags,
  binds: [ { hostkey, sid, sig, fwd } … ],   outermost first, raw session-bind material
  caller: { pid, name } | null,               unverified
  agent:  label of the machine,               unverified
  hints:  { "SHA256:…": name from known_hosts }   unverified }
```

The agent only sends a request whose `data` is a host-bound public-key
user-auth request for the session its connection is bound to and for that
session's host key. The signer trusts none of that and checks again, from
the message alone:

1. `data` parses as `SSH_MSG_USERAUTH_REQUEST`, method
   `publickey-hostbound-v00@openssh.com` (never plain `publickey`),
   service `ssh-connection`, algorithm `ecdsa-sha2-nistp256`, made with
   its own key;
2. there are 1 to 16 binds; each `sig` verifies as the signature of
   `sid` under `hostkey` (Ed25519, ECDSA P-256/384/521, RSA with SHA-2);
   all but the last are forwarding binds, the last is not;
3. the session id in `data` is the last bind's, and the host key named in
   `data` is the last bind's;
4. `id` is the relay's, `exp` is in the future.

**Why host-bound only.** A bind proves that host key K signed session id
S. With plain `publickey` the bytes to sign name S but not the server, and
whoever holds the private key of K can sign any S, including the id of a
session it opened with another server. A hostile host the user pinned and
forwards the agent to, or a compromised agent machine holding a pinned
host key, could then bind a session with a third server under K and get a
login there displayed as a login to K. The host-bound method puts the
server's host key in the signed bytes, the server checks it against its
own, and step 3 checks it against the bind: what is shown is what the
signature is good for. It needs OpenSSH 8.9 or later on both ends (client
and server); there is no fallback for older ones. Agent and signer refuse
the same requests (`testdata/hostbound.json`).

It then shows the user name taken from `data`, and the last host key
under the name **the signer itself** pinned for it — or as an unknown host
with its fingerprint. Approving an unknown host requires naming it; the
name is pinned only after the passkey verification succeeds.

## Response (signer → agent)

Sealed, header kind `response`:

```
{ t: "signed", id, req, sig: b64u(SSH signature blob) }
{ t: "denied", id, req, reason: "user" | "unverified" | "unknown-key" | "expired" | "malformed" }
```

`req` is `b64u(SHA-256(msg of the request, as received))`. `sig` is a
complete SSH signature (`string(algorithm) || string(blob)`), so the
format does not assume ECDSA. The agent checks `id` and `req`, verifies
the signature against the public key, and only then answers its client. A
request that fails to open gets no response at all.

## Relay API

Same origin as the page, unless the relay does not serve it (`RELAY_SERVE_WEB=off`). JSON bodies, bearer tokens in `Authorization`. Only `GET`, `HEAD` and `POST` are used.

| Method and path | Token | Purpose |
|---|---|---|
| `POST /api/channels` | enrolment secret (closed enrolment) | create a channel |
| `GET /api/ch/{ch}/pair` | pairing | fetch the hello |
| `POST /api/ch/{ch}/pair` | pairing | enrol the signer (once) |
| `GET /api/ch/{ch}/pair/answer?wait=` | agent | fetch the signer's answer |
| `POST /api/ch/{ch}/pair/reveal` | agent | reveal its nonce to a signer (`{ signer, nonce }`, once per signer) |
| `GET /api/ch/{ch}/pair/reveal?wait=` | signer | fetch the agent's nonce (`{ nonce }`; `204` before) |
| `POST /api/ch/{ch}/subscription` | signer | store the push subscription |
| `POST /api/ch/{ch}/requests` | agent | queue a request, send the push |
| `GET /api/ch/{ch}/requests?wait=&known=` | signer | pending requests |
| `POST /api/ch/{ch}/responses/{id}` | signer | answer a request |
| `GET /api/ch/{ch}/responses/{id}?wait=` | agent | fetch the answer |
| `POST /api/ch/{ch}/pair/open` | agent | let one more device pair |
| `POST /api/ch/{ch}/requests/{id}/cancel` | agent | withdraw a request (body `{}`) |
| `POST /api/ch/{ch}/revoke` | agent or signer | revoke the pairing or one device |
| `POST /api/ch/{ch}/dev/{dev}/entitlement` | signer `dev` | hand over its App Store subscription (`{ jws }`, see "Subscriptions") |
| `POST /api/appstore/notifications` | none (signed by Apple) | App Store Server Notifications v2 |
| `GET /api/vapid-public-key`, `GET /healthz` | none | |

`wait` is a long-poll in seconds, capped at 25 and at the request's
expiry. `known` is the comma-separated list of request ids the signer
already holds (possibly empty): the relay then answers only when the
pending set differs from it, so a request that stays on screen does not
make the long-poll return in a loop. "Nothing yet" is `204`. Normal outcomes are `200` with a `state`
(`queued`, `busy`, `duplicate`, `expired`, `unknown`, `accepted`, …);
`401` and `400` mean a wrong token or a malformed call and are never
retried by a client; `402` means the relay serves subscribers only and no
current subscription covers the channel (see "Subscriptions"), never
retried either; a channel that was revoked or has expired answers
`401` to everything, and its clients stop polling it. `429` and `5xx`
(from the relay or a proxy in front, whose body may be HTML, as may a
proxy's `413`) are retried with a growing pause, never shorter than
`Retry-After` when present: the relay sends it with every `429` and with
its own `503`. The page starts at most one call every 350 ms, whatever
triggers it. Limits (defaults, each configurable on the relay): 32 KiB per
body, 16 KiB per `msg`, 8 live and 32 stored requests per channel, 60
requests per channel per minute, 4 devices per channel, 300 s maximum
lifetime, 15 minutes to complete a pairing, 8 concurrent long-polls per
token, 10 channels per client address per hour and 30 per day.

`POST /api/channels` takes the relay's enrolment secret when the relay
has closed enrolment; with open enrolment any token, or none, is accepted.

The push is VAPID-signed, `aes128gcm`-encrypted, and its payload is the
constant `{"t":"sign"}`: the notification says only that a request waits.

The iOS app subscribes with `{ apns, sandbox }` instead: its APNs device
token in lowercase hex and `true` for a development build (APNs sandbox).
A relay started without an APNs key answers `200 {"state":"unsupported"}`
and keeps the previous subscription. The notification is a constant
time-sensitive alert ("Une demande de signature attend"), valid 90 s, with
nothing else in it but a group: `apns-collapse-id` and `aps.thread-id`
are both the first 32 hex digits of SHA-256(`"clavix-approve/apns-group"
|| 0x00 || ch`). A new push for the channel replaces the notification
shown instead of adding one, so a device shows at most one per channel,
and Apple never sees the channel id. A withdrawn request sends no push:
the app clears its delivered notifications when opened. A token APNs reports dead (`410`, `BadDeviceToken`)
is forgotten, like a Web Push subscription answering `404` or `410`.
The relay sends at most one push per 10 seconds and 100 a day to one
channel or one device; a request queued without a push says
`"push": false`, and the device finds it at its next poll. A device
(APNs token or Web Push endpoint) wakes for one channel only: registering
it on another channel removes it from the first. A Web Push subscription
whose `p256dh` is not a P-256 point or whose `auth` is not 16 bytes is
refused with `400`.

## Several devices

A channel holds up to four signers, each with its own SSH key. To add one,
the agent sends `POST /api/ch/{ch}/pair/open` with its own token and body
`{ pair_auth, hello }`: the SHA-256 of a fresh pairing token and a new
hello, exactly as when creating a channel. The pairing code then names the
same channel with the new secret, and the rest of "Pairing" applies as is:
same agent keys, same 15-minute window, the secret works once. The relay
answers `full` when the channel already has four signers.

The agent offers every device's key to `ssh`, in its own order
(`clavix-agent devices`, `--first ID`). A sign request goes to the device
whose key `ssh` chose; only that device can sign it. When it does not
answer, `ssh` moves on to the next key once the agent fails the request:
at the expiry, or sooner with the **pickup** rule below. A denial makes
every request fail for 5 seconds, so the next key fails too: refusing on
one device refuses the login.

Pickup: with more than one device, the agent polls for the answer with
`GET …/responses/{id}?seen=1`. "Nothing yet" is then `200 {"state":
"pending", "seen": bool}`, `seen` telling whether the device has fetched
the request. If it has not after `--pickup` seconds (default 20), the
agent withdraws the request with `POST …/requests/{id}/cancel` (the device
no longer receives it; a late answer gets `expired`) and fails it, so that
`ssh` tries the next key at once instead of after the full timeout.

## Subscriptions

A relay may serve paying (or trialling) users only (`RELAY_ENTITLEMENT=on`;
off by default, so a self-hosted relay is unchanged). Creating a channel
and pairing stay free: the user pairs, then subscribes in the iPhone app.

**Enforcement.** On such a relay, `POST /api/ch/{ch}/requests` on a
channel that no current subscription covers answers
`402 {"error":"subscription_required"}`, and nothing is queued or pushed.
A subscription covers the channel until its expiry plus a grace
(`RELAY_ENTITLEMENT_GRACE_HOURS`, 48 h by default) for a renewal the phone
has not sent yet; a subscription Apple reported ended, refunded or
revoked gets no grace. Every other route behaves as before.

**The device's subscription.** The app subscribes through StoreKit 2
(products `org.clavix.approve.personal.monthly` and `…personal.yearly`,
and `org.clavix.approve.pro.monthly` and `…pro.yearly` for more machines,
with a 14-day free trial as introductory offer) and sends the latest
`Transaction.jwsRepresentation` of that subscription, with its own signer
token, at launch and after each renewal:

    POST /api/ch/{ch}/dev/{dev}/entitlement
    Authorization: Bearer <the token of signer dev>
    {"jws": "<StoreKit 2 Transaction.jwsRepresentation>"}

`dev` is the device's own signer id on that channel; another device's
token answers `401`. The relay verifies the JWS offline: `alg` ES256; the
header's `x5c` is [leaf, intermediate, root], the leaf issued by the
intermediate and the intermediate by Apple Root CA - G3 (built into the
relay; a root in `x5c` must be that one), each signature checked, each
certificate valid at the payload's `signedDate`, which may not be in the
future; the leaf carries the marker extension 1.2.840.113635.100.6.11.1,
the intermediate 1.2.840.113635.100.6.2.1 and is a CA; the JWS signature
is the leaf's. Then the payload: `bundleId` is the app's, `productId` one
of the accepted products, `environment` is `Production` (or `Sandbox` when
the relay accepts it, for TestFlight), `expiresDate` is in the future and
there is no `revocationDate`. A JWS older (by `signedDate`) than what the
relay holds for the same `originalTransactionId` changes nothing: it can
undo neither a renewal nor a refund.

| Answer | Meaning |
|---|---|
| `200 {"ok":true,"expires":<s>,"required":true}` | current; this channel now counts against the subscription. `expires`: Unix time in **seconds** |
| `200 {"ok":true,"expires":null,"required":false}` | this relay does not check subscriptions; the JWS was not looked at |
| `402 {"error":"subscription_required","state":"expired"\|"revoked","expires":<s>}` | genuine, but expired, refunded or revoked |
| `403 {"error":"machine_limit","limit":10}` | the subscription already covers that many channels (`limit` is its plan's); unpairing one frees its place |
| `403 {"error":"invalid_transaction","reason":…}` | not a transaction Apple signed for this app: `reason` is `format`, `algorithm`, `chain`, `signature`, `date`, `validity`, `bundle`, `product` or `environment` |
| `401`, `400` | not this device's token; malformed body |

One subscription covers up to `RELAY_MACHINES_PER_SUBSCRIPTION` channels
(10), or the number its plan states (50 for the pro plans). A channel is
linked to one subscription at a time: the last one a device of it sent. A
channel that is revoked or expires frees its place. When a subscription
changes to a plan that covers fewer channels than it has linked, the
channels linked first stay served; the others answer `403 machine_limit`,
to the device's proof and to the requester's `POST …/requests` alike,
until a place is freed.

**Notifications.** `POST /api/appstore/notifications` takes App Store
Server Notifications v2 (`{"signedPayload": …}`), verified like the
device's JWS, the `signedTransactionInfo` inside too. `DID_RENEW` extends
the subscription; `EXPIRED` and `GRACE_PERIOD_EXPIRED` end it (no grace);
`REFUND` and `REVOKE` revoke it. Only a subscription some device already
sent is updated, and only by a notification signed after what the relay
holds; anything else verified is acknowledged with `200` so that Apple
does not retry. Answers `404` on a relay that does not check
subscriptions.

**Clients.** The agent maps `402` to an error of its own, never retried:
it logs « abonnement requis : ouvrez Clavix Approve sur l'iPhone », and
for 30 seconds fails further requests at once without asking the relay
again (a proxy in front may ban an address after a burst of 4xx). It maps
`403 machine_limit` likewise.

Team licences (sold on the website) will be another kind of entitlement
linked to channels the same way; not implemented.

## Revocation

`POST /api/ch/{ch}/revoke` revokes, with the caller's own token:

| Token | Body | Revokes |
|---|---|---|
| agent | `{}` | the whole channel |
| agent | `{"signer": id}` | that device (`unknown-signer` if it is not there) |
| signer | `{}` | the calling device |

What goes with a device: its push subscription and the requests addressed
to it. A channel left without any device goes too. Long-polls on what was
revoked return `401`. It is a `POST` rather than a `DELETE` so that a proxy
allowing only `GET`, `POST` and `HEAD` lets it through. The answer is
`200 {"state": "revoked"}`; a channel that no longer exists answers `401`,
like a wrong token, so the relay does not tell who asks whether a channel
exists. A client therefore takes `401` on revocation as "already revoked".

- `clavix-agent unpair` revokes the whole pairing, `unpair --device ID`
  one device; then it updates its state file. When the relay cannot be
  reached it changes nothing, unless given `--local-only`. `clavix-agent
  pair` (without `--add`) revokes the pairing it replaces, once the new
  one is confirmed (best effort).
- The page's "Oublier cette machine" revokes this device, then forgets the
  pairing, keeping the SSH key and the pinned hosts; pairing again from
  the page revokes the replaced pairing (best effort). On a `401` while
  long-polling it says the machine was removed, and does not forget the
  pairing by itself: a proxy that dropped the `Authorization` header would
  otherwise erase it.

Revocation cuts the channel, not the key: a revoked device's SSH key still
opens every server whose `authorized_keys` lists it. Both ends say so.

## Approve mode

Implemented in the page (`web/lib/{pairing,protocol,signer,lock}.js`) and,
on the requester's side, in `web/lib/requester.js`, which the test
stand-in `tools/fake-desktop.mjs` runs; not yet in Clavix desktop nor in
`clavix-agent`, which stays in sign mode. In approve mode the requester holds
the SSH key and the signer only approves: it returns a signed "yes" that
the requester checks before signing with its own key. It is meant for
Clavix desktop ([`DESKTOP_APPROVAL.md`](DESKTOP_APPROVAL.md)), which takes
the agent's place on its own channel; "requester" below is that agent.
Everything not stated here is as in sign mode: sealed channel, relay API,
several devices, revocation.

A channel is in one mode for good, set at pairing; every device on it is
in that mode.

### Approval key

| Key | Held by | Use |
|---|---|---|
| Approval key, `ssh-ed25519` or `ecdsa-sha2-nistp256` | signer, usable only after user verification | signs approvals |

It is a key of its own: neither the SSH key of sign mode nor the
signer's Ed25519 identity key, which signs every sealed message and is
usable without user verification (an approval signed with it would prove
that the signer ran, not that the user verified). On the wire it is an
SSH public key blob, and a proof is an SSH signature blob, so both ends
reuse their SSH code and the format names its algorithm.

- The page holds an Ed25519 key, wrapped like the SSH key with
  `info = "clavix-approve/v1/approve-key-wrap"` and `aad` = its SSH
  public key blob; the PRF input is the same, so one user verification
  unlocks it.
- A native app may hold a P-256 key in a secure element (the iPhone's
  Secure Enclave offers only P-256), behind its own biometric control.
  On the iPhone the approval key is bound to the current biometric
  enrolment (`.biometryCurrentSet`), as the SSH key is: enrolling a new
  face or finger makes it unusable, and the phone must be paired again.
  Nothing changes on the servers, which never see the approval key.

The requester accepts no other key type.

### Pairing in approve mode

As in "Pairing", with `mode` = `"approve"` in the hello, in every MAC
and in the digits, so that a relay flipping the mode breaks a MAC. The
signer's answer carries `approve` = `b64u(approval key's SSH public key
blob)` in place of `key`; that blob is the `key blob` of the answer MAC
and of the digits. The requester accepts only an answer with `approve`,
of an accepted type; a sign-mode agent finds no `key` and refuses it.
Adding a device (`POST …/pair/open`) sends an approve-mode hello. The
vectors in `testdata/pairing.json` cover both modes.

### Approval request (requester → signer)

Relay envelope and header as for a sign request (header kind `request`:
the relay does not learn the mode). Content:

```
{ t: "approve", id, iat, exp,
  key:     b64u(SSH public key blob the requester would sign with),
  keyName: key comment,                          unverified
  data:    b64u(bytes the requester would sign),
  flags, binds, caller, agent, hints }           as in a sign request
```

**Telling requests apart.** Every request content carries `t`: `"sign"`
in sign mode (it always has), `"approve"` here. A signer acts only on the
`t` of the mode it was paired in, and answers any other request with
`denied`, reason `malformed`, as signers already do for anything but
`"sign"`. A requester sends `"approve"` only on an approve-mode channel.

The signer checks it as a sign request ("Sign request", steps 1 to 4),
except that in step 1 the user-auth request must be made with the key
named in `key`, not with a key of its own, and may use `ssh-ed25519`,
`ecdsa-sha2-nistp256`, `ecdsa-sha2-nistp384`, `ecdsa-sha2-nistp521`,
`rsa-sha2-256` or `rsa-sha2-512`, the algorithm matching the key. It
shows the destination as in sign mode, and the key's comment and
fingerprint labelled as reported by the requester.

### Approval response (signer → requester)

Sealed, header kind `response`:

```
{ t: "approved", id, req, proof: b64u(SSH signature blob) }
{ t: "denied",   id, req, reason }               as in sign mode
```

`req` is the same in both modes:
`b64u(SHA-256(the request's msg))`, where the hashed bytes are the `msg`
field exactly as the relay lists it, that is the base64url text itself
(ASCII), not the bytes it decodes to. The requester hashes the `msg` it
posted.

`proof` is a complete SSH signature, `string(algorithm) || string(blob)`,
made with the approval key over

```
"clavix-approve/v1 approve" || string(channel) || string(signer id) || string(id) || string(digest)
```

where the first 25 bytes are that ASCII text with no length in front,
`channel`, `signer id` and `id` are the bytes of their lowercase hex text,
and `digest` is the 32 raw bytes of the SHA-256 above (not its base64url
form). For `ssh-ed25519` the blob is the Ed25519 signature of those bytes
(RFC 8709); for `ecdsa-sha2-nistp256` it is `mpint(r) || mpint(s)` of an
ECDSA P-256 signature over their SHA-256 (RFC 5656). Since the digest
covers the whole request, the proof names the data, key and bindings
that were shown.

The bare prefix keeps a proof apart from what an SSH key signs
elsewhere: a user-auth request starts with `string(session id)`, whose
first four bytes are a small length, and an `SSHSIG` blob with the bytes
`SSHSIG`; a proof starts with `clav`. Neither can be taken for the other.

The requester checks the sealed envelope, `id` and `req` as in sign mode,
then `proof` under the approval key recorded for that signer, and only
then signs. Vectors: `testdata/approve-proof.json`, one per key type,
made by `tools/approve-vectors.mjs` and checked with OpenSSL by
`tools/approve-vectors-check.sh`. An ECDSA signature differs on every run:
verify the vector, do not reproduce it.

### Withdrawing a request

There is no cancel message. When the request is settled elsewhere (the
local dialog answered first, or it timed out), the requester withdraws it
with `POST /api/ch/{ch}/requests/{id}/cancel`, as the pickup rule does.
No new relay entry is created and the signer sends nothing back: the
request leaves the signer's pending list, so its long-poll (whose `known`
no longer matches) returns and it drops the request. An answer posted
meanwhile gets `expired` from the relay; one that got through first is
ignored by the requester, which no longer waits for it. The relay learns
that a request was withdrawn, as it already does with pickup.

Withdrawing a notification already shown by a push service is the
relay's and the app's business, not part of this format.

## Agent behaviour worth knowing

- It refuses a plain `publickey` login (OpenSSH before 8.9 on either end)
  before contacting anyone, and logs why.
- Default expiry 90 s (`--timeout`), under sshd's `LoginGraceTime`.
- At most 4 requests wait at once; after a denial, requests fail
  immediately for 5 s; after a `402` (subscription required), for 30 s.
- It contacts the relay only while one of its own requests is pending.
- It logs one line per request: host key fingerprint, outcome, seconds
  waited.
- With several devices, see "Several devices" for the order of the keys
  and the pickup rule.
