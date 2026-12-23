# FairPlay key-envelope profile

The opt-in `FMP4RecordingProtectionService.protectVideo(..., profile: .keyEnvelope)`
packages CBCS HLS as extra ZIP entries alongside a standard OpenTDF 4.3 encrypted
payload. The default remains `.legacyV2` until clients and the KSM support this
profile. Legacy v2 is a custom FairPlay manifest, not an interoperable TDF payload.

The discriminator is `urn:arkavo:fairplay:key-envelope:1`, independent of the
OpenTDF `schemaVersion: "4.3.0"`. New archives contain `manifest.json`, the payload
entry, and the unchanged profile-v2 HLS filenames and per-component `skd://uuid/id`
URIs. The KAO's `kid` names the envelope key the DEK is wrapped to (see below).

The payload entry is the one the manifest's `payload.url` names (`type: reference`,
`protocol: zip`, `isEncrypted: true`), as in the OpenTDF payload reference, which
gives `0.payload` only as an example. The writer names it `0.payload`
(`FairPlayKeyEnvelope.payloadName`). Readers locate it by `payload.url`
(`FairPlayKeyEnvelope.payloadEntryName(ofManifestJSON:)`) and admit any name
`FairPlayKeyEnvelope.isPayloadEntryName(_:)` accepts: one root-level entry, non-empty,
not `.` or `..`, without `/` or `\`, not `manifest.json` and not a served HLS name. Any
other reference throws `invalidPayloadReference`. Neither the policy binding, the root
signature nor the segment hash covers the descriptor, so the name is not bound.

One random 32-byte DEK is wrapped with ML-KEM-1024 in a single KAO of `type:
"mlkem-wrapped"` (`protocol: kas`, the KAS `url`, the envelope key's `kid`). Its
`wrappedKey` is base64 of the 1,638-byte DER `MLKEMWrappedKey ::= SEQUENCE { [0]
1,568-byte ML-KEM ciphertext, [1] nonce ‖ AES-256-GCM ciphertext ‖ tag }`, made by
OpenTDFKit's `TDFCrypto.wrapSymmetricKeyWithMLKEM1024`; the ML-KEM shared secret is the
AES-256-GCM key. New packages are never RSA-wrapped. Packages made before the ML-KEM
cutover carry a `type: "wrapped"` (RSA-OAEP-SHA1) KAO; players still admit them, and
the license service opens them with its retired RSA key. Each media track
keeps its own independent 16-byte CBCS key. No track key appears in a KAO or in
public metadata. `encryptedMetadata` is omitted. The KAO policy binding is
base64(HMAC-SHA256(DEK, UTF8(base64(policyJSON)))).

The payload is one AES-256-GCM segment: 12-byte nonce, ciphertext, 16-byte tag.
`segmentHashAlg` is `GMAC`; the segment hash is base64(tag). The root signature is
base64(raw HMAC-SHA256(DEK, tag)), with `alg: HS256`. Segment defaults are 2097152
plaintext and 2097180 encrypted bytes; the segment records its actual sizes. The
payload is capped at 2097180 encrypted bytes. `method.iv` is empty; media IVs are
separate from the GCM nonce.

The bound policy preserves `arkavo:components` from profile v2 and adds:

```json
{
  "arkavo:fpsProfile": "urn:arkavo:fairplay:key-envelope:1",
  "arkavo:media": [{"name": "master.m3u8", "sha256": "<base64 SHA256 of exact archived bytes>"}],
  "arkavo:mediaIVs": {"video": "<base64 16 bytes>", "audio": "<base64 16 bytes>"}
}
```

The inventory includes every HLS file, sorted by filename, at most 8191 entries.
Only `master.m3u8`, `video.m3u8`, `audio.m3u8`, `<id>-init.mp4` and
`<id>-segmentN.m4s` are allowed (`id` video/audio, canonical N from 0 through4092).
Neither the manifest nor payload is served as media. Reserved policy members
cannot be supplied by the caller.

Decrypted payload shape:

```json
{
  "profile": "urn:arkavo:fairplay:key-envelope:1",
  "assetId": "<policy uuid>",
  "contentKeyId": "<policy uuid>",
  "tracks": [{"id": "video", "key": "<base64 16 bytes>", "iv": "<base64 16 bytes>"}],
  "files": [{"name": "master.m3u8", "sha256": "<base64 SHA256>"}]
}
```

Since 0.7.0 `assetId` is the policy uuid, the Policy ID, which is the protected
item's one identifier. The license service requires it to be present, non-empty and
at most 1,024 UTF-8 bytes; packages from earlier releases carry the caller's
recording id there, which nothing reads. `files` equals the policy inventory. Tracks follow the component list (video,
then optional audio), and their IVs equal `arkavo:mediaIVs`. The KSM verifies the
policy binding, root and segment integrity, decrypts the payload, verifies all
cross-bindings and per-component key bindings, then issues a CKC for the selected
component. General viewer rewrap access must not be granted to this DEK.

The FairPlay request adds `tdfPayload: base64(payload entry)` alongside the existing
`tdfManifest`, `component`, `spcData`, `sessionId` and `assetId` fields. Client
`FairPlayManifestProtocol.tdfPayload` defaults to nil for existing implementations.
A marked profile without its payload, or malformed envelope, fails before HTTP.
Players call `FairPlayKeyEnvelope.validateManifest` and `verifyInventory` before
playback; `verifyInventory` takes every entry but `manifest.json` and the payload
entry. Public checks alone cannot authenticate the policy: the KSM validates its
secret bindings before returning the CKC. Only the KSM decrypts track keys.

## Assertions

`protectVideo(..., profile: .keyEnvelope, assertions:)` adds TDF assertions to the
manifest:

```swift
TDFAssertion(id: "statement-1", type: "other", scope: "payload", appliesToState: "encrypted",
             statement: .init(format: .init(rawValue: "json"), schema: "urn:example:1", value: .string(json)))
```

The package writes each `binding`: `method: "jws"` and, as `signature`, a compact HS256
JWS keyed with the DEK, as the OpenTDF SDKs write and verify it. Its claims are
`assertionHash`, the hex SHA-256 of the assertion's RFC 8785 JSON without `binding`, and
`assertionSig`, base64(payload segment tag ‖ the raw 32 bytes of that SHA-256). Without
assertions the manifest has no `assertions` member.

Refused with `FairPlayKeyEnvelope.AssertionError`, before any other work:

- what OpenTDF readers would not all hash the same way: an absent or empty `id`, `type`,
  `scope`, `appliesToState`, `format` or `value`, an empty `schema`, and a statement value
  that is not a string (put JSON in a string);
- a repeated `id`, and a `binding` from the caller;
- an `assertions` member over 256 KiB, bindings included;
- any profile but `.keyEnvelope`.

A manifest that assertions take over 2 MiB, the most the license service accepts, is
refused once it is built. Only a caller's policy of hundreds of KiB makes one.

`FairPlayKeyEnvelope.assertions(ofManifestJSON:)` reads them, and `validateManifest`
requires that it can. Neither verifies a binding: that takes the DEK, which players
never have.

## Getting the wrapping key

The DEK is wrapped to the license service's envelope key, a KSM-only ML-KEM-1024 key. It is
never the platform KAS key: the license service refuses an envelope wrapped to that,
and the packager never falls back to it. The service publishes the key
unauthenticated, below the KAS server root (`kasURL`, e.g. `https://platform.arkavo.net`):

```
GET <kasURL>/media/v1/envelope-key
200 {"kid": "<32 lowercase hex>", "alg": "ML-KEM-1024", "publicKey": "-----BEGIN PUBLIC KEY-----..."}
```

`publicKey` is a SubjectPublicKeyInfo PEM with OID 2.16.840.1.101.3.4.4.3
(id-alg-ml-kem-1024). `kid` is the first 32 lowercase hex characters of SHA-256 over the key's
SubjectPublicKeyInfo DER. The license service picks the unwrapping key by it, so the
packager writes it on the KAO. The service answers 503 when the profile is turned off.

With no `kasPublicKeyPEM`, `.keyEnvelope` fetches this key. It requires HTTP 200,
`alg: ML-KEM-1024`, a non-empty `kid`, an ML-KEM-1024 public key and a `kid` that
matches it, and otherwise throws `FairPlayEnvelopeKeyError`; an `RSA-OAEP` answer is
refused. It writes the fetched `kid` unless the caller passes `kasKeyID`, which wins.
A caller that passes `kasPublicKeyPEM` must pass this key (an RSA key is refused); it
is used as given, nothing is fetched, and the KAO names the caller's `kasKeyID` or
else the `kid` derived from the key.
`.legacyV2` still fetches the platform KAS key (`kas/v2/kas_public_key`) and never
this one.

To check a `kid`:

```sh
curl -s https://platform.arkavo.net/media/v1/envelope-key | jq -r .publicKey \
  | openssl pkey -pubin -outform DER | shasum -a 256 | cut -c1-32
```

## Verification

`swift test --filter 'FairPlayKeyEnvelopeTests|FairPlayAssertionsTests|FairPlayEnvelopeKeyTests|TDFContentKeyDelegate|FairPlayComponentsTests'`
covers the ML-KEM-1024/AES-GCM round trip, policy/root/assertion bindings, ciphertext and media
mutation, encrypted payload transport, fail-closed missing payload, a real
synthetic video+AAC packaging run, and the envelope-key fetch against stubbed
responses. To export test-only archives and keys:

```sh
ARKAVO_ENVELOPE_FIXTURE_DIR=/tmp/arkavo-envelope-fixture swift test --filter FairPlayKeyEnvelopeTests
```

These fixtures use fresh disposable cryptographic keys. They contain no production
credentials. `test-kas-private.pem` is the disposable ML-KEM-1024 envelope private key
as a PKCS#8 `PRIVATE KEY` PEM in the seed-only form (the 64-byte FIPS 203 seed
`d ‖ z`, tagged `[0]`, as Go `crypto/mlkem` writes it); its last 64 DER bytes are the
seed. `test-dek.bin` is the unwrapped 32-byte DEK. Device FairPlay playback still requires an envelope-capable deployed
KSM and signed client; unit and cross-SDK decryption do not establish that result.

The pinned Go reference check is reproducible with:

```sh
ARKAVO_ENVELOPE_FIXTURE_DIR=/tmp/arkavo-envelope-fixture tools/interop/verify-opentdf-go.sh
```

It checks `IsValidTdf`, strict schema loading, key reconstruction/root integrity,
full payload decryption and rejection after ciphertext mutation. The test injects
the disposable unwrapped DEK at the SDK's internal seam; it does not contact a
KAS or establish a real authorization grant. Add `/two-tracks` to the fixture
path to test the generated AAC+video package.
