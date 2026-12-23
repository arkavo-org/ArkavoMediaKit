# FairPlay key-envelope profile

`FMP4RecordingProtectionService.protectVideo` packages CBCS HLS as extra ZIP entries
alongside a standard OpenTDF 4.3 encrypted payload.

**Behaviour change: this profile is now the default.** `protectVideo` used to write
`.legacyV2` when the caller named no profile. A caller whose viewers or KSM don't
support key envelopes must now pass `profile: .legacyV2`. A caller that passes
`kasPublicKeyPEM` and no profile must pass the ML-KEM-1024 envelope key, or name
`.legacyV2`: the platform KAS RSA key is refused. Legacy v2 is a custom FairPlay
manifest, not an interoperable TDF payload.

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

A package signed by the creator's device has one more member, `deviceSignature` (see
below).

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

## Device signature

`protectVideo(..., deviceSignature:)` has the creator's device sign the package:

```swift
let package = try await service.protectVideo(videoURL: url, policyJSON: policy) { policyDigest in
    let assertion = try await DCAppAttestService.shared.generateAssertion(keyId, clientDataHash: hash(policyDigest))
    return .init(keyId: keyId, assertion: assertion)
}
```

The closure is called once. It gets the 32-byte SHA-256 of the final policy's bytes, those
whose base64 is the manifest's `encryptionInformation.policy`. At that point the DEK does
not exist yet. The result goes in the encrypted payload, which only the license service
reads:

```json
"deviceSignature": {"keyId": "<base64 32 bytes>", "assertion": "<base64>"}
```

- Exactly these two members, both canonical padded standard base64. `keyId` is of 32
  bytes and `assertion` is not empty. Together they take at most 4,096 characters, so an
  assertion has at most 3,039 bytes. Anything else throws
  `FairPlayKeyEnvelope.DeviceSignatureError`. The package does not read or verify them.
- Neither value is in the manifest, a log or an error.
- Without the closure there is no `deviceSignature` member.
- An error from the closure, or cancelling the task while it runs, ends the protection and
  leaves no file.
- With `.legacyV2` the closure is refused before any work.

A license service must know the member before packages carry it: one that refuses unknown
envelope members refuses the whole package.

## The video that was checked

An app that checks a recording and then protects it reads the file twice, and another
program can change it in between. `RecordingVideoDigest` hashes the video each of them
actually reads:

1. The app reads the compressed samples of `digest.track` and gives each buffer to
   `update(with:)`, which returns the bytes it hashed. The app checks the pictures in those
   bytes.
2. It passes `finalize()` as `protectVideo(..., expectedVideoDigest:)`. The packager
   hashes the same copy of each sample that it encrypts, and throws
   `RecordingVideoDigest.Error.mismatch` for another video, before the device signs.

A recording with several video tracks, or several formats in its track, is refused on both
sides. Without `expectedVideoDigest` the first track is packaged, as before. The digest does
not cover the sound. Its byte format is in the documentation of `RecordingVideoDigest`, and
`RecordingVideoDigestTests` locks it.

**Which samples a package holds.** It holds every sample that an `AVAssetReaderTrackOutput`
with nil `outputSettings` returns, in that order. The package has no edits of its own, so it
shows all of them, one after another at their own durations:

| Source edit | In the package |
|---|---|
| Starts between two sync samples | Also samples from the sync sample before the start, though the source hides them. The reader may leave out those no later picture needs. |
| Ends among B-frames | Also the samples after the end that the last pictures need, though the source hides them. |
| Cuts out the middle | Nothing of the cut, but for those two kinds. The parts follow each other. |
| Shows media again | Those samples again, with their own lead-in. |
| Changes the speed | Its samples at their original speed. |
| Empty | Nothing: the gap is closed. |

Where two edits meet between sync samples, the reader may go back to the sync sample and
return some samples again, even when both edits together show all the media, as with a
change of speed or a gap. The package then shows those samples twice.

A reader that decodes never outputs the hidden pictures
(`kCMSampleAttachmentKey_DoNotDisplay`). An app that checks only its output leaves
pictures unchecked that the package shows, so it must decode every compressed sample.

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

`swift test --filter 'FairPlayKeyEnvelopeTests|FairPlayAssertionsTests|FairPlayDeviceSignatureTests|RecordingVideoDigestTests|AssessmentRecordFixtureTests|FairPlayEnvelopeKeyTests|TDFContentKeyDelegate|FairPlayComponentsTests'`
covers the ML-KEM-1024/AES-GCM round trip, policy/root/assertion bindings, the device
signature and video digest, ciphertext and media
mutation, encrypted payload transport, fail-closed missing payload, a real
synthetic video+AAC packaging run, and the envelope-key fetch against stubbed
responses. To export test-only archives and keys:

```sh
ARKAVO_ENVELOPE_FIXTURE_DIR=/tmp/arkavo-envelope-fixture swift test --filter FairPlayKeyEnvelopeTests
```

`Tests/ArkavoMediaKitTests/Fixtures/AssessmentRecord` has fixed packages for a license
service's tests, accepted and refused, with a device signature. Its README describes them.

The exported fixtures use fresh disposable cryptographic keys. They contain no production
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
