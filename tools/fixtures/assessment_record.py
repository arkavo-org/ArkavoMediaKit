#!/usr/bin/env python3
"""Writes Tests/ArkavoMediaKitTests/Fixtures/AssessmentRecord, or the directory named as the argument.

Key-envelope manifests that carry an assessment record as a TDF assertion and a device signature in the sealed
envelope, for tests of a license service. It shares no code with the package, whose AssessmentRecordFixtureTests checks
that both make the same bytes. It needs only the standard library and always writes the same files.

Every key is derived from a label below. They are throwaway test keys and protect nothing.
"""
import base64
import hashlib
import hmac
import json
import pathlib
import sys

PROFILE = "urn:arkavo:fairplay:key-envelope:1"
SCHEMA = "urn:arkavo:creator:assessment-record:2"
CATEGORY = "https://arkavo.net/attr/content-category/value/"
APP_ID = "TEAMID1234.com.example.recorder"
KAS_URL = "https://kas.example.com"
UUID = "6a1d2c3b-4e5f-4a6b-8c7d-9e0f1a2b3c4d"
OTHER_UUID = "0f3c2a1b-5d6e-4f70-8a9b-c1d2e3f4a5b6"
MAXIMUM_PAYLOAD = 2_097_180
SHARED_PAYLOAD = "valid-none/0.payload"


def derive(label, count):
    return hashlib.sha512(f"arkavo test vector: {label}".encode()).digest()[:count]


DEK = derive("dek", 32)
VIDEO_KEY = derive("video key", 16)
IV = derive("iv", 16)
# ML-KEM encapsulation is random, so the DEK was wrapped once, with this package, to the ML-KEM-1024 key whose 64-byte
# FIPS 203 seed is derive("envelope key", 64). The id is that key's.
ENVELOPE_KEY_ID = "371215cd958ed52ffdce623a3b4d0a65"
WRAPPED_DEK = (
    "MIIGYoCCBiA6lOUZF8F1yucbgAsedki/BifH6c+yDw/PUXS/wPBGvOEL3q5PaWl5ArSrkfpJfA9DIpFqa21gG8e05H0PMxjhgNR0CBeYfGBccr"
    "FaCRGfZUivEP0Yk6kThWFCI87GZ+JqH6lU3/nMeDtBwLFIO7MVG469LP/MFnDg/0IdVRbVjqiuauTSau1dqLYPNLNdeAfBuxA87HkylmzDBQM0"
    "sjYdFNfs9BTGK4EPxzc2/hRHcds3ojrLgl2ne3lXegEEacAs4ReGw62HKQyY+VIhj06N5aIRsiRgJbuxZ3ugJOjV1FIak9Ra8xrWkSOGGlQI3g"
    "0+LEB5UjqzqTO4AUg6UkmRnGZYhOrJ7vrQ0/8frw/P8NTI1vKdk+jyKxdqI4H2nKf/Z0lE2aebWhH1otQYnq19Wmb7SBTw/zLk9qEXNUqwh69b"
    "5ZeGmWHjM5QqGIekyGyJtUoY7ebt/j2qdFbNrSpOcZX/HgZ6ErZajs8V0hCRP7M2KqHa7dSh3T1coBwHLDres7vVri+aM0YexTUS8ZUPBMEYZV"
    "o/AJEX1TZumM6GGpz9Tl8cqugzV4xmzOl/hCrwS3b1Kjv9LQrC3tAPRcz8Jry2KHZxbmeW7+972mC7fGY6TlGbnLv+YqEzKIdMfH/y9qgdXkmF"
    "Qeu4c/5XpDZa+LW5U+HMTX1KZo2uCUZOYwNLJOpe6F9kZEf1J78vU3kM3ewBEZH4vZpiS+/WQibHHG80nZ0YoNGA5qxX0WuzScL6WlbcC2VEE7"
    "ZQMErgy5V4S/GTf3Nto41qoj/9b1TuGWcfGEQpjlG+ukT6lI0SMAa3LInt3bO4qxaEIpgP68zktaieDSugk2/5v6ARi4P3o0RESJMCjpgWOpDn"
    "OK7CXIDm621oBc+2EINXlyb9vjt8DtLsAv6xxR+MAm772V0BnC/rm8hRoGDiVCgsZtvVI1yRfVCULTuwBLyuFu55QYiGxjxqqI4qXO4OjW5X03"
    "J7ihv/QLSrdS9ZKDf3QWZy64TF3ROxtlDKpHsmzfeS8CNvhLVJ2PmTrlRy66yPfLTooG+/zVb1M5GqgveaKdYqgOcDpXVR4hBT36R/NAWKorM6"
    "exNgmJv341zUHWACysVAS1U9G42C2/JK8r/Gg+H+tx9j+4lF858VcG6vKIzxxca0qHizkXjvJWn7JHdvZSHXSmaHEnHFE1mXphSXe1V7hWCEmS"
    "NHoYkTxlj2zSU3c7ZaRX2GCxW/cBzY0K80XG79uuZlSEmhMQIAWjb3b7EFJEl867J1VCopHLrxnqG3lsrfcQX08ycTCpFXoewqCPr00ggMaa8G"
    "B8F1WqmRB9gzuwU2ORTRpYn6M+OlL9YHiee94FCjqLnMGmXZpXtVrTkORAtEu8aKCsZUeVo6GxH9TxJhaaKQjo8+4XUHZHumWiyWTVsI5ycwej"
    "tFUnIyvRuBmeh6+xqRoNFg71iU6ByvFG0x2ABYBYFFTQD/uxCxEwdhqO5eBqPHgsjN8UeZ6Sckuhhc9Fu4hKKoWisdsj08iRHe9QQjAPZgTmRw"
    "18OBZdPFiArZtbB4OOTsDDt2OfC3py7D4shJVtS04tMKP4J+o7xnJWa1ypwOCcJ3k4So+cIv6JSefLHWvL7UXwcluLJS2nJdBGaMpDMFp99Uc/"
    "aAZTAUvSvPca6wPEIYSvHvliy/0+twUCORvTsu1QOLYQYf5TMDnxeAp9dUQE4+Bu6uywEKzpXWnfc+9Whdu7Zp6z34+r7Q7K4BI0O3OdzpmHDD"
    "JS++004XqC2gkgJF+qmgkM2K/Z51yjmNHdt8EBc/051hHUJOvpl2tXnSpxj3dVdcZk6bFxEA8khxJoCBNecneM0hfHhcMEH3Zu7gKhvokEW5kn"
    "N66qRFmZiO4FD0LomoSyjU95ZsupKlu563SpV58ONSi+829K4IeJOPBHRvKNdR+vRwEeU5MsTuJTLyH+CDhBy7oXR66BbyqG28Dtfxi8KEyCc0"
    "+wHsaWvkN5R0rrdbgQcs9XU4kC305lAhAD253NGUhXXASImshhuB6GvY+6G56uq5KBAncrpQMNTiTiTqnpt4eLW+5mVlNYFuHn3m42jhv8PPOi"
    "REYDzfSDpfS4E8QZtNfSNsn/gSq5rAkwoREPkCzagBNDKt2RK9hpzBkj4i7euVP4IFF12XNBzPQXIDYN80P1VWftgMgffj"
)


def sha256(data):
    return hashlib.sha256(data).digest()


def mac(key, data, digest="sha256"):
    return hmac.new(key, data, digest).digest()


def b64(data):
    return base64.b64encode(data).decode()


def b64url(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def compact(value):
    """JSON with sorted names and no whitespace. For the strings here it is RFC 8785 as well."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


# --- AES-256-GCM (NIST SP 800-38D) ---

def _aes_tables():
    exp, log, value = [0] * 255, [0] * 256, 1
    for power in range(255):
        exp[power], log[value] = value, power
        value ^= (value << 1) ^ (0x11B if value & 0x80 else 0)
        value &= 0xFF
    box = []
    for byte in range(256):
        inverse = exp[-log[byte] % 255] if byte else 0
        box.append(0x63 ^ inverse ^ (inverse * 0x101 >> 7 & 0xFF) ^ (inverse * 0x101 >> 6 & 0xFF)
                   ^ (inverse * 0x101 >> 5 & 0xFF) ^ (inverse * 0x101 >> 4 & 0xFF))
    return box


SBOX = _aes_tables()


def aes256(key, block):
    words = [list(key[i:i + 4]) for i in range(0, 32, 4)]
    constant = 1
    for i in range(8, 60):
        word = list(words[-1])
        if i % 8 == 0:
            word = [SBOX[b] for b in word[1:] + word[:1]]
            word[0] ^= constant
            constant <<= 1
        elif i % 8 == 4:
            word = [SBOX[b] for b in word]
        words.append([a ^ b for a, b in zip(words[i - 8], word)])
    keys = [sum(words[i:i + 4], []) for i in range(0, 60, 4)]
    double = lambda b: (b << 1 ^ (0x11B if b & 0x80 else 0)) & 0xFF
    state = [a ^ b for a, b in zip(block, keys[0])]
    for number in range(1, 15):
        state = [SBOX[state[(i + 4 * (i % 4)) % 16]] for i in range(16)]
        if number < 14:
            mixed = []
            for c in range(0, 16, 4):
                column = state[c:c + 4]
                every = column[0] ^ column[1] ^ column[2] ^ column[3]
                mixed += [column[r] ^ every ^ double(column[r] ^ column[(r + 1) % 4]) for r in range(4)]
            state = mixed
        state = [a ^ b for a, b in zip(state, keys[number])]
    return bytes(state)


def seal(key, plaintext):
    """nonce || ciphertext || tag. The nonce comes from the plaintext, so no two payloads share one."""
    nonce = sha256(b"nonce" + plaintext)[:12]
    block = lambda counter: aes256(key, nonce + counter.to_bytes(4, "big"))
    stream = b"".join(block(2 + i) for i in range((len(plaintext) + 15) // 16))
    ciphertext = bytes(a ^ b for a, b in zip(plaintext, stream))
    subkey, value = int.from_bytes(aes256(key, bytes(16)), "big"), 0
    padded = ciphertext + bytes(-len(ciphertext) % 16) + (8 * len(ciphertext)).to_bytes(16, "big")
    for i in range(0, len(padded), 16):
        factor, value, product = subkey, value ^ int.from_bytes(padded[i:i + 16], "big"), 0
        for bit in range(127, -1, -1):
            if value >> bit & 1:
                product ^= factor
            factor = factor >> 1 ^ (0xE1 << 120 if factor & 1 else 0)
        value = product
    tag = bytes(a ^ b for a, b in zip(value.to_bytes(16, "big"), block(1)))
    return nonce + ciphertext + tag


# --- ECDSA P-256 with SHA-256, deterministic (RFC 6979) ---

P = 2**256 - 2**224 + 2**192 + 2**96 - 1
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
G = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
     0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)


def add(a, b):
    if a is None or b is None:
        return a or b
    if a[0] == b[0] and (a[1] + b[1]) % P == 0:
        return None
    slope = ((3 * a[0] * a[0] - 3) * pow(2 * a[1], -1, P) if a == b else (b[1] - a[1]) * pow(b[0] - a[0], -1, P)) % P
    x = (slope * slope - a[0] - b[0]) % P
    return x, (slope * (a[0] - x) - a[1]) % P


def multiply(scalar, point):
    result = None
    while scalar:
        if scalar & 1:
            result = add(result, point)
        point, scalar = add(point, point), scalar >> 1
    return result


def ecdsa(private, message):
    """The DER signature of SHA-256(message)."""
    digest = sha256(message)
    seed = private.to_bytes(32, "big") + (int.from_bytes(digest, "big") % N).to_bytes(32, "big")
    value, key = b"\x01" * 32, bytes(32)
    for marker in (b"\x00", b"\x01"):
        key = mac(key, value + marker + seed)
        value = mac(key, value)
    value = mac(key, value)
    # RFC 6979 tries again for a value out of range, a chance of 1 in 2**32.
    nonce = int.from_bytes(value, "big")
    assert 0 < nonce < N
    r = multiply(nonce, G)[0] % N
    s = pow(nonce, -1, N) * (int.from_bytes(digest, "big") + r * private) % N
    integers = b"".join(b"\x02" + bytes([len(i)]) + i for i in (v.to_bytes(v.bit_length() // 8 + 1, "big") for v in (r, s)))
    return b"\x30" + bytes([len(integers)]) + integers


def public_key(private):
    x, y = multiply(private, G)
    return b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")


DEVICE_KEY = int.from_bytes(derive("device key", 32), "big") % N
DEVICE_PUBLIC_KEY = public_key(DEVICE_KEY)
OTHER_KEY_ID = b64(sha256(public_key(int.from_bytes(derive("other device key", 32), "big") % N)))


# --- An App Attest assertion ---

def cbor(value):
    """The CBOR of an unsigned integer under 24, a byte string, a text string or a map, in the order given."""
    if isinstance(value, int):
        return bytes([value])
    major, count = {bytes: (0x40, len(value)), str: (0x60, len(value)), dict: (0xA0, len(value))}[type(value)]
    head = bytes([major + count]) if count < 24 else bytes([major + 24, count])
    if isinstance(value, dict):
        return head + b"".join(cbor(name) + cbor(member) for name, member in value.items())
    return head + (value.encode() if isinstance(value, str) else value)


def attest(record, policy, category, app_id):
    client_data_hash = sha256(b"arkavo-assessment-record-v2\n" + sha256(record) + sha256(policy))
    extensions = {} if category is None else {"apple_validation_category_01": category}
    # 0xC0 says attested credential data and extensions follow. As App Attest writes it, only the extensions do.
    data = sha256(app_id.encode()) + b"\xC0" + (7).to_bytes(4, "big") + cbor(extensions)
    nonce = sha256(data + client_data_hash)
    return cbor({"signature": ecdsa(DEVICE_KEY, nonce), "authenticatorData": data})


# --- A package ---

def record(categories, config="config"):
    return compact({"categories": categories, "configDigest": b64url(derive(config, 32)), "coverage": "complete",
                    "schema": SCHEMA})


def policy(values, uuid):
    names = ["master.m3u8", "video-init.mp4", "video-segment0.m4s", "video.m3u8"]
    return compact({
        "arkavo:components": [{"id": "video", "kind": "video",
                               "keyBinding": b64(mac(VIDEO_KEY, b"arkavo:fps:component:v1:video"))}],
        "arkavo:fpsProfile": PROFILE,
        "arkavo:media": [{"name": name, "sha256": b64(derive(name, 32))} for name in names],
        "arkavo:mediaIVs": {"video": b64(IV)},
        "body": {"dataAttributes": [{"attribute": CATEGORY + value} for value in values], "dissem": []},
        "uuid": uuid,
    })


def assertion(value, tag, identifier="assessment", schema=SCHEMA, key=DEK, algorithm="HS256"):
    member = {"id": identifier, "type": "other", "scope": "tdo", "appliesToState": "unencrypted",
              "statement": {"format": "string", "schema": schema, "value": value.decode()}}
    digest = sha256(compact(member))
    signed = b64url(compact({"alg": algorithm, "typ": "JWT"})) + "." + b64url(
        compact({"assertionHash": digest.hex(), "assertionSig": b64(tag + digest)}))
    signature = {"HS256": lambda: mac(key, signed.encode()), "HS512": lambda: mac(key, signed.encode(), "sha512"),
                 "none": lambda: b""}[algorithm]()
    member["binding"] = {"method": "jws", "signature": signed + "." + b64url(signature)}
    return member


def package(values=(), marks=("none",), signed_record=None, signed_uuid=UUID, category=b"\x02\0\0\0", app_id=APP_ID,
            signature=lambda member: member, media_key=VIDEO_KEY, assertions=lambda value, tag: [assertion(value, tag)]):
    """The manifest and payload of one package, each argument one part of it."""
    value, policy_json = record(list(values)), policy(marks, UUID)
    device_signature = signature({
        "keyId": b64(sha256(DEVICE_PUBLIC_KEY)),
        "assertion": b64(attest(signed_record or value, policy(marks, signed_uuid), category, app_id)),
    })
    files = json.loads(policy_json)["arkavo:media"]
    envelope = {"profile": PROFILE, "assetId": UUID, "contentKeyId": UUID, "files": files,
                "tracks": [{"id": "video", "key": b64(media_key), "iv": b64(IV)}]}
    if device_signature is not None:
        envelope["deviceSignature"] = device_signature
    plaintext = compact(envelope)
    payload = seal(DEK, plaintext)
    tag, encoded_policy = payload[-16:], b64(policy_json)
    manifest = {
        "schemaVersion": "4.3.0",
        "payload": {"type": "reference", "url": "0.payload", "protocol": "zip", "isEncrypted": True,
                    "mimeType": "application/json"},
        "encryptionInformation": {
            "type": "split", "policy": encoded_policy,
            "keyAccess": [{"type": "mlkem-wrapped", "protocol": "kas", "url": KAS_URL, "kid": ENVELOPE_KEY_ID,
                           "wrappedKey": WRAPPED_DEK,
                           "policyBinding": {"alg": "HS256", "hash": b64(mac(DEK, encoded_policy.encode()))}}],
            "method": {"algorithm": "AES-256-GCM", "isStreamable": True, "iv": ""},
            "integrityInformation": {
                "rootSignature": {"alg": "HS256", "sig": b64(mac(DEK, tag))}, "segmentHashAlg": "GMAC",
                "segmentSizeDefault": MAXIMUM_PAYLOAD - 28, "encryptedSegmentSizeDefault": MAXIMUM_PAYLOAD,
                "segments": [{"hash": b64(tag), "segmentSize": len(plaintext), "encryptedSegmentSize": len(payload)}],
            },
        },
    }
    members = assertions(value, tag)
    if members:
        manifest["assertions"] = members
    return compact(manifest), payload


def changed(**members):
    """One valid assertion, changed after it was bound."""
    def build(value, tag):
        member = assertion(value, tag)
        for name, change in members.items():
            member[name] = change if name != "statement" else {**member["statement"], **change}
        return [member]
    return build


OTHER_RECORD = record([], "other config")

# (name, the check that refuses it or None, why, the package)
CASES = [
    ("valid-none", None, "No category: the record's list is empty and the policy's one value is `none`.", {}),
    ("valid-nudity-violence", None, "Both categories, in the record and in the policy.",
     {"values": ["nudity", "violence"], "marks": ["nudity", "violence"]}),
    ("changed-statement", "assertion-binding",
     "The record was replaced after the assertion was bound. The device signature is over the new record.",
     {"signed_record": OTHER_RECORD, "assertions": changed(statement={"value": OTHER_RECORD.decode()})}),
    ("changed-id", "assertion-binding", "The assertion's id was changed to `assessment-2` after it was bound.",
     {"assertions": changed(id="assessment-2")}),
    ("other-key", "assertion-binding", "The binding is keyed with another key than the DEK.",
     {"assertions": lambda value, tag: [assertion(value, tag, key=derive("other dek", 32))]}),
    ("alg-none", "assertion-binding", "The binding is an unsigned JWS, `alg: none`.",
     {"assertions": lambda value, tag: [assertion(value, tag, algorithm="none")]}),
    ("alg-hs512", "assertion-binding", "The binding is a correct HS512 JWS under the DEK. Only HS256 is allowed.",
     {"assertions": lambda value, tag: [assertion(value, tag, algorithm="HS512")]}),
    ("no-assertion", "assessment-count", "The manifest has no `assertions`.", {"assertions": lambda value, tag: []}),
    ("two-assessments", "assessment-count", "Two bound assessments, with the ids `assessment` and `assessment-2`.",
     {"assertions": lambda value, tag: [assertion(value, tag), assertion(value, tag, identifier="assessment-2")]}),
    ("duplicate-id", "assessment-count", "The same bound assessment twice, so two assertions with one id.",
     {"assertions": lambda value, tag: [assertion(value, tag)] * 2}),
    ("wrong-case-schema", "assessment-schema",
     "The statement's `schema` is `urn:arkavo:creator:Assessment-Record:2`. The record's own `schema` is right.",
     {"assertions": lambda value, tag: [assertion(value, tag, schema=SCHEMA.replace("assessment-r", "Assessment-R"))]}),
    ("categories-differ", "record-policy", "The record says `nudity` and the policy says `none`. The device signed both.",
     {"values": ["nudity"]}),
    ("other-recording", "signature", "The device signed the same record with the policy of another recording.",
     {"signed_uuid": OTHER_UUID}),
    ("category-3", "build-category", "The app was signed for development: the build category is 3.",
     {"category": b"\x03\0\0\0"}),
    ("category-missing", "build-category", "The authenticator data's extension map is empty.", {"category": None}),
    ("category-number", "build-category", "The build category is the CBOR number 2, not a 4-byte string.",
     {"category": 2}),
    ("other-app", "app-id", "The authenticator data starts with the hash of another app id.",
     {"app_id": "TEAMID1234.com.example.other"}),
    ("changed-key-id", "key-id", "`keyId` is another key's id. The signature is by the listed device key.",
     {"signature": lambda member: {**member, "keyId": OTHER_KEY_ID}}),
    ("no-device-signature", "device-signature", "The envelope has no `deviceSignature`.",
     {"signature": lambda member: None}),
    ("extra-member", "device-signature", "`deviceSignature` has a third member, `counter`.",
     {"signature": lambda member: {**member, "counter": "7"}}),
    ("changed-media-key", "media-key", "The envelope's video key is not the one the policy's `keyBinding` is of.",
     {"media_key": derive("other video key", 16)}),
]

README = """\
# Assessment record test files

Key-envelope packages (`urn:arkavo:fairplay:key-envelope:1`) with an assessment record in the manifest and a device
signature in the encrypted envelope, for tests of the license service's checks.

**Every key here is a throwaway test key, derived from a public label, and protects nothing.** The app id, the device
and the media are invented: the media inventory's digests are of no file.

`tools/fixtures/assessment_record.py` writes this directory, this file included, and always writes the same bytes. Change
it there. `AssessmentRecordFixtureTests` checks the files against the package's own code.

## Layout

- `expected.json`: `device` (`appId`, `keyId`, `publicKey`), and `cases`. Each case has a `name`, its files, a `result`
  (`accept` or `refuse`), the `check` that refuses it, and the `reason`. Paths are relative to this directory.
- `dek.hex`: the 32-byte DEK of every case, in hex.
- `<case>/manifest.json`: the TDF manifest.
- `<case>/0.payload`: the encrypted envelope (nonce, ciphertext, tag). A case without one uses `valid-none/0.payload`;
  `expected.json` names the file.

A refused case fails only the check it names, whichever order the checks run in. Without an assertion or a device
signature, the checks that read it have nothing to look at.

## Cases

| Case | Result | Check | Reason |
|---|---|---|---|
{cases}

## Keys

| Key | Value |
|---|---|
| Device public key (P-256, X9.62 uncompressed, base64) | `{public_key}` |
| Its `keyId`, base64(SHA-256(those 65 bytes)) | `{key_id}` |
| App id | `{app_id}` |
| ML-KEM-1024 envelope key id (`kid`) | `{kid}` |
| ML-KEM-1024 envelope private key (64-byte seed `d ‖ z`, hex) | `{seed}` |

## The assertion

`assertions[0]` has id `assessment`, type `other`, scope `tdo`, appliesToState `unencrypted` and a statement of format
`string` and schema `{schema}`. Its value is the record: sorted names, no whitespace.
`configDigest` is a SHA-256 as 43 characters of unpadded base64url.

The binding is OpenTDF's: a compact HS256 JWS keyed with the DEK, with the claims `assertionHash`, the hex SHA-256 of the
assertion's RFC 8785 JSON without `binding`, and `assertionSig`, base64(payload tag ‖ the 32 bytes of that SHA-256).

## The device signature

`deviceSignature` has exactly `keyId` and `assertion`, both padded standard base64. `assertion` imitates App Attest: the
CBOR map `{{signature, authenticatorData}}`, where

```
authenticatorData = SHA-256(app id) ‖ 0xC0 ‖ 4-byte counter ‖ CBOR {{"apple_validation_category_01": h'02000000'}}
clientDataHash    = SHA-256("arkavo-assessment-record-v2\\n" ‖ SHA-256(record bytes) ‖ SHA-256(decoded policy bytes))
nonce             = SHA-256(authenticatorData ‖ clientDataHash)
signature         = DER ECDSA P-256 with SHA-256, over the message nonce
```

**The nonce is the message, not the digest.** ECDSA with SHA-256 hashes it again, so the integer signed is
SHA-256(nonce). Apple's *Validating apps that connect to your server* says only that the signature "is valid for `nonce`".
A real macOS assertion verifies this way and not with the nonce as the digest. The same assertion has the flags `0xC0`
though no attested credential data follows, and the build category as a 4-byte string, lowest byte first.
"""


def main():
    root = pathlib.Path(__file__).resolve().parents[2] / "Tests/ArkavoMediaKitTests/Fixtures/AssessmentRecord"
    root = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else root
    shared, entries = None, []
    for name, check, reason, arguments in CASES:
        manifest, payload = package(**arguments)
        shared = shared or payload
        directory = root / name
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "manifest.json").write_bytes(manifest)
        own = name == "valid-none" or payload != shared
        if own:
            (directory / "0.payload").write_bytes(payload)
        entries.append({"name": name, "manifest": f"{name}/manifest.json",
                        "payload": f"{name}/0.payload" if own else SHARED_PAYLOAD, "dek": "dek.hex",
                        "result": "refuse" if check else "accept", **({"check": check} if check else {}),
                        "reason": reason})
    key_id = b64(sha256(DEVICE_PUBLIC_KEY))
    device = {"appId": APP_ID, "keyId": key_id, "publicKey": b64(DEVICE_PUBLIC_KEY)}
    (root / "expected.json").write_text(
        json.dumps({"device": device, "cases": entries}, indent=2, ensure_ascii=False) + "\n")
    (root / "dek.hex").write_text(DEK.hex() + "\n")
    rows = [f"| `{name}` | {'refuse' if check else 'accept'} | {f'`{check}`' if check else ''} | {reason} |"
            for name, check, reason, _ in CASES]
    (root / "README.md").write_text(README.format(
        cases="\n".join(rows), public_key=b64(DEVICE_PUBLIC_KEY), key_id=key_id, app_id=APP_ID, kid=ENVELOPE_KEY_ID,
        seed=derive("envelope key", 64).hex(), schema=SCHEMA))


if __name__ == "__main__":
    main()
