import CryptoKit
import Foundation
import OpenTDFKit

/// OpenTDF 4.3 payload containing FairPlay keys, decrypted only by the license service.
/// Media remains CBCS encrypted; the payload uses an independent 256-bit AES-GCM key.
public enum FairPlayKeyEnvelope {
    public static let profile = "urn:arkavo:fairplay:key-envelope:1"
    /// The payload entry `build` names in `payload.url`. Readers locate the payload by the manifest's
    /// `payload.url` (`payloadEntryName(ofManifestJSON:)`): OpenTDF gives `0.payload` only as an example.
    public static let payloadName = "0.payload"
    public static let maximumPayloadSize = 2_097_180
    public static let maximumFiles = 8_191
    /// The key access object type `build` writes: the DEK wrapped to the license service's ML-KEM-1024 envelope key.
    static let keyAccessType = "mlkem-wrapped"
    /// The key access object type of packages made before the ML-KEM cutover (RSA-OAEP). The license service still
    /// opens them; `build` never writes it.
    static let legacyKeyAccessType = "wrapped"
    /// The length of an `mlkem-wrapped` `wrappedKey` for a 32-byte DEK: the `MLKEMWrappedKey` DER.
    static let mlkemWrappedKeySize = 1_638

    public enum Error: Swift.Error, Equatable {
        case invalidInventory, reservedPolicyMember, oversizedPayload, invalidIV, invalidProfile
        /// The manifest's `payload` is not a zip `reference` to an encrypted, usable payload entry
        /// (`isPayloadEntryName(_:)`).
        case invalidPayloadReference
    }

    public struct Package: Sendable {
        public let manifest: Data
        public let payload: Data
    }

    /// Whether `name` can be the payload entry: one root-level archive entry, distinct from the manifest and
    /// the served media. Non-empty, no ASCII control characters, not `.` or `..`, without `/` or `\`, not
    /// `FairPlayPackage.manifestName`, and not a name `FairPlayPackage.isServed(_:)` accepts.
    public static func isPayloadEntryName(_ name: String) -> Bool {
        !name.isEmpty && name != "." && name != ".." && !name.contains("/") && !name.contains("\\")
            && !name.unicodeScalars.contains { $0.value < 0x20 || $0.value == 0x7F }
            && name != FairPlayPackage.manifestName && !FairPlayPackage.isServed(name)
    }

    /// The archive entry holding the payload: the manifest's `payload.url` (OpenTDF payload reference). Requires
    /// `type: reference`, `protocol: zip`, `isEncrypted: true` and a url `isPayloadEntryName(_:)` accepts.
    /// `validateManifest(_:payload:)` remains the envelope check.
    public static func payloadEntryName(ofManifestJSON manifestJSON: Data) throws -> String {
        try payloadEntryName(in: object(manifestJSON))
    }

    /// The package's TDF assertions, in order, each with its binding: empty when the manifest has no `assertions`.
    ///
    /// They are what the manifest says, not proof: only a holder of the DEK can verify a binding, and players have none.
    /// - Throws: `AssertionError.malformedAssertions`, or `duplicateID` when an id is repeated.
    public static func assertions(ofManifestJSON manifestJSON: Data) throws -> [TDFAssertion] {
        try assertions(in: object(manifestJSON))
    }

    /// Validate the public envelope shape before contacting a license service. This does not
    /// authenticate policy/root bindings: only the KSM can do that with the unwrapped DEK.
    /// `payload` is the bytes of the entry `payloadEntryName(ofManifestJSON:)` names.
    /// The key access object is `mlkem-wrapped` (a 1,638-byte `wrappedKey`), or `wrapped` for a package made
    /// before the ML-KEM cutover. `assertions` is optional; when present, `assertions(ofManifestJSON:)` must accept it.
    public static func validateManifest(_ manifestJSON: Data, payload: Data) throws {
        let manifest = try object(manifestJSON)
        _ = try payloadEntryName(in: manifest)
        _ = try assertions(in: manifest)
        guard manifest["schemaVersion"] as? String == "4.3.0",
              let information = manifest["encryptionInformation"] as? [String: Any],
              information["type"] as? String == "split",
              let access = information["keyAccess"] as? [[String: Any]], access.count == 1,
              let accessType = access[0]["type"] as? String, access[0]["protocol"] as? String == "kas",
              let wrapped = access[0]["wrappedKey"] as? String,
              let wrappedBytes = Data(base64Encoded: wrapped), !wrappedBytes.isEmpty,
              wrappedBytes.base64EncodedString() == wrapped,
              accessType == legacyKeyAccessType
                  || (accessType == keyAccessType && wrappedBytes.count == mlkemWrappedKeySize),
              let binding = access[0]["policyBinding"] as? [String: String], binding["alg"] == "HS256",
              let hash = binding["hash"], let hashBytes = Data(base64Encoded: hash), hashBytes.count == 32,
              hashBytes.base64EncodedString() == hash, access[0]["encryptedMetadata"] == nil,
              let method = information["method"] as? [String: Any],
              method["algorithm"] as? String == "AES-256-GCM", method["isStreamable"] as? Bool == true,
              let integrity = information["integrityInformation"] as? [String: Any],
              integrity["segmentHashAlg"] as? String == "GMAC",
              integrity["segmentSizeDefault"] as? Int == maximumPayloadSize - 28,
              integrity["encryptedSegmentSizeDefault"] as? Int == maximumPayloadSize,
              let root = integrity["rootSignature"] as? [String: String], root["alg"] == "HS256",
              let rootString = root["sig"], let rootBytes = Data(base64Encoded: rootString), rootBytes.count == 32,
              rootBytes.base64EncodedString() == rootString,
              let segments = integrity["segments"] as? [[String: Any]], segments.count == 1,
              payload.count > 28, payload.count <= maximumPayloadSize,
              segments[0]["encryptedSegmentSize"] as? Int == payload.count,
              segments[0]["segmentSize"] as? Int == payload.count - 28,
              segments[0]["hash"] as? String == Data(payload.suffix(16)).base64EncodedString(),
              let encodedPolicy = information["policy"] as? String,
              let policyJSON = Data(base64Encoded: encodedPolicy)
        else { throw Error.invalidProfile }
        let policy = try object(policyJSON)
        guard policy["arkavo:fpsProfile"] as? String == profile,
              let ids = try FairPlayComponents.componentIDs(ofManifestJSON: manifestJSON),
              let ivs = policy["arkavo:mediaIVs"] as? [String: String], Set(ivs.keys) == Set(ids)
        else { throw Error.invalidProfile }
        for iv in ivs.values {
            guard let decoded = Data(base64Encoded: iv), decoded.count == 16,
                  decoded.base64EncodedString() == iv else { throw Error.invalidIV }
        }
    }

    /// Public inventory digests are untrusted until the license service accepts the bound policy.
    /// Players must check the bytes before playback; the service authenticates the same inventory before a CKC.
    /// `files` is every archive entry but `manifest.json` and the payload entry `payloadEntryName(ofManifestJSON:)`
    /// names. The caller must reject duplicate ZIP names before constructing the dictionary; a dictionary cannot
    /// preserve them.
    public static func verifyInventory(manifestJSON: Data, files: [String: Data]) throws {
        let manifest = try object(manifestJSON)
        guard let information = manifest["encryptionInformation"] as? [String: Any],
              let encoded = information["policy"] as? String,
              let policyData = Data(base64Encoded: encoded) else { throw Error.invalidProfile }
        let policy = try object(policyData)
        guard policy["arkavo:fpsProfile"] as? String == profile,
              let inventory = policy["arkavo:media"] as? [[String: String]],
              !inventory.isEmpty, inventory.count <= maximumFiles else { throw Error.invalidInventory }
        var seen = Set<String>()
        for entry in inventory {
            guard Set(entry.keys) == ["name", "sha256"], let name = entry["name"],
                  FairPlayPackage.isServed(name), seen.insert(name).inserted,
                  let bytes = files[name], let digest = entry["sha256"],
                  digest == Data(SHA256.hash(data: bytes)).base64EncodedString()
            else { throw Error.invalidInventory }
        }
        guard seen == Set(files.keys), seen.contains(FairPlayPackage.masterPlaylistName)
        else { throw Error.invalidInventory }
    }

    /// Build one standard TDF payload and one `mlkem-wrapped` KAO. The wrapped key is the independent
    /// 32-byte envelope DEK, never a media key, wrapped to `publicKey`, the license service's ML-KEM-1024 envelope
    /// key. The KAO's `kid` is `kasKeyID`, or by default the key's own id (`FairPlayEnvelopeKey.keyID(for:)`).
    /// No plaintext is put in encryptedMetadata.
    ///
    /// The payload's `assetId` and `contentKeyId` are both the policy's `uuid`, the Policy ID: the one identifier of
    /// the protected item (the TDF). The license service requires `contentKeyId` to be the policy uuid and `assetId`
    /// to be present, non-empty and at most 1,024 bytes.
    public static func build(
        componentKeys: [FairPlayComponentKey], iv: Data, policyJSON: Data,
        mediaFiles: [String: Data], kasURL: URL, publicKey: MLKEM1024.PublicKey, kasKeyID: String? = nil
    ) throws -> Package {
        let digests = mediaFiles.mapValues { Data(SHA256.hash(data: $0)).base64EncodedString() }
        return try build(
            componentKeys: componentKeys, iv: iv, policyJSON: policyJSON,
            mediaDigests: digests, kasURL: kasURL, publicKey: publicKey, kasKeyID: kasKeyID
        )
    }

    /// Streaming-friendly internal builder taking precomputed base64 SHA-256 digests so callers need not hold
    /// every media segment in RAM simultaneously: `draft`, then `seal` without a device signature.
    static func build(
        componentKeys: [FairPlayComponentKey], iv: Data, policyJSON: Data,
        mediaDigests: [String: String], kasURL: URL, publicKey: MLKEM1024.PublicKey, kasKeyID: String? = nil,
        assertions: [TDFAssertion] = []
    ) throws -> Package {
        try seal(draft(componentKeys: componentKeys, iv: iv, policyJSON: policyJSON, mediaDigests: mediaDigests),
                 kasURL: kasURL, publicKey: publicKey, kasKeyID: kasKeyID, assertions: assertions)
    }

    /// A package before it has a DEK: the final policy, and the envelope to encrypt. It holds the media keys.
    struct Draft {
        /// The policy's exact bytes, whose base64 `seal` writes in the manifest.
        let policyJSON: Data
        fileprivate let envelope: [String: Any]

        /// The payload's plaintext JSON.
        func plaintext(deviceSignature: DeviceSignature?) throws -> Data {
            var envelope = envelope
            if let deviceSignature { envelope["deviceSignature"] = try deviceSignatureMember(deviceSignature) }
            return try json(envelope)
        }
    }

    /// The first half of building a package: everything the policy says.
    static func draft(
        componentKeys: [FairPlayComponentKey], iv: Data, policyJSON: Data, mediaDigests: [String: String]
    ) throws -> Draft {
        guard iv.count == 16 else { throw Error.invalidIV }
        guard !mediaDigests.isEmpty, mediaDigests.count <= maximumFiles,
              mediaDigests.keys.allSatisfy(FairPlayPackage.isServed),
              mediaDigests[FairPlayPackage.masterPlaylistName] != nil else { throw Error.invalidInventory }
        let policyWithComponents = try FairPlayComponents.insert(componentKeys, intoPolicyJSON: policyJSON)
        var policy = try object(policyWithComponents)
        for name in ["arkavo:fpsProfile", "arkavo:media", "arkavo:mediaIVs"] {
            guard policy[name] == nil else { throw Error.reservedPolicyMember }
        }
        let policyID = try FairPlayPolicy.uuid(ofPolicyJSON: policyJSON)
        let inventory = mediaDigests.keys.sorted().map { name in
            ["name": name, "sha256": mediaDigests[name]!]
        }
        policy["arkavo:fpsProfile"] = profile
        policy["arkavo:media"] = inventory
        policy["arkavo:mediaIVs"] = Dictionary(uniqueKeysWithValues: componentKeys.map {
            ($0.component.rawValue, iv.base64EncodedString())
        })
        return Draft(policyJSON: try json(policy), envelope: [
            "profile": profile, "assetId": policyID, "contentKeyId": policyID,
            "tracks": componentKeys.map {
                ["id": $0.component.rawValue, "key": $0.key.base64EncodedString(), "iv": iv.base64EncodedString()]
            }, "files": inventory,
        ])
    }

    /// What `seal` draws at random: the DEK, the payload's nonce and the encapsulation that wraps the DEK. Tests fix
    /// them to compare two packages byte for byte.
    struct Randomness: Sendable {
        var dek: @Sendable () -> SymmetricKey = { SymmetricKey(size: .bits256) }
        var nonce: @Sendable () throws -> AES.GCM.Nonce = { AES.GCM.Nonce() }
        var wrap: @Sendable (_ dek: SymmetricKey, MLKEM1024.PublicKey) throws -> Data = {
            try TDFCrypto.wrapSymmetricKeyWithMLKEM1024(publicKey: $1, symmetricKey: $0)
        }
    }

    /// The second half: encrypts the envelope, with `deviceSignature` in it when there is one, under a new DEK, and
    /// writes the manifest. `assertions` go in the manifest, each bound with the DEK (`bind`).
    static func seal(
        _ draft: Draft, deviceSignature: DeviceSignature? = nil, kasURL: URL, publicKey: MLKEM1024.PublicKey,
        kasKeyID: String? = nil, assertions: [TDFAssertion] = [], randomness: Randomness = Randomness()
    ) throws -> Package {
        let encodedPolicy = draft.policyJSON.base64EncodedString()
        let plaintext = try draft.plaintext(deviceSignature: deviceSignature)
        guard plaintext.count <= maximumPayloadSize - 28 else { throw Error.oversizedPayload }
        let dek = randomness.dek()
        let dekData = dek.withUnsafeBytes { Data($0) }
        let sealed = try AES.GCM.seal(plaintext, using: dek, nonce: randomness.nonce())
        // CryptoKit's combined representation is nonce(12) || ciphertext || tag(16).
        let payload = sealed.combined!
        let tag = sealed.tag
        let wrappedKey = try randomness.wrap(dek, publicKey)
        let access: [String: Any] = [
            "type": keyAccessType, "protocol": "kas", "url": kasURL.absoluteString,
            "kid": kasKeyID ?? FairPlayEnvelopeKey.keyID(for: publicKey),
            "wrappedKey": wrappedKey.base64EncodedString(),
            "policyBinding": ["alg": "HS256", "hash": FairPlayPolicy.binding(policyBase64: encodedPolicy, dek: dekData)],
        ]
        let root = Data(HMAC<SHA256>.authenticationCode(for: tag, using: dek)).base64EncodedString()
        var manifest: [String: Any] = [
            "schemaVersion": "4.3.0",
            "payload": ["type": "reference", "url": payloadName, "protocol": "zip",
                        "isEncrypted": true, "mimeType": "application/json"],
            "encryptionInformation": [
                "type": "split", "keyAccess": [access], "policy": encodedPolicy,
                "method": ["algorithm": "AES-256-GCM", "isStreamable": true, "iv": ""],
                "integrityInformation": [
                    "rootSignature": ["alg": "HS256", "sig": root], "segmentHashAlg": "GMAC",
                    "segmentSizeDefault": maximumPayloadSize - 28, "encryptedSegmentSizeDefault": maximumPayloadSize,
                    "segments": [["hash": tag.base64EncodedString(), "segmentSize": plaintext.count,
                                  "encryptedSegmentSize": payload.count]],
                ],
            ],
        ]
        guard !assertions.isEmpty else { return Package(manifest: try json(manifest), payload: payload) }
        // The aggregate hash of one segment is its hash: the tag.
        manifest["assertions"] = try bind(assertions, aggregateHash: tag, dek: dek)
        let manifestJSON = try json(manifest)
        guard manifestJSON.count <= maximumManifestSize else { throw AssertionError.tooLarge }
        return Package(manifest: manifestJSON, payload: payload)
    }

    private static func payloadEntryName(in manifest: [String: Any]) throws -> String {
        guard let descriptor = manifest["payload"] as? [String: Any],
              descriptor["type"] as? String == "reference", descriptor["protocol"] as? String == "zip",
              descriptor["isEncrypted"] as? Bool == true,
              let name = descriptor["url"] as? String, isPayloadEntryName(name)
        else { throw Error.invalidPayloadReference }
        return name
    }

    private static func object(_ data: Data) throws -> [String: Any] {
        guard FairPlayPolicy.isPlainUTF8Object(data),
              let object = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              JSONSerialization.isValidJSONObject(object)
        else { throw Error.invalidProfile }
        try FairPlayPolicy.checkStructure(of: data)
        return object
    }

    static func json(_ object: [String: Any]) throws -> Data {
        try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys, .withoutEscapingSlashes])
    }
}
