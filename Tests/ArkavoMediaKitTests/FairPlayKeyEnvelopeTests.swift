import CryptoKit
import Foundation
import OpenTDFKit
import Testing
import ZIPFoundation
@testable import ArkavoMediaKit

@Suite("OpenTDF FairPlay key envelope")
struct FairPlayKeyEnvelopeTests {
    let policy = Data(#"{"uuid":"6a1d2c3b-4e5f-4a6b-8c7d-9e0f1a2b3c4d","arkavo:classification":{"v":1,"filter":"passed","flagged":[]},"body":{"dataAttributes":[{"attribute":"https://patreon.arkavo.com/attr/campaign-tier/value/13167240_24457368"}],"dissem":[]}}"#.utf8)
    let files = ["master.m3u8": Data("master".utf8), "video.m3u8": Data("video".utf8),
                 "video-init.mp4": Data([1, 2, 3]), "video-segment0.m4s": Data([4, 5, 6])]

    @Test("one ML-KEM-wrapped DEK decrypts the envelope; policy, root and segment bindings verify independently")
    func roundTrip() throws {
        let kas = try TestEnvelopeKey()
        let mediaKey = Data(repeating: 7, count: 16), iv = Data(repeating: 8, count: 16)
        let package = try make(kas, mediaKey: mediaKey, iv: iv)
        let manifest = try #require(JSONSerialization.jsonObject(with: package.manifest) as? [String: Any])
        #expect(manifest["schemaVersion"] as? String == "4.3.0")
        let payloadInfo = try #require(manifest["payload"] as? [String: Any])
        #expect(payloadInfo["url"] as? String == "0.payload")
        #expect(payloadInfo["isEncrypted"] as? Bool == true)
        let info = try #require(manifest["encryptionInformation"] as? [String: Any])
        #expect((info["method"] as? [String: Any])?["algorithm"] as? String == "AES-256-GCM")
        let accesses = try #require(info["keyAccess"] as? [[String: Any]])
        try #require(accesses.count == 1)
        #expect(accesses[0]["encryptedMetadata"] == nil)
        #expect(accesses[0]["type"] as? String == "mlkem-wrapped")
        #expect(accesses[0]["protocol"] as? String == "kas")
        #expect(accesses[0]["url"] as? String == "https://platform.arkavo.net")
        #expect(accesses[0]["kid"] as? String == "test-kas")
        let wrapped = try #require(accesses[0]["wrappedKey"] as? String)
        #expect(Data(base64Encoded: wrapped)?.count == FairPlayKeyEnvelope.mlkemWrappedKeySize)
        let dek = try kas.unwrap(wrapped)
        #expect(dek.count == 32)
        if let directory = ProcessInfo.processInfo.environment["ARKAVO_ENVELOPE_FIXTURE_DIR"] {
            let output = URL(fileURLWithPath: directory, isDirectory: true)
            try FileManager.default.createDirectory(at: output, withIntermediateDirectories: true)
            for (name, bytes) in files { try bytes.write(to: output.appendingPathComponent(name)) }
            try package.payload.write(to: output.appendingPathComponent("0.payload"))
            let archive = try FMP4RecordingProtectionService.createTDFArchive(
                tempDir: output, manifestData: package.manifest, entryNames: files.keys.sorted() + ["0.payload"])
            try archive.write(to: output.appendingPathComponent("envelope.tdf"))
            try dek.write(to: output.appendingPathComponent("test-dek.bin"))
            // The disposable ML-KEM-1024 envelope private key: PKCS#8 PEM, seed-only form (`privateKeyPKCS8PEM`).
            try Data(kas.privateKeyPKCS8PEM.utf8).write(to: output.appendingPathComponent("test-kas-private.pem"))
            try package.manifest.write(to: output.appendingPathComponent("manifest.json"))
        }
        let encodedPolicy = try #require(info["policy"] as? String)
        #expect((accesses[0]["policyBinding"] as? [String: String])?["hash"] == FairPlayPolicy.binding(policyBase64: encodedPolicy, dek: dek))
        let integrity = try #require(info["integrityInformation"] as? [String: Any])
        let segments = try #require(integrity["segments"] as? [[String: Any]])
        #expect(segments.count == 1)
        let tag = Data(package.payload.suffix(16))
        #expect(segments[0]["hash"] as? String == tag.base64EncodedString())
        #expect(segments[0]["encryptedSegmentSize"] as? Int == package.payload.count)
        #expect(segments[0]["segmentSize"] as? Int == package.payload.count - 28)
        let key = SymmetricKey(data: dek)
        let expectedRoot = Data(HMAC<SHA256>.authenticationCode(for: tag, using: key)).base64EncodedString()
        #expect((integrity["rootSignature"] as? [String: String])?["sig"] == expectedRoot)
        let plaintext = try AES.GCM.open(AES.GCM.SealedBox(combined: package.payload), using: key)
        let envelope = try #require(JSONSerialization.jsonObject(with: plaintext) as? [String: Any])
        #expect(envelope["profile"] as? String == FairPlayKeyEnvelope.profile)
        // The Policy ID is the item's one identifier: the asset id the license service requires is it too.
        #expect(envelope["assetId"] as? String == "6a1d2c3b-4e5f-4a6b-8c7d-9e0f1a2b3c4d")
        #expect(envelope["contentKeyId"] as? String == "6a1d2c3b-4e5f-4a6b-8c7d-9e0f1a2b3c4d")
        let tracks = try #require(envelope["tracks"] as? [[String: String]])
        #expect(tracks == [["id": "video", "key": mediaKey.base64EncodedString(), "iv": iv.base64EncodedString()]])
        let policyData = try #require(Data(base64Encoded: encodedPolicy))
        let bound = try #require(JSONSerialization.jsonObject(with: policyData) as? [String: Any])
        #expect(bound["arkavo:media"] as? [[String: String]] == envelope["files"] as? [[String: String]])
        #expect((bound["arkavo:mediaIVs"] as? [String: String])?["video"] == iv.base64EncodedString())
        try FairPlayKeyEnvelope.validateManifest(package.manifest, payload: package.payload)
        try FairPlayKeyEnvelope.verifyInventory(manifestJSON: package.manifest, files: files)
        var damaged = package.payload
        damaged[12] ^= 1
        #expect(throws: (any Swift.Error).self) { try AES.GCM.open(AES.GCM.SealedBox(combined: damaged), using: key) }
        var modified = files
        modified["video-segment0.m4s"] = Data([9])
        #expect(throws: FairPlayKeyEnvelope.Error.invalidInventory) {
            try FairPlayKeyEnvelope.verifyInventory(manifestJSON: package.manifest, files: modified)
        }
        modified = files
        modified["audio.m3u8"] = Data()
        #expect(throws: FairPlayKeyEnvelope.Error.invalidInventory) {
            try FairPlayKeyEnvelope.verifyInventory(manifestJSON: package.manifest, files: modified)
        }
    }

    @Test("two track keys remain independent inside one payload and never become separate KAOs")
    func twoTracks() throws {
        let kas = try TestEnvelopeKey()
        let package = try FairPlayKeyEnvelope.build(
            componentKeys: [.init(component: .video, key: Data(repeating: 1, count: 16)),
                            .init(component: .audio, key: Data(repeating: 2, count: 16))],
            iv: Data(repeating: 3, count: 16), policyJSON: policy, mediaFiles: files,
            kasURL: URL(string: "https://platform.arkavo.net")!, publicKey: kas.publicKey)
        let manifest = try #require(JSONSerialization.jsonObject(with: package.manifest) as? [String: Any])
        let info = try #require(manifest["encryptionInformation"] as? [String: Any])
        let accesses = try #require(info["keyAccess"] as? [[String: Any]])
        #expect(accesses.count == 1)
        // Without a kasKeyID the KAO names the key's own kid.
        #expect(accesses.first?["kid"] as? String == kas.kid)
        #expect(try FairPlayComponents.componentIDs(ofManifestJSON: package.manifest) == ["video", "audio"])
    }

    @Test("reserved profile and unsafe media paths are refused")
    func refusesInvalidInput() throws {
        let kas = try TestEnvelopeKey()
        var unsafe = files
        unsafe["../video.m3u8"] = Data()
        #expect(throws: FairPlayKeyEnvelope.Error.invalidInventory) { try make(kas, mediaFiles: unsafe) }
        let reserved = Data(#"{"arkavo:fpsProfile":"other","uuid":"6a1d2c3b-4e5f-4a6b-8c7d-9e0f1a2b3c4d","body":{}}"#.utf8)
        #expect(throws: FairPlayKeyEnvelope.Error.reservedPolicyMember) { try make(kas, policyJSON: reserved) }
    }

    @Test("delegate sends encrypted payload to the KSM and receives only a CKC")
    func payloadTransport() async throws {
        let package = try make(TestEnvelopeKey())
        let manifest = FairPlayManifest(assetID: "asset", kasURL: "https://platform.arkavo.net", wrappedKey: "",
                                        algorithm: "AES-256-GCM", iv: "", tdfManifestJSON: package.manifest,
                                        tdfPayload: package.payload)
        let http = FakeMediaService()
        let delegate = TDFContentKeyDelegate(manifest: manifest, authToken: nil,
                                             serverURL: URL(string: "https://platform.arkavo.net")!, http: http)
        let request = FakeKeyRequest("skd://6a1d2c3b-4e5f-4a6b-8c7d-9e0f1a2b3c4d/video")
        await delegate.handle(request)
        let calls = await http.calls
        let keyRequest = try #require(calls.first { $0.route == "POST key-request" })
        #expect(keyRequest.body["tdfPayload"] == package.payload.base64EncodedString())
        #expect(keyRequest.body["component"] == "video")
    }

    @Test("a real two-track recording packages one OpenTDF payload and verifies every HLS file")
    func recordingArchive() async throws {
        let kas = try TestEnvelopeKey()
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let movie = try await SyntheticMovie.make(in: directory, sound: .aac(tracks: 1))
        let service = FMP4RecordingProtectionService(kasURL: URL(string: "https://platform.arkavo.net")!,
                                                      kasPublicKeyPEM: kas.publicKeyPEM)
        let archive = try await service.protectVideo(videoURL: movie, policyJSON: policy,
                                                     profile: .keyEnvelope, kasKeyID: "test-kas")
        let zip = try Archive(data: archive, accessMode: .read)
        var entries: [String: Data] = [:]
        for entry in zip {
            var bytes = Data()
            _ = try zip.extract(entry) { bytes.append($0) }
            entries[entry.path] = bytes
        }
        let manifestEntry = entries.removeValue(forKey: "manifest.json")
        let manifest = try #require(manifestEntry)
        let payloadName = try FairPlayKeyEnvelope.payloadEntryName(ofManifestJSON: manifest)
        #expect(payloadName == FairPlayKeyEnvelope.payloadName)
        let payloadEntry = entries.removeValue(forKey: payloadName)
        let payload = try #require(payloadEntry)
        try FairPlayKeyEnvelope.validateManifest(manifest, payload: payload)
        try FairPlayKeyEnvelope.verifyInventory(manifestJSON: manifest, files: entries)
        #expect(try FairPlayComponents.componentIDs(ofManifestJSON: manifest) == ["video", "audio"])
        #expect(entries["audio-segment0.m4s"] != nil)
        // The archive's encrypted payload names the Policy ID as its asset id.
        let object = try #require(JSONSerialization.jsonObject(with: manifest) as? [String: Any])
        let information = try #require(object["encryptionInformation"] as? [String: Any])
        let wrappedKey = try #require((information["keyAccess"] as? [[String: Any]])?.first?["wrappedKey"] as? String)
        let plaintext = try AES.GCM.open(AES.GCM.SealedBox(combined: payload),
                                         using: SymmetricKey(data: try kas.unwrap(wrappedKey)))
        let envelope = try #require(JSONSerialization.jsonObject(with: plaintext) as? [String: Any])
        #expect(envelope["assetId"] as? String == "6a1d2c3b-4e5f-4a6b-8c7d-9e0f1a2b3c4d")
        #expect(envelope["contentKeyId"] as? String == "6a1d2c3b-4e5f-4a6b-8c7d-9e0f1a2b3c4d")
        if let path = ProcessInfo.processInfo.environment["ARKAVO_ENVELOPE_FIXTURE_DIR"] {
            let output = URL(fileURLWithPath: path).appendingPathComponent("two-tracks", isDirectory: true)
            try FileManager.default.createDirectory(at: output, withIntermediateDirectories: true)
            try archive.write(to: output.appendingPathComponent("envelope.tdf"))
            try Data(kas.privateKeyPKCS8PEM.utf8).write(to: output.appendingPathComponent("test-kas-private.pem"))
            let object = try #require(JSONSerialization.jsonObject(with: manifest) as? [String: Any])
            let info = try #require(object["encryptionInformation"] as? [String: Any])
            let accesses = try #require(info["keyAccess"] as? [[String: Any]])
            let wrapped = try #require(accesses.first?["wrappedKey"] as? String)
            try kas.unwrap(wrapped).write(to: output.appendingPathComponent("test-dek.bin"))
        }
    }

    @Test("missing or modified envelope fails before network requests")
    func missingPayload() async throws {
        let package = try make(TestEnvelopeKey())
        for payload in [nil, Data([1, 2, 3])] as [Data?] {
            let manifest = FairPlayManifest(assetID: "asset", kasURL: "https://platform.arkavo.net", wrappedKey: "",
                                            algorithm: "AES-256-GCM", iv: "", tdfManifestJSON: package.manifest,
                                            tdfPayload: payload)
            let http = FakeMediaService()
            let delegate = TDFContentKeyDelegate(manifest: manifest, authToken: nil,
                                                 serverURL: URL(string: "https://platform.arkavo.net")!, http: http)
            await delegate.handle(FakeKeyRequest("skd://6a1d2c3b-4e5f-4a6b-8c7d-9e0f1a2b3c4d/video"))
            #expect(await http.calls.isEmpty)
        }
    }

    @Test("the payload is the entry payload.url names, whatever its name; nothing binds the name")
    func renamedPayloadReference() async throws {
        let kas = try TestEnvelopeKey()
        let package = try make(kas)
        let renamed = try manifest(package.manifest, settingPayload: "url", to: "payload.bin")
        #expect(try FairPlayKeyEnvelope.payloadEntryName(ofManifestJSON: package.manifest) == "0.payload")
        #expect(try FairPlayKeyEnvelope.payloadEntryName(ofManifestJSON: renamed) == "payload.bin")
        try FairPlayKeyEnvelope.validateManifest(renamed, payload: package.payload)
        // The policy binding, root signature and segment hash cover the policy and the ciphertext, not the descriptor.
        let original = try #require(JSONSerialization.jsonObject(with: package.manifest) as? [String: Any])
        let changed = try #require(JSONSerialization.jsonObject(with: renamed) as? [String: Any])
        let originalInfo = try #require(original["encryptionInformation"] as? [String: Any])
        let changedInfo = try #require(changed["encryptionInformation"] as? [String: Any])
        #expect(NSDictionary(dictionary: originalInfo).isEqual(to: changedInfo))
        let wrapped = try #require((originalInfo["keyAccess"] as? [[String: Any]])?.first?["wrappedKey"] as? String)
        let dek = try kas.unwrap(wrapped)

        // An archive whose payload entry is payload.bin: the reader takes that entry and leaves the media.
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        for (name, bytes) in files { try bytes.write(to: directory.appendingPathComponent(name)) }
        try package.payload.write(to: directory.appendingPathComponent("payload.bin"))
        let archive = try FMP4RecordingProtectionService.createTDFArchive(
            tempDir: directory, manifestData: renamed, entryNames: files.keys.sorted() + ["payload.bin"])
        let zip = try Archive(data: archive, accessMode: .read)
        var entries: [String: Data] = [:]
        for entry in zip {
            var bytes = Data()
            _ = try zip.extract(entry) { bytes.append($0) }
            entries[entry.path] = bytes
        }
        let manifestEntry = entries.removeValue(forKey: FairPlayPackage.manifestName)
        let archived = try #require(manifestEntry)
        #expect(entries[FairPlayKeyEnvelope.payloadName] == nil)
        // Leaving the named entry among the media fails: it is neither served nor in the inventory.
        #expect(throws: FairPlayKeyEnvelope.Error.invalidInventory) {
            try FairPlayKeyEnvelope.verifyInventory(manifestJSON: archived, files: entries)
        }
        let payloadName = try FairPlayKeyEnvelope.payloadEntryName(ofManifestJSON: archived)
        let payloadEntry = entries.removeValue(forKey: payloadName)
        let payload = try #require(payloadEntry)
        try FairPlayKeyEnvelope.validateManifest(archived, payload: payload)
        try FairPlayKeyEnvelope.verifyInventory(manifestJSON: archived, files: entries)
        let plaintext = try AES.GCM.open(AES.GCM.SealedBox(combined: payload), using: SymmetricKey(data: dek))
        let envelope = try #require(JSONSerialization.jsonObject(with: plaintext) as? [String: Any])
        #expect(envelope["profile"] as? String == FairPlayKeyEnvelope.profile)

        // The delegate admits it and sends the payload bytes, not a name.
        let http = FakeMediaService()
        let delegate = TDFContentKeyDelegate(
            manifest: FairPlayManifest(assetID: "asset", kasURL: "https://platform.arkavo.net", wrappedKey: "",
                                       algorithm: "AES-256-GCM", iv: "", tdfManifestJSON: archived, tdfPayload: payload),
            authToken: nil, serverURL: URL(string: "https://platform.arkavo.net")!, http: http)
        await delegate.handle(FakeKeyRequest("skd://6a1d2c3b-4e5f-4a6b-8c7d-9e0f1a2b3c4d/video"))
        let calls = await http.calls
        let keyRequest = try #require(calls.first { $0.route == "POST key-request" })
        #expect(keyRequest.body["tdfPayload"] == payload.base64EncodedString())
    }

    @Test("a payload reference to no usable root-level entry is refused")
    func unusablePayloadReference() throws {
        #expect(FairPlayKeyEnvelope.isPayloadEntryName("0.payload"))
        #expect(FairPlayKeyEnvelope.isPayloadEntryName("payload.bin"))
        let unusable = ["", ".", "..", "dir/x", "../x", "/0.payload", #"dir\x"#, "manifest.json", "master.m3u8",
                        "video.m3u8", "audio.m3u8", "video-init.mp4", "audio-init.mp4", "video-segment0.m4s"]
        for name in unusable {
            #expect(!FairPlayKeyEnvelope.isPayloadEntryName(name), "\(name)")
        }
        let package = try make(TestEnvelopeKey())
        var mutations: [(String, Any?)] = unusable.map { ("url", $0) }
        mutations += [("url", 7), ("url", ["0.payload"]), ("url", nil), ("type", "remote"), ("protocol", "https"),
                      ("isEncrypted", false), ("isEncrypted", nil)]
        for (member, value) in mutations {
            let bytes = try manifest(package.manifest, settingPayload: member, to: value)
            #expect(throws: FairPlayKeyEnvelope.Error.invalidPayloadReference, "\(member): \(String(describing: value))") {
                try FairPlayKeyEnvelope.payloadEntryName(ofManifestJSON: bytes)
            }
            #expect(throws: FairPlayKeyEnvelope.Error.invalidPayloadReference, "\(member): \(String(describing: value))") {
                try FairPlayKeyEnvelope.validateManifest(bytes, payload: package.payload)
            }
        }
        var root = try #require(JSONSerialization.jsonObject(with: package.manifest) as? [String: Any])
        root["payload"] = "0.payload"
        let flattened = try JSONSerialization.data(withJSONObject: root)
        #expect(throws: FairPlayKeyEnvelope.Error.invalidPayloadReference) {
            try FairPlayKeyEnvelope.payloadEntryName(ofManifestJSON: flattened)
        }
    }

    @Test("only an mlkem-wrapped (or pre-cutover wrapped) KAS access with a canonical policy binding is admitted")
    func invalidKeyAccess() throws {
        let package = try make(TestEnvelopeKey())
        let original = try #require(JSONSerialization.jsonObject(with: package.manifest) as? [String: Any])
        let mutations: [(String, Any)] = [
            ("type", "remote"), ("type", "ec-wrapped"), ("protocol", "file"), ("wrappedKey", "invalid!"),
            // An mlkem-wrapped key is the 1,638-byte DER, nothing shorter.
            ("wrappedKey", Data(repeating: 1, count: 256).base64EncodedString()),
            ("policyBinding", ["alg": "HS256", "hash": "AA=="]),
            ("policyBinding", ["alg": "HS512", "hash": Data(repeating: 0, count: 32).base64EncodedString()]),
            ("encryptedMetadata", "e30="),
        ]
        for (member, value) in mutations {
            var manifest = original
            var information = try #require(manifest["encryptionInformation"] as? [String: Any])
            var accesses = try #require(information["keyAccess"] as? [[String: Any]])
            accesses[0][member] = value
            information["keyAccess"] = accesses
            manifest["encryptionInformation"] = information
            let bytes = try JSONSerialization.data(withJSONObject: manifest)
            #expect(throws: FairPlayKeyEnvelope.Error.invalidProfile) {
                try FairPlayKeyEnvelope.validateManifest(bytes, payload: package.payload)
            }
        }
        // A package made before the ML-KEM cutover (RSA-OAEP, `wrapped`) is still admitted: the license service
        // opens it with its retired RSA key.
        var legacy = original
        var information = try #require(legacy["encryptionInformation"] as? [String: Any])
        var accesses = try #require(information["keyAccess"] as? [[String: Any]])
        accesses[0]["type"] = "wrapped"
        accesses[0]["wrappedKey"] = Data(repeating: 1, count: 256).base64EncodedString()
        information["keyAccess"] = accesses
        legacy["encryptionInformation"] = information
        let legacyBytes = try JSONSerialization.data(withJSONObject: legacy, options: [.sortedKeys, .withoutEscapingSlashes])
        try FairPlayKeyEnvelope.validateManifest(legacyBytes, payload: package.payload)
    }

    @Test("classification validates complete JSON before inspecting a profile discriminator")
    func unambiguousJSONObject() throws {
        try FairPlayPolicy.validateJSONStructure(Data(#"{"body":{}}"#.utf8))
        let invalid = [#"{"policy":"legacy","policy":"envelope"}"#, #"{"policy":{},}"#,
                       #"{"unterminated":""#, #"[]"#, #"{"value":1e400}"#]
        for json in invalid {
            #expect(throws: (any Swift.Error).self) {
                try FairPlayPolicy.validateJSONStructure(Data(json.utf8))
            }
        }
    }

    /// The manifest with `payload.<member>` set to `value`, or removed for nil.
    private func manifest(_ manifest: Data, settingPayload member: String, to value: Any?) throws -> Data {
        var root = try #require(JSONSerialization.jsonObject(with: manifest) as? [String: Any])
        var descriptor = try #require(root["payload"] as? [String: Any])
        descriptor[member] = value
        root["payload"] = descriptor
        return try JSONSerialization.data(withJSONObject: root, options: [.sortedKeys, .withoutEscapingSlashes])
    }

    private func make(_ kas: TestEnvelopeKey, mediaKey: Data = Data(repeating: 7, count: 16),
                      iv: Data = Data(repeating: 8, count: 16), mediaFiles: [String: Data]? = nil,
                      policyJSON: Data? = nil) throws -> FairPlayKeyEnvelope.Package {
        try FairPlayKeyEnvelope.build(componentKeys: [.init(component: .video, key: mediaKey)], iv: iv,
                                      policyJSON: policyJSON ?? policy, mediaFiles: mediaFiles ?? files,
                                      kasURL: URL(string: "https://platform.arkavo.net")!, publicKey: kas.publicKey, kasKeyID: "test-kas")
    }
}
