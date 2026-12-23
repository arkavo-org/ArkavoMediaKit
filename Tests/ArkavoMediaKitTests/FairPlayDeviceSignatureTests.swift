import CryptoKit
import Foundation
import Testing
import ZIPFoundation
@testable import ArkavoMediaKit

/// The device signature in a key-envelope package: made over the final policy, and sealed for the license service.
@Suite("OpenTDF FairPlay key envelope device signature")
struct FairPlayDeviceSignatureTests {
    private typealias DeviceSignature = FairPlayKeyEnvelope.DeviceSignature
    private typealias DeviceSignatureError = FairPlayKeyEnvelope.DeviceSignatureError

    private static let kasURL = URL(string: "https://platform.arkavo.net")!
    /// Their base64 has `+` and `/`, which JSON may escape.
    private static let keyId = Data(repeating: 0xFB, count: 32).base64EncodedString()
    private static let assertion = Data(repeating: 0xFF, count: 200)

    private func policy(_ uuid: String) -> Data {
        Data(#"{"uuid":"\#(uuid)","body":{"dataAttributes":[{"attribute":"https://example.com/attr/tier/value/1"}],"dissem":[]}}"#.utf8)
    }

    private func draft() throws -> FairPlayKeyEnvelope.Draft {
        try FairPlayKeyEnvelope.draft(
            componentKeys: [.init(component: .video, key: Data(repeating: 7, count: 16))],
            iv: Data(repeating: 8, count: 16), policyJSON: policy("6a1d2c3b-4e5f-4a6b-8c7d-9e0f1a2b3c4d"),
            mediaDigests: ["master.m3u8": Data(repeating: 9, count: 32).base64EncodedString()])
    }

    /// A temporary directory with a synthetic movie, removed after `body`.
    private func withMovie(_ body: (URL) async throws -> Void) async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("signature-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        try await body(try await SyntheticMovie.make(in: directory))
    }

    private actor Calls {
        private(set) var digests: [Data] = []
        func add(_ digest: Data) { digests.append(digest) }
    }

    private struct Refused: Error {}

    // MARK: - protectVideo

    @Test("the device signs the written policy once, and only the envelope of the default profile holds the signature")
    func recording() async throws {
        try await withMovie { movie in
            let kas = try TestEnvelopeKey(), calls = Calls()
            let service = FMP4RecordingProtectionService(kasURL: Self.kasURL, kasPublicKeyPEM: kas.publicKeyPEM)
            let uuid = UUID().uuidString.lowercased()
            // No profile is named: the key envelope is the default.
            let (archive, output) = try await StdoutCapture.capture {
                try await service.protectVideo(videoURL: movie, policyJSON: policy(uuid)) { digest in
                    await calls.add(digest)
                    return DeviceSignature(keyId: Self.keyId, assertion: Self.assertion)
                }
            }
            let zip = try Archive(data: archive, accessMode: .read)
            var files: [String: Data] = [:]
            for entry in zip { _ = try zip.extract(entry) { files[entry.path, default: Data()].append($0) } }
            let manifest = try #require(files["manifest.json"]), payload = try #require(files["0.payload"])
            try FairPlayKeyEnvelope.validateManifest(manifest, payload: payload)

            let root = try #require(JSONSerialization.jsonObject(with: manifest) as? [String: Any])
            let information = try #require(root["encryptionInformation"] as? [String: Any])
            let encodedPolicy = try #require(information["policy"] as? String)
            let policyJSON = try #require(Data(base64Encoded: encodedPolicy))
            #expect(await calls.digests == [Data(SHA256.hash(data: policyJSON))])

            let access = try #require((information["keyAccess"] as? [[String: Any]])?.first)
            let dek = try kas.unwrap(try #require(access["wrappedKey"] as? String))
            let plaintext = try AES.GCM.open(.init(combined: payload), using: SymmetricKey(data: dek))
            let envelope = try #require(JSONSerialization.jsonObject(with: plaintext) as? [String: Any])
            #expect(Set(envelope.keys) == ["profile", "assetId", "contentKeyId", "tracks", "files", "deviceSignature"])
            #expect(envelope["deviceSignature"] as? [String: String]
                == ["keyId": Self.keyId, "assertion": Self.assertion.base64EncodedString()])

            #expect(output.contains("Packaging into TDF archive"), "the capture must see the service's progress logs")
            let hex = String(repeating: "ff", count: 200)
            for secret in [Self.keyId, Self.assertion.base64EncodedString(), hex] {
                #expect(!output.contains(secret))
                #expect(files.values.allSatisfy { $0.range(of: Data(secret.utf8)) == nil })
            }
        }
    }

    @Test("a signer that throws, or a task cancelled while it signs, ends the protection and leaves no file")
    func signerFails() async throws {
        try await withMovie { movie in
            let service = FMP4RecordingProtectionService(kasURL: Self.kasURL,
                                                         kasPublicKeyPEM: try TestEnvelopeKey().publicKeyPEM)
            let uuid = UUID().uuidString.lowercased(), policy = policy(uuid)
            await #expect(throws: Refused.self) {
                try await service.protectVideo(videoURL: movie, policyJSON: policy) { _ in
                    // The package's files are there while the device signs.
                    #expect(Self.workingFiles(of: uuid).count == 1)
                    throw Refused()
                }
            }
            #expect(Self.workingFiles(of: uuid).isEmpty)

            // The signer itself ignores the cancellation.
            let task = Task {
                try await service.protectVideo(videoURL: movie, policyJSON: policy) { _ in
                    withUnsafeCurrentTask { $0?.cancel() }
                    return DeviceSignature(keyId: Self.keyId, assertion: Self.assertion)
                }
            }
            await #expect(throws: CancellationError.self) { try await task.value }
            #expect(Self.workingFiles(of: uuid).isEmpty)
        }
    }

    /// The video playlists under the temporary directory that name the policy `uuid`.
    private static func workingFiles(of uuid: String) -> [URL] {
        let directories = (try? FileManager.default.contentsOfDirectory(
            at: FileManager.default.temporaryDirectory, includingPropertiesForKeys: nil)) ?? []
        return directories.map { $0.appendingPathComponent("video.m3u8") }.filter {
            (try? String(contentsOf: $0, encoding: .utf8))?.contains("skd://\(uuid)/video") == true
        }
    }

    @Test("a signer with the legacy profile is refused before any work")
    func legacyProfile() async throws {
        // Neither the policy nor the video can be read, and there is no key: any other work would fail otherwise.
        let service = FMP4RecordingProtectionService(kasURL: Self.kasURL, kasPublicKeyPEM: "not a key")
        await #expect(throws: DeviceSignatureError.unsupportedProfile) {
            try await service.protectVideo(videoURL: URL(fileURLWithPath: "/nonexistent.mov"), policyJSON: Data(),
                                           profile: .legacyV2) { _ in
                Issue.record("the device was asked to sign")
                throw Refused()
            }
        }
    }

    // MARK: - The envelope member

    @Test("without a device signature the envelope is as before")
    func noSignature() throws {
        let plaintext = try draft().plaintext(deviceSignature: nil)
        let digest = Data(repeating: 9, count: 32).base64EncodedString()
        let key = Data(repeating: 7, count: 16).base64EncodedString(), iv = Data(repeating: 8, count: 16).base64EncodedString()
        #expect(String(decoding: plaintext, as: UTF8.self) == #"{"assetId":"6a1d2c3b-4e5f-4a6b-8c7d-9e0f1a2b3c4d","contentKeyId":"6a1d2c3b-4e5f-4a6b-8c7d-9e0f1a2b3c4d","#
            + #""files":[{"name":"master.m3u8","sha256":"\#(digest)"}],"profile":"urn:arkavo:fairplay:key-envelope:1","#
            + #""tracks":[{"id":"video","iv":"\#(iv)","key":"\#(key)"}]}"#)
    }

    @Test("keyId is canonical padded base64 of 32 bytes; the assertion is not empty; both take at most 4,096 characters")
    func rules() throws {
        let draft = try draft(), kas = try TestEnvelopeKey()
        func seal(_ keyId: String, _ assertion: Data) throws {
            _ = try FairPlayKeyEnvelope.seal(draft, deviceSignature: .init(keyId: keyId, assertion: assertion),
                                             kasURL: Self.kasURL, publicKey: kas.publicKey)
        }
        #expect(Self.keyId.count == 44)
        let bytes = Data(repeating: 0xFB, count: 32)
        // The last character's two spare bits are set: decoders that accept it read the same 32 bytes.
        let spareBits = String(Data(count: 32).base64EncodedString().dropLast(2)) + "B="
        let refused = [
            "", Self.keyId + "\n", " " + Self.keyId, String(Self.keyId.dropLast()), spareBits,
            Self.keyId.replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_"),
            bytes.dropLast().base64EncodedString(), (bytes + [1]).base64EncodedString(),
        ]
        for keyId in refused {
            #expect(throws: DeviceSignatureError.invalidKeyID, "\(keyId)") { try seal(keyId, Self.assertion) }
        }
        #expect(throws: DeviceSignatureError.emptyAssertion) { try seal(Self.keyId, Data()) }
        // 44 characters of keyId leave 4,052 of base64.
        try seal(Self.keyId, Data(repeating: 1, count: 3_039))
        #expect(throws: DeviceSignatureError.tooLarge) { try seal(Self.keyId, Data(repeating: 1, count: 3_040)) }
    }

    @Test("printing a device signature shows neither value")
    func description() {
        let signature = DeviceSignature(keyId: Self.keyId, assertion: Self.assertion)
        var dumped = ""
        dump(signature, to: &dumped)
        for text in ["\(signature)", String(reflecting: signature), String(describing: Optional(signature)), dumped] {
            #expect(!text.contains(Self.keyId) && !text.contains("200") && !text.contains("255"), "\(text)")
        }
    }
}
