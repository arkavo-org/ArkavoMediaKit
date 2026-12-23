import CryptoKit
import Foundation
import OpenTDFKit
import Testing
import ZIPFoundation
@testable import ArkavoMediaKit

/// TDF assertions a caller adds to a key-envelope package, each bound by the package.
@Suite("OpenTDF FairPlay key envelope assertions")
struct FairPlayAssertionsTests {
    private typealias AssertionError = FairPlayKeyEnvelope.AssertionError

    private static let kasURL = URL(string: "https://platform.arkavo.net")!
    /// Every JSON escape, a control character without a short one, DEL, `/`, HTML's `<>&`, line separators, a
    /// combining accent, a surrogate pair and noncharacters.
    private static let awkward = "\"\\/\u{8}\t\n\u{C}\r\u{0}\u{1F}\u{7F}<>&\u{2028}\u{2029}é e\u{301} 日本 🎬\u{FEFF}\u{FFFD}\u{FFFF}"

    private func policy(extra: String = "") -> Data {
        Data(#"{"uuid":"6a1d2c3b-4e5f-4a6b-8c7d-9e0f1a2b3c4d","body":{"dataAttributes":[{"attribute":"https://example.com/attr/tier/value/1"}],"dissem":[]}\#(extra)}"#.utf8)
    }

    private func assertion(id: String? = "statement-1", type: String = "other", scope: String? = "payload",
                           appliesToState: String? = "encrypted", format: String = "json", schema: String? = "urn:example:1",
                           value: CodableValue = .string(#"{"a":1}"#), binding: TDFAssertionBinding? = nil) -> TDFAssertion {
        TDFAssertion(id: id, type: type, scope: scope, appliesToState: appliesToState,
                     statement: .init(format: .init(rawValue: format), schema: schema, value: value), binding: binding)
    }

    /// A package of a stand-in inventory with `assertions`, and its DEK.
    private func package(_ assertions: [TDFAssertion], policyExtra: String = "",
                         files: [String] = ["master.m3u8"]) throws -> (package: FairPlayKeyEnvelope.Package, dek: Data) {
        let kas = try TestEnvelopeKey()
        let digest = Data(repeating: 0xFF, count: 32).base64EncodedString()
        let package = try FairPlayKeyEnvelope.build(
            componentKeys: [.init(component: .video, key: Data(repeating: 7, count: 16))],
            iv: Data(repeating: 8, count: 16), policyJSON: policy(extra: policyExtra),
            mediaDigests: Dictionary(uniqueKeysWithValues: files.map { ($0, digest) }), kasURL: Self.kasURL,
            publicKey: kas.publicKey, assertions: assertions)
        return (package, try dek(of: package.manifest, kas))
    }

    private func object(_ json: Data) throws -> [String: Any] {
        try #require(JSONSerialization.jsonObject(with: json) as? [String: Any])
    }

    private func dek(of manifest: Data, _ kas: TestEnvelopeKey) throws -> Data {
        let information = try #require(try object(manifest)["encryptionInformation"] as? [String: Any])
        let access = try #require((information["keyAccess"] as? [[String: Any]])?.first)
        return try kas.unwrap(try #require(access["wrappedKey"] as? String))
    }

    /// `manifest` with its first assertion changed.
    private func changing(_ manifest: Data, _ change: (inout [String: Any]) -> Void) throws -> Data {
        var root = try object(manifest)
        var assertions = try #require(root["assertions"] as? [[String: Any]])
        change(&assertions[0])
        root["assertions"] = assertions
        return try JSONSerialization.data(withJSONObject: root)
    }

    // MARK: - Binding

    @Test("a reader with the DEK verifies each binding, and refuses a changed statement, id, scope or segment hash")
    func bindings() throws {
        let assertions = [assertion(value: .string(Self.awkward)),
                          assertion(id: Self.awkward, type: "handling", scope: "tdo", appliesToState: "unencrypted",
                                    format: "string", schema: nil)]
        let (package, dek) = try package(assertions)
        try FairPlayKeyEnvelope.validateManifest(package.manifest, payload: package.payload)
        #expect(try OpenTDFAssertionVerifier.verify(package.manifest, dek: dek) == ["statement-1", Self.awkward])

        // The reader gives back what the caller gave, with the binding the package wrote.
        let read = try FairPlayKeyEnvelope.assertions(ofManifestJSON: package.manifest)
        #expect(read.map(\.id) == assertions.map(\.id))
        #expect(read.map(\.type) == ["other", "handling"])
        #expect(read.map(\.statement.schema) == ["urn:example:1", nil])
        #expect(read.allSatisfy { $0.binding?.method == "jws" })
        guard case let .string(value) = try #require(read.first).statement.value else {
            Issue.record("the statement value is not a string")
            return
        }
        #expect(Array(value.utf8) == Array(Self.awkward.utf8))

        let changed = try [
            changing(package.manifest) { $0["statement"] = ["format": "json", "schema": "urn:example:1", "value": "x"] },
            changing(package.manifest) { $0["id"] = "statement-2" },
            changing(package.manifest) { $0["scope"] = "tdo" },
        ]
        for manifest in changed {
            #expect(throws: OpenTDFAssertionVerifier.Failure.assertionHash) {
                try OpenTDFAssertionVerifier.verify(manifest, dek: dek)
            }
        }
        // The binding of another package's payload, or a changed segment hash, is for another aggregate hash.
        var root = try object(package.manifest)
        var information = try #require(root["encryptionInformation"] as? [String: Any])
        var integrity = try #require(information["integrityInformation"] as? [String: Any])
        var segments = try #require(integrity["segments"] as? [[String: Any]])
        segments[0]["hash"] = Data(repeating: 0, count: 16).base64EncodedString()
        integrity["segments"] = segments
        information["integrityInformation"] = integrity
        root["encryptionInformation"] = information
        let moved = try JSONSerialization.data(withJSONObject: root)
        #expect(throws: OpenTDFAssertionVerifier.Failure.assertionSignature) {
            try OpenTDFAssertionVerifier.verify(moved, dek: dek)
        }
        #expect(throws: OpenTDFAssertionVerifier.Failure.jws) {
            try OpenTDFAssertionVerifier.verify(package.manifest, dek: Data(repeating: 0, count: 32))
        }
    }

    @Test("the hashed JSON is RFC 8785: names sorted, only what must be escaped escaped, in its shortest form")
    func canonicalJSON() throws {
        let json = try FairPlayKeyEnvelope.canonicalJSON(assertion(value: .string(Self.awkward)))
        #expect(String(decoding: json, as: UTF8.self) == #"{"appliesToState":"encrypted","id":"statement-1","scope":"payload","statement":{"format":"json","schema":"urn:example:1","value":"\"\\/\b\t\n\f\r\u0000\u001f"#
            + "\u{7F}<>&\u{2028}\u{2029}é e\u{301} 日本 🎬\u{FEFF}\u{FFFD}\u{FFFF}" + #""},"type":"other"}"#)
        // Assertion.GetHash() of the OpenTDF Go SDK (sdk/v0.37.0) for the same assertion.
        #expect(SHA256.hash(data: json).map { String(format: "%02x", $0) }.joined() == "afa6928adee1471014a6a3204b987c0afb597cadac334217b13574e407f79739")
        let bare = try FairPlayKeyEnvelope.canonicalJSON(assertion(schema: nil, value: .string("v")))
        #expect(String(decoding: bare, as: UTF8.self) == #"{"appliesToState":"encrypted","id":"statement-1","scope":"payload","statement":{"format":"json","value":"v"},"type":"other"}"#)
    }

    @Test("scalars of every plane reach the manifest as they were hashed")
    func scalarsOfEveryPlane() throws {
        // All of them would exceed the size limit: everything below U+3000, the noncharacters and one in 251.
        let scalars = (UInt32(0) ... 0x10FFFF).filter { $0 < 0x3000 || $0 & 0xFFFE == 0xFFFE || $0 % 251 == 0 }
        var value = ""
        value.unicodeScalars.append(contentsOf: scalars.compactMap(Unicode.Scalar.init))
        let (package, dek) = try package([assertion(value: .string(value))])
        #expect(try OpenTDFAssertionVerifier.verify(package.manifest, dek: dek) == ["statement-1"])
    }

    // MARK: - What is refused

    @Test("assertions no reader could verify, repeated ids, a caller's binding and too much are refused before any work")
    func refused() async throws {
        let over = String(repeating: "a", count: FairPlayKeyEnvelope.maximumAssertionsSize)
        let refused: [(FairPlayKeyEnvelope.AssertionError, [TDFAssertion])] = [
            (.duplicateID("statement-1"), [assertion(), assertion(type: "handling")]),
            (.bindingPresent("statement-1"), [assertion(binding: .init(method: "jws", signature: "a.b.c"))]),
            (.missingMember("id"), [assertion(id: nil)]), (.missingMember("id"), [assertion(id: "")]),
            (.missingMember("type"), [assertion(type: "")]),
            (.missingMember("scope"), [assertion(scope: nil)]),
            (.missingMember("appliesToState"), [assertion(appliesToState: nil)]),
            (.missingMember("format"), [assertion(format: "")]),
            (.missingMember("schema"), [assertion(schema: "")]),
            (.missingMember("value"), [assertion(value: .string(""))]),
            (.unsupportedValue("statement-1"), [assertion(value: .object(["a": .number(1)]))]),
            (.unsupportedValue("statement-1"), [assertion(value: .number(1))]),
            (.unsupportedValue("statement-1"), [assertion(value: .null)]),
            (.tooLarge, [assertion(value: .string(over))]),
            // Small assertions count with their bindings.
            (.tooLarge, (0 ..< 1_000).map { assertion(id: "\($0)") }),
        ]
        // Neither the policy nor the video can be read, and there is no key: any other work would fail otherwise.
        let service = FMP4RecordingProtectionService(kasURL: Self.kasURL, kasPublicKeyPEM: "not a key")
        let video = URL(fileURLWithPath: "/nonexistent.mov")
        for (error, assertions) in refused {
            await #expect(throws: error) {
                try await service.protectVideo(videoURL: video, policyJSON: Data(), profile: .keyEnvelope,
                                               assertions: assertions)
            }
            #expect(throws: error) { try self.package(assertions) }
        }
        await #expect(throws: AssertionError.unsupportedProfile) {
            try await service.protectVideo(videoURL: video, policyJSON: Data(), profile: .legacyV2,
                                           assertions: [assertion()])
        }
    }

    @Test("256 KiB of assertions fits a 2 MiB manifest beside the largest media inventory")
    func sizeLimits() throws {
        let largest = ["master.m3u8"] + ["video", "audio"].flatMap { id in
            ["\(id).m3u8", "\(id)-init.mp4"] + (0 ... 4_092).map { "\(id)-segment\($0).m4s" }
        }
        #expect(largest.count == FairPlayKeyEnvelope.maximumFiles)
        // An assertion that takes the limit exactly, and one byte more.
        let bound = try FairPlayKeyEnvelope.bind([assertion(value: .string("a"))], aggregateHash: Data(count: 16),
                                                 dek: SymmetricKey(size: .bits256))
        let room = FairPlayKeyEnvelope.maximumAssertionsSize - (try FairPlayKeyEnvelope.json(["assertions": bound]).count)
        let most = String(repeating: "a", count: room + 1)
        let (package, dek) = try package([assertion(value: .string(most))], files: largest)
        #expect(package.manifest.count < FairPlayKeyEnvelope.maximumManifestSize)
        #expect(try OpenTDFAssertionVerifier.verify(package.manifest, dek: dek) == ["statement-1"])
        #expect(throws: AssertionError.tooLarge) {
            try FairPlayKeyEnvelope.checkAssertions([assertion(value: .string(most + "a"))])
        }
        // A caller's own policy can still fill the manifest: refused with assertions, and as before without.
        let filler = #","filler":""# + String(repeating: "a", count: 1_600_000) + #"""#
        #expect(throws: AssertionError.tooLarge) { try self.package([assertion()], policyExtra: filler) }
        #expect(try self.package([], policyExtra: filler).package.manifest.count > FairPlayKeyEnvelope.maximumManifestSize)
    }

    @Test("without assertions the manifest has no assertions member")
    func noAssertions() throws {
        let (package, _) = try package([])
        #expect(try Set(object(package.manifest).keys) == ["schemaVersion", "payload", "encryptionInformation"])
        #expect(try FairPlayKeyEnvelope.assertions(ofManifestJSON: package.manifest).isEmpty)
        try FairPlayKeyEnvelope.validateManifest(package.manifest, payload: package.payload)
    }

    @Test("a reader refuses a repeated id, a missing id or binding, and anything but a list")
    func malformedManifest() throws {
        let (package, _) = try package([assertion(), assertion(id: "statement-2")])
        var flattened = try object(package.manifest)
        flattened["assertions"] = ["id": "statement-1"]
        let refused: [(FairPlayKeyEnvelope.AssertionError, Data)] = try [
            (.duplicateID("statement-2"), changing(package.manifest) { $0["id"] = "statement-2" }),
            (.malformedAssertions, changing(package.manifest) { $0["id"] = nil }),
            (.malformedAssertions, changing(package.manifest) { $0["binding"] = nil }),
            (.malformedAssertions, changing(package.manifest) { $0["binding"] = ["method": "jws", "signature": ""] }),
            (.malformedAssertions, changing(package.manifest) { $0["statement"] = nil }),
            (.malformedAssertions, JSONSerialization.data(withJSONObject: flattened)),
        ]
        for (error, manifest) in refused {
            #expect(throws: error) { try FairPlayKeyEnvelope.assertions(ofManifestJSON: manifest) }
            #expect(throws: error) { try FairPlayKeyEnvelope.validateManifest(manifest, payload: package.payload) }
        }
    }

    // MARK: - protectVideo

    @Test("a real recording carries its assertions, bound with its own DEK")
    func recording() async throws {
        let kas = try TestEnvelopeKey()
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("assertions-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let movie = try await SyntheticMovie.make(in: directory, sound: .aac(tracks: 1))
        let service = FMP4RecordingProtectionService(kasURL: Self.kasURL, kasPublicKeyPEM: kas.publicKeyPEM)
        let archive = try await service.protectVideo(
            videoURL: movie, policyJSON: policy(), profile: .keyEnvelope,
            assertions: [assertion(), assertion(id: Self.awkward, value: .string(Self.awkward))])
        let zip = try Archive(data: archive, accessMode: .read)
        var files: [String: Data] = [:]
        for entry in zip { _ = try zip.extract(entry) { files[entry.path, default: Data()].append($0) } }
        let manifestEntry = files.removeValue(forKey: "manifest.json")
        let payloadEntry = files.removeValue(forKey: "0.payload")
        let manifest = try #require(manifestEntry), payload = try #require(payloadEntry)
        try FairPlayKeyEnvelope.validateManifest(manifest, payload: payload)
        try FairPlayKeyEnvelope.verifyInventory(manifestJSON: manifest, files: files)
        let dek = try dek(of: manifest, kas)
        #expect(try OpenTDFAssertionVerifier.verify(manifest, dek: dek) == ["statement-1", Self.awkward])
        // For a check with the OpenTDF Go SDK, whose reader verifies assertions as it rebuilds the key.
        if let path = ProcessInfo.processInfo.environment["ARKAVO_ENVELOPE_FIXTURE_DIR"] {
            let output = URL(fileURLWithPath: path).appendingPathComponent("assertions", isDirectory: true)
            try FileManager.default.createDirectory(at: output, withIntermediateDirectories: true)
            try archive.write(to: output.appendingPathComponent("envelope.tdf"))
            try dek.write(to: output.appendingPathComponent("test-dek.bin"))
        }
    }
}

/// Verifies a manifest's assertions as the OpenTDF Go SDK's `Reader.buildKey`, `Assertion.Verify` and
/// `Assertion.GetHash` do (opentdf/platform, sdk/v0.37.0), apart from the code under test.
enum OpenTDFAssertionVerifier {
    enum Failure: Error { case jws, assertionHash, assertionSignature }

    /// The ids of the verified assertions, in order.
    static func verify(_ manifestJSON: Data, dek: Data) throws -> [String] {
        let manifest = try #require(JSONSerialization.jsonObject(with: manifestJSON) as? [String: Any])
        let information = try #require(manifest["encryptionInformation"] as? [String: Any])
        let integrity = try #require(information["integrityInformation"] as? [String: Any])
        var aggregate = Data()
        for segment in try #require(integrity["segments"] as? [[String: Any]]) {
            let hash = try #require(segment["hash"] as? String)
            aggregate += try #require(Data(base64Encoded: hash))
        }
        return try #require(manifest["assertions"] as? [[String: Any]]).map { assertion in
            let binding = try #require(assertion["binding"] as? [String: String])
            let parts = try #require(binding["signature"]).split(separator: ".", omittingEmptySubsequences: false)
            guard binding["method"] == "jws", parts.count == 3, let signature = decode(parts[2]),
                  let header = try decode(parts[0]).map(strings), header["alg"] == "HS256",
                  HMAC<SHA256>.isValidAuthenticationCode(signature, authenticating: Data("\(parts[0]).\(parts[1])".utf8),
                                                         using: SymmetricKey(data: dek)),
                  let claims = try decode(parts[1]).map(strings) else { throw Failure.jws }

            let hash = Data(SHA256.hash(data: Data(jcs(assertion.filter { $0.key != "binding" }).utf8)))
            let hex = hash.map { ($0 < 16 ? "0" : "") + String($0, radix: 16) }.joined()
            guard claims["assertionHash"] == hex else { throw Failure.assertionHash }
            // Without a schemaVersion (before 4.3.0) the hash is appended as hex.
            let appended = manifest["schemaVersion"] == nil ? Data(hex.utf8) : hash
            guard claims["assertionSig"] == (aggregate + appended).base64EncodedString() else {
                throw Failure.assertionSignature
            }
            return try #require(assertion["id"] as? String)
        }
    }

    private static func strings(_ json: Data) throws -> [String: String] {
        try #require(JSONSerialization.jsonObject(with: json) as? [String: String])
    }

    /// Unpadded base64url.
    private static func decode(_ part: Substring) -> Data? {
        guard !part.contains("=") else { return nil }
        let base64 = part.replacing("-", with: "+").replacing("_", with: "/")
        return Data(base64Encoded: base64 + String(repeating: "=", count: (4 - base64.count % 4) % 4))
    }

    /// RFC 8785 for objects and strings, which are all an assertion holds.
    private static func jcs(_ value: Any) -> String {
        if let object = value as? [String: Any] {
            let names = object.keys.sorted { $0.utf16.lexicographicallyPrecedes($1.utf16) }
            return "{" + names.map { jcs($0) + ":" + jcs(object[$0]!) }.joined(separator: ",") + "}"
        }
        guard let string = value as? String else { return "unsupported" }
        let short: [Unicode.Scalar: String] = ["\"": "\\\"", "\\": "\\\\", "\u{8}": "\\b", "\t": "\\t", "\n": "\\n",
                                               "\u{C}": "\\f", "\r": "\\r"]
        return "\"" + string.unicodeScalars.map { scalar in
            if let escape = short[scalar] { return escape }
            guard scalar.value < 0x20 else { return String(scalar) }
            return "\\u00" + (scalar.value < 16 ? "0" : "") + String(scalar.value, radix: 16)
        }.joined() + "\""
    }
}
