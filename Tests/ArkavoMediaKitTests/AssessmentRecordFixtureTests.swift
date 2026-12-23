import CryptoKit
import Foundation
import OpenTDFKit
import Testing
@testable import ArkavoMediaKit

/// `Fixtures/AssessmentRecord`, the files a license service's tests use: this package's code agrees with every result it
/// can judge, and the rest is judged here, apart from the generator (`tools/fixtures/assessment_record.py`).
@Suite("Assessment record test files")
struct AssessmentRecordFixtureTests {
    struct Expected: Decodable {
        struct Device: Decodable {
            let appId, keyId: String
            let publicKey: Data
        }

        struct Case: Decodable, Sendable, CustomTestStringConvertible {
            let name, manifest, payload, dek, result, reason: String
            let check: String?
            var testDescription: String { name }
        }

        let device: Device
        let cases: [Case]
    }

    private static let schema = "urn:arkavo:creator:assessment-record:2"
    private static let categoryAttribute = "https://arkavo.net/attr/content-category/value/"

    private static func file(_ path: String) throws -> Data {
        let fixtures = try #require(Bundle.module.url(forResource: "Fixtures", withExtension: nil))
        return try Data(contentsOf: fixtures.appendingPathComponent("AssessmentRecord").appendingPathComponent(path))
    }

    private static func expected() throws -> Expected {
        try JSONDecoder().decode(Expected.self, from: file("expected.json"))
    }

    /// A case's files, its payload opened.
    private struct Package {
        let manifest, payload, dek, plaintext, policyJSON: Data
        let root, information, policy, envelope: [String: Any]

        init(_ item: Expected.Case) throws {
            manifest = try file(item.manifest)
            payload = try file(item.payload)
            dek = Data(hex: String(decoding: try file(item.dek), as: UTF8.self).trimmingCharacters(in: .newlines))
            plaintext = try AES.GCM.open(.init(combined: payload), using: SymmetricKey(data: dek))
            root = try Self.object(manifest)
            information = try #require(root["encryptionInformation"] as? [String: Any])
            let encodedPolicy = try #require(information["policy"] as? String)
            policyJSON = try #require(Data(base64Encoded: encodedPolicy))
            policy = try Self.object(policyJSON)
            envelope = try Self.object(plaintext)
        }

        var assertions: [[String: Any]] { root["assertions"] as? [[String: Any]] ?? [] }

        static func object(_ json: Data) throws -> [String: Any] {
            try #require(JSONSerialization.jsonObject(with: json) as? [String: Any])
        }
    }

    // MARK: - The results

    @Test("every case fails the one check it names, or none", arguments: try expected().cases)
    func result(_ item: Expected.Case) throws {
        #expect(try failedChecks(item) == Set([item.check].compactMap(\.self)))
        #expect(item.result == (item.check == nil ? "accept" : "refuse"))
        #expect(!item.reason.isEmpty)
    }

    private func failedChecks(_ item: Expected.Case) throws -> Set<String> {
        var failed: Set<String> = []
        func check(_ name: String, _ passed: Bool) { if !passed { failed.insert(name) } }
        let device = try Self.expected().device, package = try Package(item)

        // The package's own reader takes every manifest but one with a repeated assertion id.
        do {
            try FairPlayKeyEnvelope.validateManifest(package.manifest, payload: package.payload)
        } catch FairPlayKeyEnvelope.AssertionError.duplicateID {
            failed.insert("assessment-count")
        }
        let access = try #require((package.information["keyAccess"] as? [[String: Any]])?.first)
        #expect((access["policyBinding"] as? [String: String])?["hash"]
            == FairPlayPolicy.binding(policyBase64: package.policyJSON.base64EncodedString(), dek: package.dek))
        let integrity = try #require(package.information["integrityInformation"] as? [String: Any])
        let rootSignature = HMAC<SHA256>.authenticationCode(for: package.payload.suffix(16), using: SymmetricKey(data: package.dek))
        #expect((integrity["rootSignature"] as? [String: String])?["sig"] == Data(rootSignature).base64EncodedString())
        #expect(package.envelope["files"] as? [[String: String]] == package.policy["arkavo:media"] as? [[String: String]])

        // The media key the envelope gives is the one the policy names.
        let track = try #require((package.envelope["tracks"] as? [[String: String]])?.first)
        let key = try #require(Data(base64Encoded: track["key"] ?? ""))
        let component = try #require((package.policy[FairPlayComponents.policyKey] as? [[String: String]])?.first)
        check("media-key", FairPlayComponents.keyBinding(key: key, component: .video) == component["keyBinding"])

        // One assessment, bound, of the exact schema.
        if !package.assertions.isEmpty {
            do {
                _ = try OpenTDFAssertionVerifier.verify(package.manifest, dek: package.dek)
            } catch is OpenTDFAssertionVerifier.Failure {
                failed.insert("assertion-binding")
            }
        }
        let assessments = package.assertions.compactMap { $0["statement"] as? [String: String] }
            .filter { $0["schema"]?.lowercased() == Self.schema }
        check("assessment-count", assessments.count == 1)
        let record = assessments.first?["value"].map { Data($0.utf8) }
        if let statement = assessments.first, let record {
            check("assessment-schema", statement["schema"] == Self.schema)
            let members = try Package.object(record)
            #expect(Set(members.keys) == ["categories", "configDigest", "coverage", "schema"])
            #expect((members["configDigest"] as? String)?.count == 43)
            let body = try #require(package.policy["body"] as? [String: Any])
            let values = try #require(body["dataAttributes"] as? [[String: String]]).map {
                $0["attribute"]?.replacingOccurrences(of: Self.categoryAttribute, with: "")
            }
            let categories = try #require(members["categories"] as? [String])
            check("record-policy", (categories.isEmpty ? ["none"] : categories) == values)
        }

        // The device signature, whose shape the package's writer checks.
        let member = package.envelope["deviceSignature"] as? [String: String] ?? [:]
        let keyId = member["keyId"] ?? "", assertion = Data(base64Encoded: member["assertion"] ?? "") ?? Data()
        let written = try? FairPlayKeyEnvelope.deviceSignatureMember(.init(keyId: keyId, assertion: assertion))
        check("device-signature", written == member)
        guard !member.isEmpty else { return failed }
        check("key-id", keyId == device.keyId)
        var cbor = CBOR(assertion)
        let attested = try #require(try cbor.read() as? [String: Any])
        #expect(cbor.isAtEnd && Set(attested.keys) == ["signature", "authenticatorData"])
        let data = try #require(attested["authenticatorData"] as? Data), signature = try #require(attested["signature"] as? Data)
        check("app-id", data.prefix(32) == Data(SHA256.hash(data: Data(device.appId.utf8))))
        #expect(data[32] == 0xC0)
        var extensions = CBOR(data.dropFirst(37))
        let category = try #require(try extensions.read() as? [String: Any])["apple_validation_category_01"]
        #expect(extensions.isAtEnd)
        // TestFlight or the App Store.
        check("build-category", [Data([2, 0, 0, 0]), Data([4, 0, 0, 0])].contains(category as? Data))
        if let record {
            let clientDataHash = SHA256.hash(data: Data("arkavo-assessment-record-v2\n".utf8)
                + SHA256.hash(data: record) + SHA256.hash(data: package.policyJSON))
            // The nonce is the message: CryptoKit hashes it again.
            let nonce = Data(SHA256.hash(data: data + clientDataHash))
            check("signature", try P256.Signing.PublicKey(x963Representation: device.publicKey)
                .isValidSignature(P256.Signing.ECDSASignature(derRepresentation: signature), for: nonce))
        }
        return failed
    }

    // MARK: - The bytes

    @Test("this package makes the policy, envelope and bindings of the accepted cases byte for byte",
          arguments: try expected().cases.filter { $0.result == "accept" })
    func bytes(_ item: Expected.Case) throws {
        let package = try Package(item)
        let track = try #require((package.envelope["tracks"] as? [[String: String]])?.first)
        let caller = try JSONSerialization.data(withJSONObject: package.policy.filter { ["uuid", "body"].contains($0.key) })
        let media = try #require(package.policy["arkavo:media"] as? [[String: String]])
        let draft = try FairPlayKeyEnvelope.draft(
            componentKeys: [.init(component: .video, key: try #require(Data(base64Encoded: track["key"] ?? "")))],
            iv: try #require(Data(base64Encoded: track["iv"] ?? "")), policyJSON: caller,
            mediaDigests: Dictionary(uniqueKeysWithValues: media.map { ($0["name"] ?? "", $0["sha256"] ?? "") }))
        #expect(draft.policyJSON == package.policyJSON)

        let member = try #require(package.envelope["deviceSignature"] as? [String: String])
        let signature = FairPlayKeyEnvelope.DeviceSignature(
            keyId: member["keyId"] ?? "", assertion: try #require(Data(base64Encoded: member["assertion"] ?? "")))
        #expect(try draft.plaintext(deviceSignature: signature) == package.plaintext)

        let assertions = try FairPlayKeyEnvelope.assertions(ofManifestJSON: package.manifest).map {
            TDFAssertion(id: $0.id, type: $0.type, scope: $0.scope, appliesToState: $0.appliesToState,
                         statement: $0.statement, binding: nil)
        }
        let bound = try FairPlayKeyEnvelope.bind(assertions, aggregateHash: package.payload.suffix(16),
                                                 dek: SymmetricKey(data: package.dek))
        #expect(try FairPlayKeyEnvelope.json(["assertions": bound])
            == FairPlayKeyEnvelope.json(["assertions": package.assertions]))
    }

    @Test("the keys the README lists open the files")
    func keys() throws {
        let expected = try Self.expected()
        let first = try Package(try #require(expected.cases.first))
        let access = try #require((first.information["keyAccess"] as? [[String: Any]])?.first)
        let seed = Data(SHA512.hash(data: Data("arkavo test vector: envelope key".utf8)))
        let envelopeKey = try MLKEM1024.PrivateKey(seedRepresentation: seed, publicKey: nil)
        #expect(access["kid"] as? String == FairPlayEnvelopeKey.keyID(for: envelopeKey.publicKey))
        let wrapped = try #require(Data(base64Encoded: access["wrappedKey"] as? String ?? ""))
        #expect(TDFCrypto.data(from: try TDFCrypto.unwrapSymmetricKeyWithMLKEM1024(
            privateKey: envelopeKey, wrappedKey: wrapped)) == first.dek)
        #expect(expected.device.keyId == Data(SHA256.hash(data: expected.device.publicKey)).base64EncodedString())
        let readme = String(decoding: try Self.file("README.md"), as: UTF8.self)
        for listed in [expected.device.publicKey.base64EncodedString(), expected.device.keyId, expected.device.appId,
                       seed.map { String(format: "%02x", $0) }.joined()] + expected.cases.map(\.name) {
            #expect(readme.contains("`\(listed)`"))
        }
    }
}

/// Reads the CBOR an App Attest assertion holds: integers, byte and text strings, and maps of definite length.
private struct CBOR {
    private struct Unsupported: Error {}
    private var bytes: ArraySlice<UInt8>

    init(_ data: Data) { bytes = [UInt8](data)[...] }

    var isAtEnd: Bool { bytes.isEmpty }

    mutating func read() throws -> Any {
        let head = try take(1)[0]
        var argument = Int(head & 0x1F)
        if argument >= 24 {
            guard argument < 26 else { throw Unsupported() }
            argument = try take(argument == 24 ? 1 : 2).reduce(0) { $0 << 8 | Int($1) }
        }
        switch head >> 5 {
        case 0: return argument
        case 2: return Data(try take(argument))
        case 3: return String(decoding: try take(argument), as: UTF8.self)
        case 5:
            var map: [String: Any] = [:]
            for _ in 0 ..< argument {
                guard let name = try read() as? String, map[name] == nil else { throw Unsupported() }
                map[name] = try read()
            }
            return map
        default: throw Unsupported()
        }
    }

    private mutating func take(_ count: Int) throws -> [UInt8] {
        guard bytes.count >= count else { throw Unsupported() }
        defer { bytes = bytes.dropFirst(count) }
        return Array(bytes.prefix(count))
    }
}
