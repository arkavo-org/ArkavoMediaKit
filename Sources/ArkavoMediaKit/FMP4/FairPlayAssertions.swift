import CryptoKit
import Foundation
import OpenTDFKit

/// TDF assertions in a key-envelope package: the caller's statements, each bound to the package with its DEK.
extension FairPlayKeyEnvelope {
    /// The most bytes the manifest's `assertions` member may take, bindings included (256 KiB). It fits beside the
    /// largest media inventory (under 1 MiB of base64 policy).
    public static let maximumAssertionsSize = 262_144
    /// The largest manifest written with assertions (2 MiB), which is what the license service takes in a key request.
    /// Within `maximumAssertionsSize`, only a caller's policy of hundreds of KiB reaches it.
    public static let maximumManifestSize = 2_097_152

    public enum AssertionError: Swift.Error, Equatable {
        /// Assertions were given for a profile other than `.keyEnvelope`, the only one that carries them.
        case unsupportedProfile
        /// An assertion without this member, or with it empty.
        case missingMember(String)
        /// The assertion with this id came with a `binding`.
        case bindingPresent(String)
        /// The statement value of the assertion with this id is not a string. OpenTDF readers hash any other value
        /// differently (the Go SDK as a string of JSON, the web SDK as the JSON itself), so no binding suits them all.
        case unsupportedValue(String)
        /// Two assertions have this id.
        case duplicateID(String)
        /// The assertions exceed `maximumAssertionsSize`, or the manifest with them `maximumManifestSize`.
        case tooLarge
        /// The manifest's `assertions` is not a list of assertions, each with an `id` and a `jws` binding.
        case malformedAssertions
    }

    /// Refuses assertions that `bind` would, before there is a DEK or anything to bind them to.
    static func checkAssertions(_ assertions: [TDFAssertion]) throws {
        // A dry run: no binding's size depends on the key or the hash.
        _ = try bind(assertions, aggregateHash: Data(count: 16), dek: SymmetricKey(size: .bits256))
    }

    /// The manifest's `assertions` member: each of `assertions`, checked and bound to the payload with `dek`.
    ///
    /// The binding is the one the OpenTDF Go SDK writes (`signAssertions`) and verifies (`Reader.buildKey`): a compact
    /// HS256 JWS of `assertionHash`, the hex SHA-256 of `canonicalJSON(_:)`, and `assertionSig`, the base64 of
    /// `aggregateHash` followed by that SHA-256. It follows as raw bytes, not hex, because the manifest has a
    /// `schemaVersion`. `aggregateHash` is the segments' hashes, decoded and joined in order.
    /// - Throws: `AssertionError`, `tooLarge` for more than `maximumAssertionsSize` included.
    static func bind(_ assertions: [TDFAssertion], aggregateHash: Data, dek: SymmetricKey) throws -> [[String: Any]] {
        var ids = Set<String>()
        let bound = try assertions.map { assertion in
            let canonical = try canonicalJSON(assertion)
            // The manifest gets what was hashed, not the caller's value.
            guard var member = try JSONSerialization.jsonObject(with: canonical) as? [String: Any],
                  let id = member["id"] as? String else { throw AssertionError.malformedAssertions }
            guard ids.insert(id).inserted else { throw AssertionError.duplicateID(id) }
            let hash = SHA256.hash(data: canonical)
            let hex = hash.map { String(format: "%02x", $0) }.joined()
            let claims = #"{"assertionHash":"\#(hex)","assertionSig":"\#((aggregateHash + hash).base64EncodedString())"}"#
            let input = base64URL(Data(#"{"alg":"HS256","typ":"JWT"}"#.utf8)) + "." + base64URL(Data(claims.utf8))
            let signature = Data(HMAC<SHA256>.authenticationCode(for: Data(input.utf8), using: dek))
            member["binding"] = ["method": "jws", "signature": input + "." + base64URL(signature)]
            return member
        }
        guard try json(["assertions": bound]).count <= maximumAssertionsSize else { throw AssertionError.tooLarge }
        return bound
    }

    /// The assertion without its binding as RFC 8785 (JCS) JSON, which is what OpenTDF readers hash.
    ///
    /// Every member is a string and every name is known, so sorted names and escaped strings are the whole of JCS here.
    /// Refuses what readers would hash differently: a statement value that is not a string (`unsupportedValue`), and an
    /// empty or absent member, which the Go SDK drops (`format`, `schema`, `value`, `appliesToState`) or adds (`scope`).
    /// Only `schema` may be absent.
    static func canonicalJSON(_ assertion: TDFAssertion) throws -> Data {
        func string(_ name: String, _ value: String?) throws -> String {
            guard let value, !value.isEmpty else { throw AssertionError.missingMember(name) }
            return #""\#(name)":\#(canonicalString(value))"#
        }
        let id = try string("id", assertion.id)
        guard assertion.binding == nil else { throw AssertionError.bindingPresent(assertion.id ?? "") }
        guard case let .string(value) = assertion.statement.value else {
            throw AssertionError.unsupportedValue(assertion.id ?? "")
        }
        let statement = try [
            string("format", assertion.statement.format.rawValue),
            assertion.statement.schema.map { try string("schema", $0) },
            string("value", value),
        ].compactMap(\.self).joined(separator: ",")
        let members = try [
            string("appliesToState", assertion.appliesToState), id, string("scope", assertion.scope),
            #""statement":{\#(statement)}"#, string("type", assertion.type),
        ].joined(separator: ",")
        return Data("{\(members)}".utf8)
    }

    /// `value` as an RFC 8785 §3.2.2.2 string: only `"`, `\` and the control characters below U+0020 are escaped, the
    /// latter in their short form where JSON has one, else as lower-case `\u00xx`.
    private static func canonicalString(_ value: String) -> String {
        var json = Data([UInt8(ascii: "\"")])
        for byte in value.utf8 {
            switch byte {
            case UInt8(ascii: "\""), UInt8(ascii: "\\"): json.append(contentsOf: [UInt8(ascii: "\\"), byte])
            case 0x08: json.append(contentsOf: #"\b"#.utf8)
            case 0x09: json.append(contentsOf: #"\t"#.utf8)
            case 0x0A: json.append(contentsOf: #"\n"#.utf8)
            case 0x0C: json.append(contentsOf: #"\f"#.utf8)
            case 0x0D: json.append(contentsOf: #"\r"#.utf8)
            case ..<0x20: json.append(contentsOf: String(format: #"\u%04x"#, byte).utf8)
            default: json.append(byte)
            }
        }
        json.append(UInt8(ascii: "\""))
        return String(decoding: json, as: UTF8.self)
    }

    private static func base64URL(_ data: Data) -> String {
        data.base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }

    /// The assertions of a parsed manifest: see `assertions(ofManifestJSON:)`.
    static func assertions(in manifest: [String: Any]) throws -> [TDFAssertion] {
        guard let member = manifest["assertions"] else { return [] }
        guard let list = member as? [Any],
              let assertions = try? JSONDecoder().decode([TDFAssertion].self,
                                                         from: JSONSerialization.data(withJSONObject: list))
        else { throw AssertionError.malformedAssertions }
        var ids = Set<String>()
        for assertion in assertions {
            guard let id = assertion.id, !id.isEmpty, let binding = assertion.binding, binding.method == "jws",
                  !binding.signature.isEmpty else { throw AssertionError.malformedAssertions }
            guard ids.insert(id).inserted else { throw AssertionError.duplicateID(id) }
        }
        return assertions
    }
}
