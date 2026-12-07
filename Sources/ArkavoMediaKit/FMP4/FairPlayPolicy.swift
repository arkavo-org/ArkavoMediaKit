import CryptoKit
import Foundation

/// TDF policy helpers for FairPlay (fMP4/CBCS) archives.
///
/// The arks license service (arkavo-rs PR #75, `tdf_policy.rs::check_manifest`)
/// verifies `policyBinding.hash == base64(HMAC-SHA256(key: DEK, msg:
/// utf8(encryptionInformation.policy)))` — the OpenTDF spec form with the raw
/// digest. OpenTDFKit 5's `TDFCrypto.policyBinding` emits the same form
/// (OpenTDFKit 4 emitted `base64(hex(...))`, which arks refuses); the FairPlay
/// path still computes it here, pinned to the arks fixture.
///
/// The policy `uuid` names the package's keys. In profile v2 each component's key URI is `skd://<uuid>/<id>` and its
/// SPC content identifier `<uuid>/<id>` (ADR-0055 §6 in arkavo-ios). In profile v1 they were `skd://<uuid>` and the uuid.
public enum FairPlayPolicy {
    public enum Error: Swift.Error, Equatable {
        case notJSONObject
        case missingUUID
        case invalidUUID(String)
        case duplicateKey(String)
        case unsupportedJSON(String)
    }

    /// Placeholder policy for public content, `{"uuid":"<lowercase uuid>","body":{}}`.
    /// arks (after PR #75) refuses a policy with no data attributes, so content
    /// protected with this plays only against the pre-#75 license service.
    public static func placeholderJSON() -> Data {
        Data("{\"uuid\":\"\(UUID().uuidString.lowercased())\",\"body\":{}}".utf8)
    }

    /// Validates a complete, unambiguous UTF-8 JSON object before a client classifies an archive.
    /// Unlike UUID validation this accepts a manifest or any object; it refuses malformed syntax,
    /// duplicate members, trailing commas, non-finite numbers and nesting deeper than 64.
    public static func validateJSONStructure(_ json: Data) throws {
        guard isPlainUTF8Object(json),
              let object = try? JSONSerialization.jsonObject(with: json) as? [String: Any]
        else { throw Error.notJSONObject }
        guard JSONSerialization.isValidJSONObject(object) else {
            throw Error.unsupportedJSON("non-finite number")
        }
        try checkStructure(of: json)
    }

    /// The policy's `uuid` exactly as written (arks compares the SPC asset id
    /// with it verbatim). Throws unless it is a lower-case canonical UUID, and
    /// refuses JSON that arks' serde_json would read differently from
    /// JSONSerialization or refuse outright: anything but BOM-less UTF-8,
    /// duplicate keys (serde keeps the last, JSONSerialization the first),
    /// trailing commas, non-finite numbers, deep nesting.
    public static func uuid(ofPolicyJSON json: Data) throws -> String {
        let object = try unambiguousPolicy(json)
        guard let raw = object["uuid"] as? String, !raw.isEmpty else {
            throw Error.missingUUID
        }
        guard let parsed = UUID(uuidString: raw), raw == parsed.uuidString.lowercased() else {
            throw Error.invalidUUID(raw)
        }
        return raw
    }

    /// The Policy ID of a TDF manifest: the `uuid` of the policy in its `encryptionInformation.policy`
    /// (`policyID(ofPolicyBase64:)`). Throws `missingUUID` when the manifest has no policy.
    static func policyID(ofManifestJSON json: Data) throws -> String {
        guard let manifest = try? JSONSerialization.jsonObject(with: json) as? [String: Any],
              let info = manifest["encryptionInformation"] as? [String: Any],
              let policyBase64 = info["policy"] as? String
        else { throw Error.missingUUID }
        return try policyID(ofPolicyBase64: policyBase64)
    }

    /// The Policy ID of a protected item: the `uuid` of its base64 policy, lowercased. The Policy ID is the item's one
    /// identifier. A reader takes it in the hyphenated 8-4-4-4-12 form in either case (`isUUIDShaped(_:)`) and
    /// lowercases it before any use, as the node, the license service (arkavo-rs#198) and the viewer read it; a writer
    /// emits lowercase only (`uuid(ofPolicyJSON:)`).
    ///
    /// Throws `missingUUID` when the policy is not base64 or has no `uuid`; `invalidUUID` when the `uuid` is in any
    /// other form (a name, 32 bare hex digits, `{braced}`, `urn:uuid:`); and, for a policy that readers could read
    /// differently (`unambiguousPolicy(_:)`), `notJSONObject`, `unsupportedJSON` or `duplicateKey`. Such an item has no
    /// Policy ID, so no key is asked for. Unlike `uuid(ofPolicyJSON:)` this judges only the `uuid` of an item already made: use it to read a
    /// package's Policy ID, and `uuid(ofPolicyJSON:)` to check a policy before writing one.
    public static func policyID(ofPolicyBase64 base64: String) throws -> String {
        guard let policyData = Data(base64Encoded: base64) else { throw Error.missingUUID }
        let policy = try unambiguousPolicy(policyData)
        guard let uuid = policy["uuid"] as? String, !uuid.isEmpty else { throw Error.missingUUID }
        guard isUUIDShaped(uuid) else { throw Error.invalidUUID(uuid) }
        return uuid.lowercased()
    }

    /// A policy every reader reads the same way, as one JSON object: refused, as by `uuid(ofPolicyJSON:)`, unless it is
    /// BOM-less UTF-8 holding one object with finite numbers, no member name repeated in any object, no trailing comma,
    /// nesting of at most 64, and no member that a reader matching names without regard to case could take for another
    /// (`readsAsAnotherMember`).
    ///
    /// - Throws: `notJSONObject`, `unsupportedJSON` or `duplicateKey`.
    static func unambiguousPolicy(_ json: Data) throws -> [String: Any] {
        guard isPlainUTF8Object(json),
              let object = try? JSONSerialization.jsonObject(with: json) as? [String: Any]
        else {
            throw Error.notJSONObject
        }
        // JSONSerialization reads -1e400 as -inf; serde refuses it.
        guard JSONSerialization.isValidJSONObject(object) else {
            throw Error.unsupportedJSON("non-finite number")
        }
        try checkStructure(of: json, isPolicy: true)
        return object
    }

    /// Whether `key`, a member name of a policy object at `depth` (1 for the policy itself), could be read as another
    /// member by a reader that matches names without regard to case: any spelling of `uuid` at the top but `uuid`.
    static func readsAsAnotherMember(_ key: [UInt8], depth: Int) -> Bool {
        guard depth == 1, key.count == 4, key != Array("uuid".utf8) else { return false }
        return key.map { (UInt8(ascii: "A")...UInt8(ascii: "Z")).contains($0) ? $0 | 0x20 : $0 } == Array("uuid".utf8)
    }

    /// Whether `value` is written as a Policy ID: 36 bytes, `-` at offsets 8, 13, 18 and 23 and a hex digit of either
    /// case everywhere else. ArkavoKit's catalog check, the node and the license service classify the same way.
    static func isUUIDShaped(_ value: String) -> Bool {
        let bytes = Array(value.utf8)
        guard bytes.count == 36 else { return false }
        return bytes.indices.allSatisfy { index in
            let byte = bytes[index]
            if [8, 13, 18, 23].contains(index) { return byte == UInt8(ascii: "-") }
            return (UInt8(ascii: "0")...UInt8(ascii: "9")).contains(byte)
                || (UInt8(ascii: "a")...UInt8(ascii: "f")).contains(byte)
                || (UInt8(ascii: "A")...UInt8(ascii: "F")).contains(byte)
        }
    }

    /// BOM-less UTF-8, no NUL bytes (so not UTF-16 or UTF-32), opening with `{`.
    static func isPlainUTF8Object(_ json: Data) -> Bool {
        guard !json.contains(0), String(data: json, encoding: .utf8) != nil else { return false }
        let whitespace: Set<UInt8> = [0x20, 0x09, 0x0A, 0x0D]
        return json.first { !whitespace.contains($0) } == UInt8(ascii: "{")
    }

    /// Refuses, in JSON that has already parsed, what serde_json reads
    /// differently or not at all: a key repeated in one object (decoded, so
    /// `"uuid"` is `uuid`, and compared by code units as serde does), a
    /// trailing comma (JSONSerialization allows one), nesting deeper than 64.
    /// Call it only on bytes JSONSerialization has parsed: it does not check that a string is terminated.
    /// For a policy (`isPolicy`) it also refuses a member name `readsAsAnotherMember`.
    static func checkStructure(of json: Data, isPolicy: Bool = false) throws {
        enum Container { case object(Set<[UInt8]>), array }
        let bytes = [UInt8](json)
        var stack: [Container] = []
        var expectingKey = false
        var afterComma = false
        var index = 0
        while index < bytes.count {
            let byte = bytes[index]
            switch byte {
            case 0x20, 0x09, 0x0A, 0x0D:
                index += 1
                continue
            case UInt8(ascii: "{"), UInt8(ascii: "["):
                guard stack.count < 64 else { throw Error.unsupportedJSON("nested deeper than 64") }
                stack.append(byte == UInt8(ascii: "{") ? .object([]) : .array)
                expectingKey = byte == UInt8(ascii: "{")
            case UInt8(ascii: "}"), UInt8(ascii: "]"):
                guard !afterComma else { throw Error.unsupportedJSON("trailing comma") }
                stack.removeLast()
                expectingKey = false
            case UInt8(ascii: ","):
                if case .object = stack.last { expectingKey = true }
            case UInt8(ascii: "\""):
                var end = index + 1
                while bytes[end] != UInt8(ascii: "\"") {
                    end += bytes[end] == UInt8(ascii: "\\") ? 2 : 1
                }
                if expectingKey, case var .object(keys) = stack.last {
                    let token = Data(bytes[index ... end])
                    let key = (try? JSONSerialization.jsonObject(with: token, options: .fragmentsAllowed)) as? String ?? ""
                    guard keys.insert(Array(key.utf8)).inserted,
                          !(isPolicy && readsAsAnotherMember(Array(key.utf8), depth: stack.count))
                    else { throw Error.duplicateKey(key) }
                    stack[stack.count - 1] = .object(keys)
                }
                expectingKey = false
                index = end
            default:
                break
            }
            afterComma = byte == UInt8(ascii: ",")
            index += 1
        }
    }

    /// `base64(HMAC-SHA256(key: dek, msg: utf8(policyBase64)))`.
    public static func binding(policyBase64: String, dek: Data) -> String {
        let mac = HMAC<SHA256>.authenticationCode(
            for: Data(policyBase64.utf8), using: SymmetricKey(data: dek))
        return Data(mac).base64EncodedString()
    }
}
