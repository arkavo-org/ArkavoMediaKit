import Foundation

/// The device signature in a key-envelope package: the caller's device signs the final policy, and only the license
/// service, which opens the envelope, reads the signature.
extension FairPlayKeyEnvelope {
    /// The most characters `keyId` and the base64 of `assertion` may take together, which is what the license service
    /// accepts: with a 44-character `keyId`, an assertion of 3,039 bytes.
    public static let maximumDeviceSignatureSize = 4_096

    /// A device's signature over a package's policy, such as an App Attest assertion. `seal` puts it in the encrypted
    /// envelope as `deviceSignature`. It stays out of the manifest, logs and errors, so its description is only its name.
    public struct DeviceSignature: Sendable, CustomStringConvertible, CustomReflectable {
        /// The id of the signing key, as App Attest gives it: padded standard base64 of 32 bytes.
        public let keyId: String
        /// The signature object's bytes, as App Attest returns them (CBOR). The package does not read them.
        public let assertion: Data

        public init(keyId: String, assertion: Data) {
            self.keyId = keyId
            self.assertion = assertion
        }

        public var description: String { "DeviceSignature" }
        public var customMirror: Mirror { Mirror(self, children: []) }
    }

    /// None of them carries a value of the signature.
    public enum DeviceSignatureError: Swift.Error, Equatable {
        /// A device signature was asked for with a profile other than `.keyEnvelope`, the only one that carries it.
        case unsupportedProfile
        /// `keyId` is not canonical padded standard base64 of 32 bytes.
        case invalidKeyID
        case emptyAssertion
        /// More than `maximumDeviceSignatureSize`.
        case tooLarge
    }

    /// The envelope's `deviceSignature` member: exactly `keyId` and `assertion`, both canonical padded standard base64.
    static func deviceSignatureMember(_ signature: DeviceSignature) throws -> [String: String] {
        guard let key = Data(base64Encoded: signature.keyId), key.count == 32,
              key.base64EncodedString() == signature.keyId else { throw DeviceSignatureError.invalidKeyID }
        guard !signature.assertion.isEmpty else { throw DeviceSignatureError.emptyAssertion }
        let assertion = signature.assertion.base64EncodedString()
        guard signature.keyId.utf8.count + assertion.utf8.count <= maximumDeviceSignatureSize else {
            throw DeviceSignatureError.tooLarge
        }
        return ["keyId": signature.keyId, "assertion": assertion]
    }
}
