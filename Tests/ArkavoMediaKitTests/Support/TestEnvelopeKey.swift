import CryptoKit
import Foundation
import OpenTDFKit
import Testing

/// A per-test ML-KEM-1024 key standing in for the license service's envelope key. Packagers wrap the envelope DEK
/// to `publicKey` (`mlkem-wrapped`); tests open it with `unwrap(_:)`, OpenTDFKit's
/// `TDFCrypto.unwrapSymmetricKeyWithMLKEM1024`, as the license service does with its private key.
///
/// Generated at runtime so no key material lives in source.
struct TestEnvelopeKey {
    let privateKey: MLKEM1024.PrivateKey
    /// The SubjectPublicKeyInfo PEM `media/v1/envelope-key` serves.
    let publicKeyPEM: String
    /// The license service's kid for this key: the first 32 lowercase hex characters of SHA-256 over its SPKI DER,
    /// computed here from the PEM, apart from `FairPlayEnvelopeKey.keyID(for:)`.
    let kid: String

    var publicKey: MLKEM1024.PublicKey { privateKey.publicKey }

    init() throws {
        privateKey = try MLKEM1024.PrivateKey()
        publicKeyPEM = TDFCrypto.mlkem1024PublicKeyPEM(privateKey.publicKey)
        let base64 = publicKeyPEM.split(whereSeparator: \.isNewline).filter { !$0.hasPrefix("-----") }.joined()
        let der = try #require(Data(base64Encoded: base64))
        kid = String(SHA256.hash(data: der).map { String(format: "%02x", $0) }.joined().prefix(32))
    }

    /// The DEK in an `mlkem-wrapped` key access object's base64 `wrappedKey`.
    func unwrap(_ wrappedKey: String) throws -> Data {
        let wrapped = try #require(Data(base64Encoded: wrappedKey))
        return TDFCrypto.data(from: try TDFCrypto.unwrapSymmetricKeyWithMLKEM1024(privateKey: privateKey,
                                                                                   wrappedKey: wrapped))
    }

    /// The private key as a PKCS#8 `PRIVATE KEY` PEM in the seed-only form Go `crypto/mlkem` writes:
    /// `SEQUENCE { INTEGER 0, SEQUENCE { OID id-alg-ml-kem-1024 }, OCTET STRING { [0] seed } }`, where the seed is
    /// the 64-byte FIPS 203 `d ‖ z` (`MLKEM1024.PrivateKey.seedRepresentation`), the last 64 bytes of the DER.
    /// The fixture export writes it for the license service's tests.
    var privateKeyPKCS8PEM: String {
        let header = Data([0x30, 0x54, 0x02, 0x01, 0x00, 0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
                           0x04, 0x04, 0x03, 0x04, 0x42, 0x80, 0x40])
        let der = header + privateKey.seedRepresentation
        let body = der.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
        return "-----BEGIN PRIVATE KEY-----\n\(body)\n-----END PRIVATE KEY-----\n"
    }
}
