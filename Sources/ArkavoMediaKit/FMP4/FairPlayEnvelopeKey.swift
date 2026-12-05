import CryptoKit
import Foundation
import OpenTDFKit

/// The license service's envelope key: the ML-KEM-1024 public key a `.keyEnvelope` package wraps its DEK to. The
/// service serves it unauthenticated at `<kasURL>/media/v1/envelope-key` as
/// `{"kid", "alg": "ML-KEM-1024", "publicKey": <SPKI PEM>}`. Only the KSM holds the private key. This is never the
/// platform KAS key: the license service refuses an envelope wrapped to that.
struct FairPlayEnvelopeKey {
    /// The endpoint's path below the KAS server root.
    static let path = "media/v1/envelope-key"
    /// The one wrapping the endpoint may advertise: ML-KEM-1024 (`mlkem-wrapped`), as
    /// `TDFCrypto.wrapSymmetricKeyWithMLKEM1024` does. A key-envelope package is never wrapped with RSA.
    static let algorithm = "ML-KEM-1024"
    /// Maximum allowed response size for the envelope key endpoint (64 KiB).
    static let maxResponseBytes = 64 * 1024
    /// SEQUENCE { SEQUENCE { OID id-alg-ml-kem-1024 (2.16.840.1.101.3.4.4.3) }, BIT STRING { 0x00, key } }: the
    /// SubjectPublicKeyInfo DER in front of a 1,568-byte ML-KEM-1024 public key.
    private static let spkiHeader = Data([
        0x30, 0x82, 0x06, 0x32, 0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x03,
        0x03, 0x82, 0x06, 0x21, 0x00,
    ])

    let publicKey: MLKEM1024.PublicKey
    /// The license service picks the unwrapping key by this id: the first 32 lowercase hex characters of SHA-256
    /// over the key's SubjectPublicKeyInfo DER.
    let kid: String

    /// The endpoint for the KAS server root `kasURL`, derived as the KAS public-key URL is.
    static func url(kasURL: URL) -> URL {
        kasURL.appendingPathComponent(path)
    }

    /// Fetches the key from `kasURL`. Requires HTTPS, HTTP 200, bounded response size, `alg` ML-KEM-1024,
    /// an ML-KEM-1024 SubjectPublicKeyInfo PEM, and a `kid` matching SHA-256(SPKI DER)[0..<32].
    static func fetch(kasURL: URL, http: any FairPlayHTTP) async throws -> FairPlayEnvelopeKey {
        guard InputValidator.isAllowedHTTPSOrLoopbackHTTP(kasURL) else {
            throw FairPlayEnvelopeKeyError.invalidResponse("KAS URL must use HTTPS")
        }
        var request = URLRequest(url: url(kasURL: kasURL))
        request.httpMethod = "GET"
        request.timeoutInterval = 30
        request.cachePolicy = .reloadIgnoringLocalCacheData
        // The license service advertises `alt-svc: h3`, as KAS does.
        request.assumesHTTP3Capable = true
        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await http.data(for: request, maxBytes: maxResponseBytes)
        } catch BoundedResponseError.responseTooLarge {
            throw FairPlayEnvelopeKeyError.invalidResponse("response exceeds size limit")
        }
        guard let httpResponse = response as? HTTPURLResponse else {
            throw FairPlayEnvelopeKeyError.invalidResponse("not an HTTP response")
        }
        guard httpResponse.statusCode == 200 else {
            throw FairPlayEnvelopeKeyError.unexpectedStatus(httpResponse.statusCode)
        }
        guard httpResponse.expectedContentLength <= Int64(maxResponseBytes),
              data.count <= maxResponseBytes else {
            throw FairPlayEnvelopeKeyError.invalidResponse("response exceeds size limit")
        }
        return try parse(data, kasURL: kasURL)
    }

    /// The key in an envelope-key response body from `kasURL`.
    static func parse(_ body: Data, kasURL _: URL) throws -> FairPlayEnvelopeKey {
        guard let object = (try? JSONSerialization.jsonObject(with: body)) as? [String: Any] else {
            throw FairPlayEnvelopeKeyError.invalidResponse("the body is not a JSON object")
        }
        guard let alg = object["alg"] as? String else { throw FairPlayEnvelopeKeyError.invalidResponse("no alg") }
        guard alg == algorithm else { throw FairPlayEnvelopeKeyError.unsupportedAlgorithm(alg) }
        guard let kid = object["kid"] as? String, !kid.isEmpty else {
            throw FairPlayEnvelopeKeyError.invalidResponse("no kid")
        }
        guard let pem = object["publicKey"] as? String else {
            throw FairPlayEnvelopeKeyError.invalidResponse("no publicKey")
        }
        let key = try publicKey(fromPEM: pem)
        // Verify kid matches the first 32 lowercase hex characters of SHA-256 over the key's SPKI DER
        guard kid == keyID(for: key) else {
            throw FairPlayEnvelopeKeyError.invalidResponse("kid does not match publicKey")
        }
        return FairPlayEnvelopeKey(publicKey: key, kid: kid)
    }

    /// The ML-KEM-1024 public key in one SubjectPublicKeyInfo PEM `PUBLIC KEY` block.
    /// - Throws: `FairPlayEnvelopeKeyError.invalidPublicKey` for anything else, an RSA key included.
    static func publicKey(fromPEM pem: String) throws -> MLKEM1024.PublicKey {
        do {
            return try TDFCrypto.loadMLKEM1024PublicKey(fromPEM: pem)
        } catch {
            throw FairPlayEnvelopeKeyError.invalidPublicKey(String(describing: error))
        }
    }

    /// The first 32 lowercase hex characters of SHA-256 over `key`'s SubjectPublicKeyInfo DER.
    static func keyID(for key: MLKEM1024.PublicKey) -> String {
        let digest = SHA256.hash(data: spkiHeader + key.rawRepresentation)
        return String(digest.map { String(format: "%02x", $0) }.joined().prefix(32))
    }
}

/// Why `FMP4RecordingProtectionService` could not get the license service's envelope key for `.keyEnvelope`
/// packaging without a caller-supplied key. Packaging stops: it never falls back to the platform KAS key.
public enum FairPlayEnvelopeKeyError: Error, LocalizedError, Equatable {
    /// `media/v1/envelope-key` answered with this status, not 200. 503: the key-envelope profile is turned off.
    case unexpectedStatus(Int)
    /// The response advertises this wrapping algorithm, not ML-KEM-1024 (RSA-OAEP included: new packages never use it).
    case unsupportedAlgorithm(String)
    /// The `publicKey` is not an ML-KEM-1024 SubjectPublicKeyInfo PEM, for this reason.
    case invalidPublicKey(String)
    /// The response is not an envelope-key object with `kid`, `alg` and `publicKey`, for this reason.
    case invalidResponse(String)

    public var errorDescription: String? {
        switch self {
        case .unexpectedStatus(503):
            "The license service has the key-envelope profile turned off (HTTP 503 from media/v1/envelope-key)"
        case let .unexpectedStatus(status):
            "Fetching the envelope key failed: HTTP \(status) from media/v1/envelope-key"
        case let .unsupportedAlgorithm(alg):
            "The envelope key's algorithm is \(alg); ML-KEM-1024 is required"
        case let .invalidPublicKey(reason):
            "The envelope key is not a usable ML-KEM-1024 public key: \(reason)"
        case let .invalidResponse(reason):
            "The envelope-key response is malformed: \(reason)"
        }
    }
}
