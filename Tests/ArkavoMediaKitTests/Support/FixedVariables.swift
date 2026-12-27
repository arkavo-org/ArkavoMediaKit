import CryptoKit
import Foundation
@testable import ArkavoMediaKit

extension FMP4RecordingProtectionService.Variables {
    /// Every value a key-envelope package draws at random, and its time, fixed: packages of one input made with them are
    /// the same bytes. The DEK is not wrapped, 1,638 bytes of zeros stand for it, so nothing can open the package. For
    /// tests alone: a real package never shares a key or a nonce with another.
    static var fixed: Self {
        @Sendable func bytes(_ label: String, _ count: Int) -> Data {
            Data(SHA256.hash(data: Data(label.utf8))).prefix(count)
        }
        var variables = Self()
        variables.contentKey = { bytes($0.rawValue, 16) }
        variables.constantIV = { bytes("iv", 16) }
        variables.now = { Date(timeIntervalSince1970: 1_800_000_000) }
        variables.envelope.dek = { SymmetricKey(data: bytes("dek", 32)) }
        variables.envelope.nonce = { try AES.GCM.Nonce(data: bytes("nonce", 12)) }
        variables.envelope.wrap = { _, _ in Data(count: FairPlayKeyEnvelope.mlkemWrappedKeySize) }
        return variables
    }
}
