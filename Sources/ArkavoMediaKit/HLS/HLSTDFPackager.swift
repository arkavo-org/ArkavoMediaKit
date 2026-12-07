import CryptoKit
import Foundation
import OpenTDFKit
import ZIPFoundation

/// Packages HLS content into a TDF archive
///
/// Creates a single TDF archive containing:
/// - Master manifest with encryption metadata
/// - m3u8 playlist
/// - Encrypted video segments
public actor HLSTDFPackager {
    private let kasURL: URL
    private let kasPublicKeyPEM: String
    private let keySize: TDFKeySize
    private let mode: TDFEncryptionMode

    /// Initialize with KAS configuration
    ///
    /// - Parameters:
    ///   - kasURL: KAS server URL for key access
    ///   - kasPublicKeyPEM: KAS RSA public key for key wrapping
    ///   - keySize: Encryption key size (default: .bits128 for FairPlay)
    ///   - mode: Encryption mode (default: .cbc for FairPlay compatibility)
    public init(
        kasURL: URL,
        kasPublicKeyPEM: String,
        keySize: TDFKeySize = .bits128,
        mode: TDFEncryptionMode = .cbc
    ) {
        self.kasURL = kasURL
        self.kasPublicKeyPEM = kasPublicKeyPEM
        self.keySize = keySize
        self.mode = mode
    }

    /// Package HLS content into a TDF archive
    ///
    /// - Parameters:
    ///   - hlsResult: Result from HLSConverter containing playlist and segments
    ///   - assetID: Unique asset identifier
    ///   - policyJSON: Optional caller-supplied TDF policy (data attributes) as
    ///     raw JSON bytes embedded as `encryptionInformation.policy` (base64).
    ///     Its `uuid` is the Policy ID and must be a lower-case canonical UUID
    ///     (`FairPlayPolicy.uuid(ofPolicyJSON:)`, checked before any work): the
    ///     opentdf-platform KAS rejects every key-access object of any other
    ///     form with "bad request". When `nil`, a minimal placeholder policy
    ///     `{"uuid":"<generated UUID>","body":{}}` is embedded; the uuid is
    ///     freshly generated (lowercase, as the Go side emits) and is NOT the
    ///     asset id, which lives in `meta.hls.assetId`. In both cases the
    ///     policy binding is the OpenTDF spec form:
    ///     `base64(HMAC-SHA256(DEK, base64(policyJSON)))`, the raw 32-byte
    ///     digest, computed by `TDFCrypto.policyBinding` from the raw policy
    ///     JSON (OpenTDFKit >= 5.0). Rewrap needs a KAS with
    ///     opentdf/platform#4081; platform.arkavo.net has it.
    /// - Returns: TDF archive data
    /// - Throws: HLSTDFPackagerError if packaging fails
    public func package(
        hlsResult: HLSConversionResult,
        assetID: String,
        policyJSON: Data? = nil
    ) async throws -> Data {
        // The Policy ID is written lower case and in the canonical form only, before any key is made.
        if let policyJSON { _ = try FairPlayPolicy.uuid(ofPolicyJSON: policyJSON) }

        // Generate symmetric key for all segments (shared DEK)
        let symmetricKey = try TDFCrypto.generateSymmetricKey(size: keySize)

        // Wrap the DEK with KAS public key
        let wrappedKey = try TDFCrypto.wrapSymmetricKeyWithRSA(
            publicKeyPEM: kasPublicKeyPEM,
            symmetricKey: symmetricKey
        )

        // Encrypt each segment
        var encryptedSegments: [(filename: String, data: Data, iv: Data)] = []

        for (index, segmentURL) in hlsResult.segmentURLs.enumerated() {
            let segmentData = try Data(contentsOf: segmentURL)
            let (iv, ciphertext) = try encryptSegment(
                data: segmentData,
                symmetricKey: symmetricKey
            )
            let encryptedFilename = "segments/\(index).enc"
            encryptedSegments.append((encryptedFilename, ciphertext, iv))
        }

        // Generate modified playlist pointing to encrypted segments
        let modifiedPlaylist = generateEncryptedPlaylist(
            originalDurations: hlsResult.segmentDurations,
            segmentCount: encryptedSegments.count
        )

        // Build master manifest (including per-segment and root integrity metadata)
        let manifest = try buildMasterManifest(
            wrappedKey: wrappedKey,
            symmetricKey: symmetricKey,
            assetID: assetID,
            policyJSON: policyJSON,
            encryptedSegments: encryptedSegments,
            totalDuration: hlsResult.totalDuration
        )

        // Create TDF archive
        return try createTDFArchive(
            manifest: manifest,
            playlist: modifiedPlaylist,
            encryptedSegments: encryptedSegments
        )
    }

    // MARK: - Private Helpers

    private func encryptSegment(
        data: Data,
        symmetricKey: SymmetricKey
    ) throws -> (iv: Data, ciphertext: Data) {
        switch mode {
        case .cbc:
            let result = try TDFCrypto.encryptPayloadCBC(
                plaintext: data,
                symmetricKey: symmetricKey
            )
            return (result.iv, result.cipherText)
        case .gcm:
            let result = try TDFCrypto.encryptPayload(
                plaintext: data,
                symmetricKey: symmetricKey
            )
            // For GCM, append tag to ciphertext in a fresh 0-indexed Data buffer
            var combined = Data(capacity: result.cipherText.count + result.authenticationTag.count)
            combined.append(result.cipherText)
            combined.append(result.authenticationTag)
            return (result.iv, combined)
        }
    }

    private func generateEncryptedPlaylist(
        originalDurations: [Double],
        segmentCount: Int
    ) -> String {
        let maxDuration = originalDurations.filter { $0.isFinite && $0 > 0 }.max() ?? 6.0
        let safeTarget = max(1, Int(min(ceil(maxDuration), Double(Int.max / 2))))
        var playlist = "#EXTM3U\n"
        playlist += "#EXT-X-VERSION:3\n"
        playlist += "#EXT-X-TARGETDURATION:\(safeTarget)\n"
        playlist += "#EXT-X-MEDIA-SEQUENCE:0\n"
        // Segments in an HLS TDF archive are encrypted at the archive layer and decrypted by
        // HLSResourceLoaderDelegate / HLSTDFExtractor; do not emit an unauthenticated #EXT-X-KEY
        // without IV that would trigger double-decryption in AVPlayer.

        for i in 0..<segmentCount {
            let rawDuration = i < originalDurations.count ? originalDurations[i] : 6.0
            let duration = (rawDuration.isFinite && rawDuration > 0) ? rawDuration : 6.0
            playlist += "#EXTINF:\(String(format: "%.3f", duration)),\n"
            playlist += "segments/\(i).enc\n"
        }

        playlist += "#EXT-X-ENDLIST\n"
        return playlist
    }

    private func buildMasterManifest(
        wrappedKey: String,
        symmetricKey: SymmetricKey,
        assetID: String,
        policyJSON: Data?,
        encryptedSegments: [(filename: String, data: Data, iv: Data)],
        totalDuration: Double
    ) throws -> Data {
        let segmentIVs = encryptedSegments.map(\.iv)
        // Compute authentic per-segment signatures and rootSignature (HS256 for CBC, GMAC tag for GCM)
        let segmentHashAlg = mode == .gcm ? "GMAC" : "HS256"
        var rawSegmentSignatures: [Data] = []
        var segmentIntegrityEntries: [[String: Any]] = []
        rawSegmentSignatures.reserveCapacity(encryptedSegments.count)
        segmentIntegrityEntries.reserveCapacity(encryptedSegments.count)
        for seg in encryptedSegments {
            let sig: Data
            if mode == .gcm {
                sig = Data(seg.data.suffix(16))
            } else {
                sig = TDFCrypto.segmentSignature(segmentCiphertext: seg.data, symmetricKey: symmetricKey)
            }
            rawSegmentSignatures.append(sig)
            segmentIntegrityEntries.append([
                "hash": sig.base64EncodedString(),
                "encryptedSegmentSize": seg.data.count,
            ])
        }
        let rootSigBase64 = TDFCrypto.rootSignatureBase64(
            rawSegmentSignatures: rawSegmentSignatures,
            symmetricKey: symmetricKey
        )
        let integrityInformation: [String: Any] = [
            "rootSignature": [
                "alg": "HS256",
                "sig": rootSigBase64,
            ],
            "segmentHashAlg": segmentHashAlg,
            "segments": segmentIntegrityEntries,
        ]
        // Resolve the policy: caller-supplied (data attributes) or a minimal
        // placeholder when nil. `policyData` is the RAW policy JSON; it is passed
        // as-is to `TDFCrypto.policyBinding`, which (OpenTDFKit >= 5.0)
        // base64-encodes it internally, HMAC-SHA256s the base64 string with the
        // DEK, and emits hash = base64(digest) — the spec form the KAS verifies
        // (opentdf/platform rewrap.go verifyPolicyBinding HMACs the base64
        // policy body; with #4081 it accepts the raw digest).
        // Passing the pre-base64'd string here would HMAC base64(base64(json))
        // and fail rewrap binding verification. The manifest `policy` field is
        // base64(policyData), i.e. the same string the KAS HMACs.
        //
        // The placeholder uuid is a freshly generated UUID, never `assetID`:
        // the KAS unmarshals `uuid` into a Go `uuid.UUID`
        // (service/kas/access/policy.go), so any non-UUID string fails
        // json.Unmarshal and every key-access object is rejected with
        // "bad request" before decryption. The asset id is carried in
        // `meta.hls.assetId` instead.
        let policyData: Data
        if let policyJSON {
            policyData = policyJSON
        } else {
            let policyUUID = UUID().uuidString.lowercased()
            policyData = Data("{\"uuid\":\"\(policyUUID)\",\"body\":{}}".utf8)
        }
        let policyBase64 = policyData.base64EncodedString()
        let binding = TDFCrypto.policyBinding(
            policy: policyData,
            symmetricKey: symmetricKey
        )
        let policyBinding = (alg: binding.alg, hash: binding.hash)

        // Create HLS-specific metadata
        let hlsMetadata: [String: Any] = [
            "type": "hls",
            "version": "1.0",
            "assetId": assetID,
            "totalDuration": totalDuration,
            "segmentCount": segmentIVs.count,
            "segmentIVs": segmentIVs.map { $0.base64EncodedString() },
            "encryptionMode": mode.rawValue,
            "keySize": keySize == .bits128 ? 128 : 256
        ]

        // Use first segment IV as the manifest IV for TDFManifestLite compatibility
        let manifestIV = segmentIVs.first?.base64EncodedString() ?? ""
        let protectedAt = ISO8601DateFormatter().string(from: Date())

        // Build KAS rewrap URL - append /kas path if not already present
        let kasRewrapURL: String
        if kasURL.path.contains("/kas") {
            kasRewrapURL = kasURL.absoluteString
        } else {
            kasRewrapURL = kasURL.appendingPathComponent("kas").absoluteString
        }

        let manifest: [String: Any] = [
            "schemaVersion": "4.3.0",
            "encryptionInformation": [
                "type": "split",
                "policy": policyBase64,
                "keyAccess": [[
                    "type": "wrapped",
                    "url": kasRewrapURL,
                    "protocol": "kas",
                    "wrappedKey": wrappedKey,
                    "policyBinding": [
                        "alg": policyBinding.alg,
                        "hash": policyBinding.hash
                    ]
                ]],
                "method": [
                    "algorithm": keySize.algorithm(mode: mode),
                    "iv": manifestIV,
                    "isStreamable": true
                ],
                "integrityInformation": integrityInformation
            ],
            "payload": [
                "type": "reference",
                "url": "playlist.m3u8",
                "protocol": "zip",
                "isEncrypted": true,
                "mimeType": "application/x-mpegURL"
            ],
            "meta": [
                "assetId": assetID,
                "protectedAt": protectedAt,
                "hls": hlsMetadata
            ]
        ]

        return try JSONSerialization.data(
            withJSONObject: manifest,
            options: [.sortedKeys, .prettyPrinted]
        )
    }

    private func createTDFArchive(
        manifest: Data,
        playlist: String,
        encryptedSegments: [(filename: String, data: Data, iv: Data)]
    ) throws -> Data {
        let archiveURL = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString)
            .appendingPathExtension("tdf")

        defer {
            try? FileManager.default.removeItem(at: archiveURL)
        }

        // Create ZIP archive
        let archive: Archive
        do {
            archive = try Archive(url: archiveURL, accessMode: .create)
        } catch {
            throw HLSTDFPackagerError.archiveCreationFailed
        }

        // Add manifest
        try archive.addEntry(
            with: "manifest.json",
            type: .file,
            uncompressedSize: Int64(manifest.count),
            provider: { position, size in
                manifest.subdata(in: Int(position)..<Int(position) + size)
            }
        )

        // Add playlist
        let playlistData = playlist.data(using: .utf8) ?? Data()
        try archive.addEntry(
            with: "playlist.m3u8",
            type: .file,
            uncompressedSize: Int64(playlistData.count),
            provider: { position, size in
                playlistData.subdata(in: Int(position)..<Int(position) + size)
            }
        )

        // Add encrypted segments
        for segment in encryptedSegments {
            try archive.addEntry(
                with: segment.filename,
                type: .file,
                uncompressedSize: Int64(segment.data.count),
                provider: { position, size in
                    segment.data.subdata(in: Int(position)..<Int(position) + size)
                }
            )
        }

        return try Data(contentsOf: archiveURL)
    }
}

/// Errors that can occur during HLS TDF packaging
public enum HLSTDFPackagerError: Error, LocalizedError {
    case archiveCreationFailed
    case manifestCreationFailed(String)
    case segmentEncryptionFailed(index: Int, reason: String)

    public var errorDescription: String? {
        switch self {
        case .archiveCreationFailed:
            "Failed to create TDF archive"
        case let .manifestCreationFailed(reason):
            "Failed to create manifest: \(reason)"
        case let .segmentEncryptionFailed(index, reason):
            "Failed to encrypt segment \(index): \(reason)"
        }
    }
}
