import AVFoundation
import CryptoKit
import Foundation

/// SHA-256 of a recording's video as a reader gets it, so that two reads of a file can be compared: an app hashes the
/// video it checks, `FMP4RecordingProtectionService.protectVideo(..., expectedVideoDigest:)` hashes the video it
/// packages, and the digests are equal only when both read the same video.
///
/// ```swift
/// var digest = try await RecordingVideoDigest(asset: asset)
/// let reader = try AVAssetReader(asset: asset)
/// let output = AVAssetReaderTrackOutput(track: digest.track, outputSettings: nil)
/// reader.add(output)
/// // startReading() must succeed
/// while let buffer = output.copyNextSampleBuffer() {
///     guard let bytes = try digest.update(with: buffer) else { continue }
///     // check the picture in `bytes`
/// }
/// // reader.status must be .completed: a read that stopped early has another digest
/// let value = digest.finalize()
/// ```
///
/// **Every sample hashed is a picture the package shows.** The packager writes each sample this reader returns, those
/// the source's edits hide included (`kCMSampleAttachmentKey_DoNotDisplay`): the ones before an edit's start, from the
/// sync sample before it, and with B-frames the ones after its end. A reader with decoding `outputSettings` never
/// outputs those pictures, so decode the compressed samples to check them all.
///
/// The digest is SHA-256 over these fields, in this order. Integers are big-endian (`u` unsigned, `i` signed, with
/// their size in bits). `f64` is an IEEE 754 double's bits, big-endian, with zero always positive. `time` is `i64`
/// value and `i32` timescale in lowest terms (zero is 0/1), and 0/0 for a time that is not numeric.
///
/// | Field | Encoding |
/// |---|---|
/// | domain | the ASCII bytes `arkavo:recording-video-digest:1` and a line feed |
/// | track id, media timescale | `i32`, `i32` |
/// | natural width and height | `f64` × 2 |
/// | preferred transform `a b c d tx ty` | `f64` × 6 |
/// | codec | the sample entry's four characters (`avc1`) |
/// | NAL unit length size, in bytes | `u8` |
/// | SPS, then PPS | for each list its count, `u32`, and per set its length, `u32`, and its bytes |
/// | edits | their count, `u32`, and per edit `u8` 1 when it is empty, else 0; source start and duration, target start and duration, `time` × 4 |
/// | each sample | `u8` 1; presentation time, decode time, duration, `time` × 3; `u8` 1 for a sync sample, else 0; size, `u64`; its bytes |
/// | end | `u8` 0; the number of samples, `u64` |
public struct RecordingVideoDigest {
    public enum Error: Swift.Error, Equatable, LocalizedError {
        /// The asset has more than one video track. The package holds one, and another player could show the other.
        case severalVideoTracks
        /// The video track has more than one format description. The package's track has one.
        case severalFormats
        /// The video `protectVideo` read is not the one `expectedVideoDigest` is of.
        case mismatch

        public var errorDescription: String? {
            switch self {
            case .severalVideoTracks: "The recording has more than one video track"
            case .severalFormats: "The recording's video changes format"
            case .mismatch: "The recording's video changed after it was checked"
            }
        }
    }

    /// The asset's one video track: the track to read.
    public let track: AVAssetTrack
    private var hasher = SHA256()
    private var sampleCount: UInt64 = 0

    /// Starts the digest of `asset`'s video with everything but its samples.
    /// - Throws: `Error.severalVideoTracks` or `severalFormats`, or `FMP4ProtectionError` for an asset without H.264
    ///   video.
    public init(asset: AVAsset) async throws {
        let tracks = try await asset.loadTracks(withMediaType: .video)
        guard let track = tracks.first else { throw FMP4ProtectionError.noVideoTrack }
        guard tracks.count == 1 else { throw Error.severalVideoTracks }
        let (formats, edits) = try await track.load(.formatDescriptions, .segments)
        let (timescale, size, transform) = try await track.load(.naturalTimeScale, .naturalSize, .preferredTransform)
        guard let format = formats.first else { throw FMP4ProtectionError.noFormatDescription }
        guard formats.count == 1 else { throw Error.severalFormats }
        guard let parameters = FMP4RecordingProtectionService.extractParameterSets(from: format) else {
            throw FMP4ProtectionError.noParameterSets
        }
        self.track = track

        hasher.update(data: Data("arkavo:recording-video-digest:1\n".utf8))
        hash(track.trackID)
        hash(timescale)
        for value in [size.width, size.height, transform.a, transform.b, transform.c, transform.d,
                      transform.tx, transform.ty] {
            hash(value == 0 ? 0 : Double(value).bitPattern)
        }
        hash(CMFormatDescriptionGetMediaSubType(format))
        hash(UInt8(parameters.nalLengthSize))
        for sets in [parameters.sps, parameters.pps] {
            hash(UInt32(sets.count))
            for set in sets {
                hash(UInt32(set.count))
                hasher.update(data: set)
            }
        }
        hash(UInt32(edits.count))
        for edit in edits {
            hash(UInt8(edit.isEmpty ? 1 : 0))
            let (source, target) = (edit.timeMapping.source, edit.timeMapping.target)
            for time in [source.start, source.duration, target.start, target.duration] { hash(time) }
        }
    }

    /// Adds the next buffer the reader returned, from an `AVAssetReaderTrackOutput` of `track` with nil
    /// `outputSettings`.
    /// - Returns: The sample's bytes, as they were hashed: check these, not another copy. Nil for a buffer that holds no
    ///   sample (the reader marks edits with them), which adds nothing.
    @discardableResult
    public mutating func update(with sampleBuffer: CMSampleBuffer) throws -> Data? {
        guard let dataBuffer = CMSampleBufferGetDataBuffer(sampleBuffer) else { return nil }
        let bytes = try FMP4RecordingProtectionService.copyBlockBufferData(dataBuffer)
        try update(with: sampleBuffer, bytes: bytes)
        return bytes
    }

    /// Adds `sampleBuffer`, whose bytes the caller has copied to `bytes`.
    mutating func update(with sampleBuffer: CMSampleBuffer, bytes: Data) throws {
        // The packager writes one sample per buffer.
        let count = CMSampleBufferGetNumSamples(sampleBuffer)
        guard count == 1 else { throw FMP4ProtectionError.readFailed("a video buffer holds \(count) samples") }
        hash(UInt8(1))
        hash(CMSampleBufferGetPresentationTimeStamp(sampleBuffer))
        hash(CMSampleBufferGetDecodeTimeStamp(sampleBuffer))
        hash(CMSampleBufferGetDuration(sampleBuffer))
        hash(UInt8(FMP4RecordingProtectionService.isSync(sampleBuffer) ? 1 : 0))
        hash(UInt64(bytes.count))
        hasher.update(data: bytes)
        sampleCount += 1
    }

    /// The 32-byte digest of the samples added so far.
    public func finalize() -> Data {
        var end = self
        end.hash(UInt8(0))
        end.hash(sampleCount)
        return Data(end.hasher.finalize())
    }

    private mutating func hash(_ value: some FixedWidthInteger) {
        withUnsafeBytes(of: value.bigEndian) { hasher.update(bufferPointer: $0) }
    }

    private mutating func hash(_ time: CMTime) {
        guard time.isNumeric, time.timescale > 0 else {
            hash(Int64(0))
            hash(Int32(0))
            return
        }
        // Equal times are equal bytes, whichever timescale the reader states them in.
        var (divisor, rest) = (Int64(time.timescale), time.value % Int64(time.timescale))
        while rest != 0 { (divisor, rest) = (rest, divisor % rest) }
        divisor = abs(divisor)
        hash(time.value / divisor)
        hash(Int32(Int64(time.timescale) / divisor))
    }
}
