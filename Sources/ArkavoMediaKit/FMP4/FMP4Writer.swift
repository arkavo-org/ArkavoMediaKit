import AVFoundation
import Foundation

// MARK: - FMP4 Writer

/// Fragmented MP4 writer for creating HLS-compatible fMP4 segments
public final class FMP4Writer {
    // MARK: - Types

    /// Track configuration for init segment
    public struct TrackConfig {
        public let trackID: UInt32
        public let mediaType: MediaType
        public let timescale: UInt32

        // Video-specific
        public let width: UInt16?
        public let height: UInt16?
        public let codecData: CodecData?

        // Audio-specific
        public let channelCount: UInt16?
        public let sampleRate: UInt32?

        public enum MediaType {
            case video
            case audio
        }

        public enum CodecData {
            case avc(sps: [Data], pps: [Data])
            case hevc(vps: [Data], sps: [Data], pps: [Data])
            case aac(audioSpecificConfig: Data)
        }

        /// Create video track config for H.264
        public static func h264Video(trackID: UInt32 = 1,
                                     width: UInt16,
                                     height: UInt16,
                                     timescale: UInt32 = 90000,
                                     sps: [Data],
                                     pps: [Data]) -> TrackConfig {
            TrackConfig(
                trackID: trackID,
                mediaType: .video,
                timescale: timescale,
                width: width,
                height: height,
                codecData: .avc(sps: sps, pps: pps),
                channelCount: nil,
                sampleRate: nil
            )
        }

        /// Create video track config for H.265/HEVC
        public static func hevcVideo(trackID: UInt32 = 1,
                                     width: UInt16,
                                     height: UInt16,
                                     timescale: UInt32 = 90000,
                                     vps: [Data],
                                     sps: [Data],
                                     pps: [Data]) -> TrackConfig {
            TrackConfig(
                trackID: trackID,
                mediaType: .video,
                timescale: timescale,
                width: width,
                height: height,
                codecData: .hevc(vps: vps, sps: sps, pps: pps),
                channelCount: nil,
                sampleRate: nil
            )
        }

        /// Create audio track config for AAC
        public static func aacAudio(trackID: UInt32 = 2,
                                    channelCount: UInt16,
                                    sampleRate: UInt32,
                                    audioSpecificConfig: Data) -> TrackConfig {
            TrackConfig(
                trackID: trackID,
                mediaType: .audio,
                timescale: sampleRate,
                width: nil,
                height: nil,
                codecData: .aac(audioSpecificConfig: audioSpecificConfig),
                channelCount: channelCount,
                sampleRate: sampleRate
            )
        }
    }

    /// Encryption configuration for CBCS
    public struct EncryptionConfig {
        public let keyID: Data       // 16 bytes
        public let constantIV: Data  // 16 bytes
        public let cryptByteBlock: UInt8
        public let skipByteBlock: UInt8

        public init(keyID: Data, constantIV: Data, cryptByteBlock: UInt8 = 1, skipByteBlock: UInt8 = 9) {
            precondition(keyID.count == 16, "Key ID must be 16 bytes")
            precondition(constantIV.count == 16, "Constant IV must be 16 bytes")
            self.keyID = keyID
            self.constantIV = constantIV
            self.cryptByteBlock = cryptByteBlock
            self.skipByteBlock = skipByteBlock
        }
    }

    /// Sample to be written
    public struct Sample {
        public let data: Data
        public let duration: UInt32
        public let isSync: Bool
        public let compositionTimeOffset: Int32
        public let subsamples: [SubsampleEntry]?  // Encryption subsample info

        public init(data: Data, duration: UInt32, isSync: Bool = false, compositionTimeOffset: Int32 = 0, subsamples: [SubsampleEntry]? = nil) {
            self.data = data
            self.duration = duration
            self.isSync = isSync
            self.compositionTimeOffset = compositionTimeOffset
            self.subsamples = subsamples
        }
    }

    /// One track's samples in a media segment
    public struct TrackFragment {
        public let trackID: UInt32
        public let samples: [Sample]
        public let baseDecodeTime: UInt64

        public init(trackID: UInt32, samples: [Sample], baseDecodeTime: UInt64) {
            self.trackID = trackID
            self.samples = samples
            self.baseDecodeTime = baseDecodeTime
        }
    }

    /// What a `moof` says of a sample: everything but its bytes.
    struct SampleDescription {
        let size: Int
        let duration: UInt32
        let isSync: Bool
        let compositionTimeOffset: Int32
        let subsamples: [SubsampleEntry]?
    }

    /// `TrackFragment` without its samples' bytes.
    struct FragmentDescription {
        let trackID: UInt32
        let samples: [SampleDescription]
        let baseDecodeTime: UInt64
    }

    // MARK: - Properties

    private let tracks: [TrackConfig]
    private let encryption: EncryptionConfig?
    /// The time the init segment states it was made at.
    private let now: () -> Date
    private var sequenceNumber: UInt32 = 0

    // MARK: - Initialization

    public convenience init(tracks: [TrackConfig], encryption: EncryptionConfig? = nil) {
        self.init(tracks: tracks, encryption: encryption, now: { Date() })
    }

    init(tracks: [TrackConfig], encryption: EncryptionConfig?, now: @escaping () -> Date) {
        self.tracks = tracks
        self.encryption = encryption
        self.now = now
    }

    // MARK: - Init Segment Generation

    /// Generate initialization segment (ftyp + moov)
    public func generateInitSegment() -> Data {
        var data = Data()

        // ftyp
        let ftyp = FileTypeBox.fairPlayHLS
        data.append(ftyp.serialize())

        // moov
        let moov = generateMoov()
        data.append(moov.serialize())

        return data
    }

    private func generateMoov() -> ContainerBox {
        var moov = ContainerBox(type: .moov)

        // mvhd - use first track's timescale
        let timescale = tracks.first?.timescale ?? 90000
        // One more than the highest track id: a single track need not be track 1.
        let mvhd = MovieHeaderBox(timescale: timescale, duration: 0,
                                  nextTrackID: (tracks.map(\.trackID).max() ?? 0) + 1, created: now())
        moov.append(mvhd)

        // trak for each track
        for track in tracks {
            let trak = generateTrak(for: track)
            moov.append(trak)
        }

        // mvex - movie extends for fragmented content
        var mvex = ContainerBox(type: .mvex)
        for track in tracks {
            let trex = TrackExtendsBox(
                trackID: track.trackID,
                defaultSampleDescriptionIndex: 1,
                defaultSampleDuration: 0,
                defaultSampleSize: 0,
                defaultSampleFlags: 0
            )
            mvex.append(trex)
        }
        moov.append(mvex)

        // pssh - protection system specific header (if encrypted)
        if let enc = encryption {
            let pssh = ProtectionSystemSpecificHeaderBox(
                systemID: ProtectionSystemSpecificHeaderBox.fairPlaySystemID,
                keyIDs: [enc.keyID]
            )
            moov.append(pssh)
        }

        return moov
    }

    private func generateTrak(for track: TrackConfig) -> ContainerBox {
        var trak = ContainerBox(type: .trak)

        // tkhd
        let isAudio = track.mediaType == .audio
        let tkhd = TrackHeaderBox(
            trackID: track.trackID,
            duration: 0,
            width: UInt32(track.width ?? 0),
            height: UInt32(track.height ?? 0),
            isAudio: isAudio,
            created: now()
        )
        trak.append(tkhd)

        // edts - edit list for presentation time mapping (required by Apple HLS Authoring Spec)
        var edts = ContainerBox(type: .edts)
        edts.append(EditListBox.identity)
        trak.append(edts)

        // mdia
        let mdia = generateMdia(for: track)
        trak.append(mdia)

        return trak
    }

    private func generateMdia(for track: TrackConfig) -> ContainerBox {
        var mdia = ContainerBox(type: .mdia)

        // mdhd
        let mdhd = MediaHeaderBox(timescale: track.timescale, duration: 0, created: now())
        mdia.append(mdhd)

        // hdlr
        let hdlr = track.mediaType == .video ? HandlerBox.video : HandlerBox.audio
        mdia.append(hdlr)

        // minf
        let minf = generateMinf(for: track)
        mdia.append(minf)

        return mdia
    }

    private func generateMinf(for track: TrackConfig) -> ContainerBox {
        var minf = ContainerBox(type: .minf)

        // vmhd or smhd
        if track.mediaType == .video {
            minf.append(VideoMediaHeaderBox())
        } else {
            minf.append(SoundMediaHeaderBox())
        }

        // dinf
        var dinf = ContainerBox(type: .dinf)
        dinf.append(DataReferenceBox())
        minf.append(dinf)

        // stbl
        let stbl = generateStbl(for: track)
        minf.append(stbl)

        return minf
    }

    private func generateStbl(for track: TrackConfig) -> ContainerBox {
        var stbl = ContainerBox(type: .stbl)

        // stsd - sample description
        let stsd = generateStsd(for: track)
        stbl.append(stsd)

        // Empty timing tables (data is in fragments)
        stbl.append(TimeToSampleBox())
        stbl.append(SampleToChunkBox())
        stbl.append(SampleSizeBox())
        stbl.append(ChunkOffsetBox())

        return stbl
    }

    private func generateStsd(for track: TrackConfig) -> SampleDescriptionBox {
        var entries: [any ISOBox] = []

        let encInfo: SampleEncryptionInfo? = encryption.map {
            SampleEncryptionInfo(
                keyID: $0.keyID,
                constantIV: $0.constantIV,
                cryptByteBlock: $0.cryptByteBlock,
                skipByteBlock: $0.skipByteBlock
            )
        }

        switch track.codecData {
        case .avc(let sps, let pps):
            let avcC = AVCDecoderConfigurationRecord(sps: sps, pps: pps)
            let avc1 = AVCSampleEntry(
                width: track.width ?? 0,
                height: track.height ?? 0,
                avcC: avcC,
                encrypted: encInfo
            )
            // Debug: Verify sample entry type
            print("🔍 [stsd] Sample entry type: \(avc1.type) (expected 'encv' for encrypted content)")
            if encInfo != nil {
                print("🔍 [stsd] Encryption info: keyID=\(encInfo!.keyID.prefix(4).map { String(format: "%02x", $0) }.joined())..., pattern=\(encInfo!.defaultCryptByteBlock):\(encInfo!.defaultSkipByteBlock)")
            } else {
                print("⚠️ [stsd] No encryption info - using clear 'avc1' sample entry!")
            }
            entries.append(avc1)

        case .hevc(let vps, let sps, let pps):
            let hvcC = HEVCDecoderConfigurationRecord(vps: vps, sps: sps, pps: pps)
            let hvc1 = HEVCSampleEntry(
                width: track.width ?? 0,
                height: track.height ?? 0,
                hvcC: hvcC,
                encrypted: encInfo
            )
            entries.append(hvc1)

        case .aac(let audioSpecificConfig):
            let esds = ElementaryStreamDescriptor(audioSpecificConfig: audioSpecificConfig)
            // ISO/IEC 23001-7 cbcs: tracks other than video are whole-block full-sample encrypted, no pattern.
            let fullSample = encryption.map {
                SampleEncryptionInfo(keyID: $0.keyID, constantIV: $0.constantIV, cryptByteBlock: 0, skipByteBlock: 0)
            }
            let mp4a = AACSampleEntry(
                channelCount: track.channelCount ?? 2,
                sampleRate: track.sampleRate ?? 48000,
                esds: esds,
                encrypted: fullSample
            )
            entries.append(mp4a)

        case .none:
            break
        }

        return SampleDescriptionBox(entries: entries)
    }

    // MARK: - Media Segment Generation

    /// Generate a media segment (styp + moof + mdat) for a single track
    public func generateMediaSegment(trackID: UInt32,
                                     samples: [Sample],
                                     baseDecodeTime: UInt64) -> Data {
        generateMediaSegment(fragments: [TrackFragment(trackID: trackID, samples: samples,
                                                       baseDecodeTime: baseDecodeTime)])
    }

    /// Generate a media segment (styp + moof + mdat) holding a fragment of each track: one `moof` with a `traf` per
    /// fragment, in order, and one `mdat` holding their samples in the same order.
    public func generateMediaSegment(fragments: [TrackFragment]) -> Data {
        var data = mediaSegmentHeader(fragments: fragments.map { fragment in
            FragmentDescription(trackID: fragment.trackID, samples: fragment.samples.map { sample in
                SampleDescription(size: sample.data.count, duration: sample.duration, isSync: sample.isSync,
                                  compositionTimeOffset: sample.compositionTimeOffset, subsamples: sample.subsamples)
            }, baseDecodeTime: fragment.baseDecodeTime)
        })
        for fragment in fragments {
            for sample in fragment.samples { data.append(sample.data) }
        }
        return data
    }

    /// The next media segment up to its samples' bytes, which follow it: `styp`, `moof` and the `mdat`'s header.
    func mediaSegmentHeader(fragments: [FragmentDescription]) -> Data {
        sequenceNumber += 1

        var data = Data()

        // styp - Segment Type Box (required for CMAF compliance)
        // This identifies the segment as a CMAF encrypted segment
        let styp = SegmentTypeBox.cmafEncryptedSegment
        let stypData = styp.serialize()
        data.append(stypData)
        print("🎬 FMP4Writer: Added styp box (\(stypData.count) bytes) with brands: msdh, msix, cmfc, iso6")

        data.append(generateMoof(fragments: fragments).serialize())

        data.append(RawDataBox.header(type: .mdat, payloadSize: Self.payloadSize(of: fragments)))
        return data
    }

    private static func payloadSize(of fragments: [FragmentDescription]) -> UInt64 {
        fragments.reduce(UInt64(0)) { total, fragment in
            total + fragment.samples.reduce(UInt64(0)) { $0 + UInt64($1.size) }
        }
    }

    /// The `moof`: `mfhd`, then a `traf` per fragment. With default-base-is-moof set in each `tfhd`, every
    /// `trun` data_offset and `saio` offset counts from the first byte of the `moof` (ISO/IEC 14496-12).
    private func generateMoof(fragments: [FragmentDescription]) -> ContainerBox {
        let mfhd = MovieFragmentHeaderBox(sequenceNumber: sequenceNumber)
        let mfhdSize = mfhd.serialize().count

        // First pass, for the sizes: an offset's value never changes a box's size.
        let trafSizes = fragments.map { fragment in
            generateTraf(fragment: fragment, dataOffsetBase: 0, trafOffset: 0).serialize().count
        }
        let moofSize = 8 + mfhdSize + trafSizes.reduce(0, +)
        let mdatHeaderSize = ContainerBox.headerSize(forPayloadSize: Self.payloadSize(of: fragments))

        var moof = ContainerBox(type: .moof)
        moof.append(mfhd)
        var trafOffset = 8 + mfhdSize
        var dataOffset = moofSize + mdatHeaderSize
        for (fragment, size) in zip(fragments, trafSizes) {
            moof.append(generateTraf(fragment: fragment, dataOffsetBase: dataOffset, trafOffset: trafOffset))
            trafOffset += size
            dataOffset += fragment.samples.reduce(0) { $0 + $1.size }
        }
        return moof
    }

    /// A `traf` that starts `trafOffset` bytes into its `moof`, whose samples start `dataOffsetBase` bytes into it.
    private func generateTraf(fragment: FragmentDescription, dataOffsetBase: Int, trafOffset: Int) -> ContainerBox {
        let trackID = fragment.trackID, samples = fragment.samples, baseDecodeTime = fragment.baseDecodeTime
        var traf = ContainerBox(type: .traf)

        // tfhd
        // sample_description_index = 1 tells decoder to use the first stsd entry (encv)
        // This is critical for encrypted content - without it, decoder may not find encryption info
        let tfhd = TrackFragmentHeaderBox(
            trackID: trackID,
            sampleDescriptionIndex: 1,
            defaultBaseIsMoof: true
        )
        traf.append(tfhd)

        // Debug: Verify tfhd flags
        // Box structure: size(4) + type(4) + version(1) + flags(3) + trackID(4) + ...
        let tfhdBytes = tfhd.serialize()
        if tfhdBytes.count >= 12 {
            let version = tfhdBytes[8]
            let flags = UInt32(tfhdBytes[9]) << 16 | UInt32(tfhdBytes[10]) << 8 | UInt32(tfhdBytes[11])
            let defaultBaseIsMoofSet = (flags & 0x020000) != 0
            let sampleDescIndexPresent = (flags & 0x000002) != 0
            print("🔍 [tfhd] version=\(version), flags=0x\(String(format: "%06x", flags)), default-base-is-moof=\(defaultBaseIsMoofSet), sample-desc-index=\(sampleDescIndexPresent)")
        }

        // tfdt
        let tfdt = TrackFragmentDecodeTimeBox(baseMediaDecodeTime: baseDecodeTime)
        traf.append(tfdt)

        // trun
        let trunSamples = samples.map { sample in
            precondition(sample.size <= Int(UInt32.max), "Sample size \(sample.size) exceeds UInt32.max")
            return TrackRunSample(
                duration: sample.duration,
                size: UInt32(sample.size),
                flags: sample.isSync ? TrackRunSample.syncFlags() : TrackRunSample.nonSyncFlags(),
                compositionTimeOffset: sample.compositionTimeOffset
            )
        }

        // Data offset from fragment start to mdat payload
        precondition(dataOffsetBase >= Int(Int32.min) && dataOffsetBase <= Int(Int32.max),
                     "Fragment data offset \(dataOffsetBase) overflows Int32")
        let dataOffset = Int32(dataOffsetBase)

        if dataOffsetBase > 0 {
             print("🐞 FMP4Writer: dataOffsetBase = \(dataOffsetBase), trun dataOffset = \(dataOffset)")
        }

        // Don't use firstSampleFlags when per-sample flags are present - they're mutually exclusive
        // Per-sample flags already include sync/non-sync info for each sample
        let trun = TrackRunBox(
            samples: trunSamples,
            dataOffset: dataOffset,
            firstSampleFlags: nil
        )
        traf.append(trun)

        // senc, saiz, saio for encryption (if enabled)
        let isFullSample = tracks.first { $0.trackID == trackID }?.mediaType == .audio
        if encryption != nil && isFullSample {
            // Whole-block full-sample encryption with a constant IV: each sample's auxiliary information is empty,
            // so it is omitted (ISO/IEC 23001-7): a senc without entries, and no saiz or saio.
            traf.append(SampleEncryptionBox(entries: samples.map { _ in SampleEncryptionEntry() },
                                            useSubsampleEncryption: false))
        } else if encryption != nil {
            // Calculate offset to senc sample data from moof start
            // When default-base-is-moof flag is set in tfhd, offsets are relative to moof start
            // Structure: moof(8) + mfhd(16) + traf(8) + tfhd + tfdt + trun + senc_header(8) + version_flags(4) + sample_count(4)
            let tfhdSize = tfhd.serialize().count
            let tfdtSize = tfdt.serialize().count
            let trunSize = trun.serialize().count

            // Offset from moof start to senc sample auxiliary data
            // traf offset in the moof + traf header (8) + tfhd + tfdt + trun + senc overhead (16)
            let sencDataOffset = trafOffset + 8 + tfhdSize + tfdtSize + trunSize + 16

            print("🐞 FMP4Writer: sencDataOffset = \(sencDataOffset) (tfhd=\(tfhdSize), tfdt=\(tfdtSize), trun=\(trunSize))")

            let (senc, saiz, saio) = generateEncryptionBoxes(samples: samples, sencDataOffset: sencDataOffset)
            traf.append(senc)
            traf.append(saiz)
            traf.append(saio)
        }

        return traf
    }

    private func generateEncryptionBoxes(samples: [SampleDescription], sencDataOffset: Int = 0) -> (SampleEncryptionBox, SampleAuxiliaryInfoSizesBox, SampleAuxiliaryInfoOffsetsBox) {
        // For CBCS with constant IV, we don't need per-sample IVs
        // Use actual subsample info from CBCSEncryptor if available

        var entries: [SampleEncryptionEntry] = []
        var sampleInfoSizes: [Int] = []

        for (sampleIdx, sample) in samples.enumerated() {
            let subsamples: [SubsampleEntry]

            if let actualSubsamples = sample.subsamples, !actualSubsamples.isEmpty {
                // Use actual subsample info from encryption
                subsamples = actualSubsamples
            } else {
                // Fallback: treat entire sample as protected (for unencrypted or unknown)
                precondition(sample.size <= Int(UInt32.max), "Sample size \(sample.size) exceeds UInt32.max")
                subsamples = [SubsampleEntry(
                    bytesOfClearData: 0,
                    bytesOfProtectedData: UInt32(sample.size)
                )]
            }

            // CRITICAL ALIGNMENT VERIFICATION at write time
            let sampleSize = sample.size
            let subsampleSum = subsamples.reduce(0) { $0 + Int($1.bytesOfClearData) + Int($1.bytesOfProtectedData) }
            if subsampleSum != sampleSize {
                print("❌ [FMP4Writer] CRITICAL ALIGNMENT ERROR in sample \(sampleIdx):")
                print("   sample size = \(sampleSize)")
                print("   sum(subsamples) = \(subsampleSum)")
                print("   Difference: \(abs(subsampleSum - sampleSize)) bytes")
                print("   Subsamples: \(subsamples.map { "[\($0.bytesOfClearData)c/\($0.bytesOfProtectedData)p]" }.joined(separator: " "))")
                print("   ⚠️ This WILL cause AVPlayer decryption failure!")
            }

            let entry = SampleEncryptionEntry(iv: nil, subsamples: subsamples)
            entries.append(entry)

            // Size = 2 (subsample count) + 6 bytes per subsample entry (2 clear + 4 protected)
            let infoSize = 2 + (subsamples.count * 6)
            sampleInfoSizes.append(infoSize)
        }

        let senc = SampleEncryptionBox(entries: entries, useSubsampleEncryption: true)

        // Debug: Verify senc structure for first sample
        if let firstEntry = entries.first, let firstSubsamples = firstEntry.subsamples {
            let expectedSize = 2 + (firstSubsamples.count * 6) // No per-sample IV for CBCS with constant IV
            let actualSencData = senc.serialize()
            print("🔍 [senc] First sample: \(firstSubsamples.count) subsamples, expected saiz=\(expectedSize)")
            print("🔍 [senc] Subsamples: \(firstSubsamples.map { "[\($0.bytesOfClearData)c/\($0.bytesOfProtectedData)p]" }.joined(separator: " "))")
            print("🔍 [senc] Total senc box size: \(actualSencData.count) bytes")
            // Show first 32 bytes of senc for debugging
            let hexBytes = actualSencData.prefix(32).map { String(format: "%02x", $0) }.joined(separator: " ")
            print("🔍 [senc] Header bytes: \(hexBytes)")
        }

        // Check if all samples have uniform auxiliary info size (like Apple FairPlay reference content)
        // Reference uses defaultSampleInfoSize when all samples have the same size
        let uniqueSizes = Set(sampleInfoSizes)
        let saiz: SampleAuxiliaryInfoSizesBox

        if uniqueSizes.count == 1, let uniformSize = sampleInfoSizes.first, uniformSize <= 255 {
            // All samples have the same auxiliary info size - use defaultSampleInfoSize
            // This matches Apple FairPlay reference content structure
            saiz = SampleAuxiliaryInfoSizesBox(
                defaultSampleInfoSize: UInt8(uniformSize),
                sampleCount: UInt32(samples.count)
            )
            print("🔐 FMP4Writer: Using uniform saiz defaultSampleInfoSize=\(uniformSize) for \(samples.count) samples")
        } else {
            // Variable sizes - never silently clamp > 255 (would make saiz disagree with senc)
            let exactSizes = sampleInfoSizes.map { size -> UInt8 in
                precondition(size <= 255, "Sample auxiliary info size \(size) exceeds saiz 1-byte limit (max 42 subsamples per sample)")
                return UInt8(size)
            }
            saiz = SampleAuxiliaryInfoSizesBox(sampleInfoSizes: exactSizes)
            // Debug: Show unique sizes
            let sizeCounts = Dictionary(grouping: sampleInfoSizes) { $0 }.mapValues { $0.count }
            print("🔐 FMP4Writer: Variable saiz sizes for \(samples.count) samples: \(sizeCounts)")
        }

        // saio offset points to the sample auxiliary info data within senc (after senc header + version/flags + sample_count)
        let saio = SampleAuxiliaryInfoOffsetsBox(offsets: [UInt64(sencDataOffset)])

        return (senc, saiz, saio)
    }
}

// MARK: - Convenience Extensions

extension FMP4Writer {
    /// Create writer from AVAssetTrack for video
    public static func videoTrackConfig(from track: AVAssetTrack,
                                        formatDescription: CMFormatDescription) -> TrackConfig? {
        guard track.mediaType == .video else { return nil }

        let dimensions = track.naturalSize
        let timescale = UInt32(track.naturalTimeScale)

        // Extract codec data from format description
        guard let extensions = CMFormatDescriptionGetExtensions(formatDescription) as? [String: Any] else {
            return nil
        }

        let atoms = extensions["SampleDescriptionExtensionAtoms"] as? [String: Data]

        if let avcC = atoms?["avcC"] {
            // Parse avcC to extract SPS/PPS
            let (sps, pps) = parseAVCC(avcC)
            return .h264Video(
                width: UInt16(dimensions.width),
                height: UInt16(dimensions.height),
                timescale: timescale,
                sps: sps,
                pps: pps
            )
        } else if let hvcC = atoms?["hvcC"] {
            // Parse hvcC to extract VPS/SPS/PPS
            let (vps, sps, pps) = parseHVCC(hvcC)
            return .hevcVideo(
                width: UInt16(dimensions.width),
                height: UInt16(dimensions.height),
                timescale: timescale,
                vps: vps,
                sps: sps,
                pps: pps
            )
        }

        return nil
    }

    private static func parseAVCC(_ data: Data) -> (sps: [Data], pps: [Data]) {
        let bytes = [UInt8](data)
        guard bytes.count > 6 else { return ([], []) }

        var sps: [Data] = []
        var pps: [Data] = []
        var offset = 5 // Skip config version, profile, compatibility, level, length size

        // Number of SPS
        let numSPS = Int(bytes[offset] & 0x1F)
        offset += 1

        for _ in 0..<numSPS {
            guard offset + 2 <= bytes.count else { break }
            let length = (Int(bytes[offset]) << 8) | Int(bytes[offset + 1])
            offset += 2
            guard offset + length <= bytes.count else { break }
            sps.append(Data(bytes[offset..<(offset + length)]))
            offset += length
        }

        // Number of PPS
        guard offset < bytes.count else { return (sps, pps) }
        let numPPS = Int(bytes[offset])
        offset += 1

        for _ in 0..<numPPS {
            guard offset + 2 <= bytes.count else { break }
            let length = (Int(bytes[offset]) << 8) | Int(bytes[offset + 1])
            offset += 2
            guard offset + length <= bytes.count else { break }
            pps.append(Data(bytes[offset..<(offset + length)]))
            offset += length
        }

        return (sps, pps)
    }

    private static func parseHVCC(_ data: Data) -> (vps: [Data], sps: [Data], pps: [Data]) {
        // Simplified HEVC config parsing (safe for non-zero startIndex slices)
        let bytes = [UInt8](data)
        guard bytes.count > 23 else { return ([], [], []) }

        var vps: [Data] = []
        var sps: [Data] = []
        var pps: [Data] = []

        var offset = 22 // Skip to numOfArrays
        let numArrays = Int(bytes[offset])
        offset += 1

        for _ in 0..<numArrays {
            guard offset + 3 <= bytes.count else { break }
            let nalUnitType = bytes[offset] & 0x3F
            offset += 1
            let numNalus = (Int(bytes[offset]) << 8) | Int(bytes[offset + 1])
            offset += 2

            for _ in 0..<numNalus {
                guard offset + 2 <= bytes.count else { break }
                let length = (Int(bytes[offset]) << 8) | Int(bytes[offset + 1])
                offset += 2
                guard offset + length <= bytes.count else { break }
                let nalData = Data(bytes[offset..<(offset + length)])
                offset += length

                switch nalUnitType {
                case 32: vps.append(nalData)
                case 33: sps.append(nalData)
                case 34: pps.append(nalData)
                default: break
                }
            }
        }

        return (vps, sps, pps)
    }
}
