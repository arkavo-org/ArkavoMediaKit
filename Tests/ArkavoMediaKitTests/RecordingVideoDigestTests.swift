import AVFoundation
import CryptoKit
import Foundation
import Testing
import ZIPFoundation
@testable import ArkavoMediaKit

/// The digest an app that checks a recording and the packager share, and which samples a package holds.
@Suite("Recording video digest")
struct RecordingVideoDigestTests {
    private static let policy = Data(#"{"uuid":"6a1d2c3b-4e5f-4a6b-8c7d-9e0f1a2b3c4d","body":{"dataAttributes":[],"dissem":[]}}"#.utf8)

    /// An edit of a 90-frame movie from the system's encoder, which chooses the sync samples and B-frames itself: they
    /// differ between machines, so tests of these movies hold for any layout.
    enum Edit: CaseIterable, CustomTestStringConvertible {
        case none, headTrimmed, tailTrimmed, middleCut, repeated, slowed, delayed, reorderedHeadTrimmed, reorderedTailTrimmed

        var testDescription: String { "\(self)" }
        /// Whether the encoder is asked for B-frames.
        var reordered: Bool { self == .reorderedHeadTrimmed || self == .reorderedTailTrimmed }
        /// The frames the edits show.
        var shown: Int {
            switch self {
            case .none, .slowed, .delayed: 90
            case .headTrimmed, .tailTrimmed, .reorderedHeadTrimmed, .reorderedTailTrimmed: 50
            case .middleCut: 40
            case .repeated: 120
            }
        }

        func apply(to track: AVMutableMovieTrack) throws {
            func frames(_ range: Range<Int64>) -> CMTimeRange {
                CMTimeRange(start: CMTime(value: range.lowerBound, timescale: 30),
                            end: CMTime(value: range.upperBound, timescale: 30))
            }
            switch self {
            case .none: break
            case .headTrimmed, .reorderedHeadTrimmed: track.removeTimeRange(frames(0 ..< 40))
            case .tailTrimmed, .reorderedTailTrimmed: track.removeTimeRange(frames(50 ..< 90))
            case .middleCut: track.removeTimeRange(frames(20 ..< 70))
            case .repeated: try track.insertTimeRange(frames(0 ..< 30), of: track, at: frames(90 ..< 91).start, copySampleData: false)
            case .slowed: track.scaleTimeRange(frames(30 ..< 60), toDuration: frames(0 ..< 60).duration)
            case .delayed: track.insertEmptyTimeRange(frames(0 ..< 30))
            }
        }
    }

    private func withDirectory(_ body: (URL) async throws -> Void) async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("digest-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        try await body(directory)
    }

    /// A 90-frame movie whose edit list alone is changed: every sample stays in the file.
    private func movie(_ edit: Edit, in directory: URL) async throws -> URL {
        let url = try await SyntheticMovie.make(in: directory, frames: 90, keyFrameInterval: 30,
                                                frameReordering: edit.reordered)
        let movie = AVMutableMovie(url: url, options: nil)
        try edit.apply(to: try #require(movie.tracks(withMediaType: .video).first))
        try movie.writeHeader(to: url, fileType: edit.reordered ? .mp4 : .mov, options: .addMovieHeaderToDestination)
        return url
    }

    /// Every sample buffer with media that a reader without decoding returns.
    private func read(_ url: URL) async throws -> (digest: Data, buffers: [CMSampleBuffer], samples: [Data]) {
        let asset = AVURLAsset(url: url)
        var digest = try await RecordingVideoDigest(asset: asset)
        let reader = try AVAssetReader(asset: asset)
        let output = AVAssetReaderTrackOutput(track: digest.track, outputSettings: nil)
        reader.add(output)
        #expect(reader.startReading())
        var buffers: [CMSampleBuffer] = [], samples: [Data] = []
        while let buffer = output.copyNextSampleBuffer() {
            guard let bytes = try digest.update(with: buffer) else { continue }
            buffers.append(buffer)
            samples.append(bytes)
        }
        #expect(reader.status == .completed)
        return (digest.finalize(), buffers, samples)
    }

    private func isHidden(_ buffer: CMSampleBuffer) -> Bool {
        let attachments = CMSampleBufferGetSampleAttachmentsArray(buffer, createIfNecessary: false) as? [[CFString: Any]]
        return attachments?.first?[kCMSampleAttachmentKey_DoNotDisplay] as? Bool == true
    }

    // MARK: - The format

    @Test("the digest is SHA-256 of the documented bytes, for every kind of edit", arguments: Edit.allCases)
    func documentedFormat(_ edit: Edit) async throws {
        try await withDirectory { directory in
            let url = try await movie(edit, in: directory)
            let (digest, buffers, samples) = try await read(url)
            let track = try #require(try await AVURLAsset(url: url).loadTracks(withMediaType: .video).first)
            let (edits, transform, size) = try await track.load(.segments, .preferredTransform, .naturalSize)
            let format = try #require(try await track.load(.formatDescriptions).first)
            var bytes = DigestBytes()
            let sets = try Self.parameterSets(of: format)
            bytes.header(track: track.trackID, timescale: try await track.load(.naturalTimeScale), size: size,
                         transform: transform,
                         sps: sets.filter { $0[0] & 0x1F == 7 }, pps: sets.filter { $0[0] & 0x1F == 8 },
                         edits: edits.map { ($0.isEmpty, $0.timeMapping) })
            for (buffer, sample) in zip(buffers, samples) {
                let attachments = CMSampleBufferGetSampleAttachmentsArray(buffer, createIfNecessary: false)
                    as? [[CFString: Any]]
                bytes.sample(presentation: buffer.presentationTimeStamp, decode: buffer.decodeTimeStamp,
                             duration: buffer.duration,
                             isSync: attachments?.first?[kCMSampleAttachmentKey_NotSync] as? Bool != true, sample)
            }
            bytes.end(count: samples.count)
            #expect(digest == Data(SHA256.hash(data: bytes.data)))
            #expect(digest.count == 32)
        }
    }

    /// The movie is written from fixed bytes, without an encoder, so its digest is the same everywhere.
    @Test("the digest of a movie of fixed bytes never changes")
    func vector() async throws {
        try await withDirectory { directory in
            // Decoded 0, 1, 2 and presented 0, 2, 1, in thirtieths of a second.
            let samples = [FixedSample(0, isSync: true, H264TestStream.slice(isIDR: true, count: 64)),
                           FixedSample(2, H264TestStream.slice(isIDR: false, count: 40)),
                           FixedSample(1, H264TestStream.slice(isIDR: false, count: 48, filler: 0x33))]
            // A quarter turn, as a portrait recording has.
            let transform = CGAffineTransform(a: 0, b: 1, c: -1, d: 0, tx: 180, ty: 0)
            let url = directory.appendingPathComponent("vector.mov")
            try await Self.write(samples, transform: transform, to: url)

            func time(_ frames: Int64) -> CMTime { CMTime(value: frames, timescale: 30) }
            let format = try #require(try await AVURLAsset(url: url).loadTracks(withMediaType: .video).first?
                .load(.formatDescriptions).first)
            let dimensions = CMVideoFormatDescriptionGetDimensions(format)
            let all = CMTimeRange(start: .zero, duration: time(3))
            var bytes = DigestBytes()
            let size = CGSize(width: Int(dimensions.width), height: Int(dimensions.height))
            bytes.header(track: 1, timescale: 600, size: size,
                         transform: transform, sps: [H264TestStream.sps], pps: [H264TestStream.pps],
                         edits: [(false, CMTimeMapping(source: all, target: all))])
            for (index, sample) in samples.enumerated() {
                bytes.sample(presentation: time(sample.presented), decode: time(Int64(index)), duration: time(1),
                             isSync: sample.isSync, sample.bytes)
            }
            bytes.end(count: 3)
            let digest = try await read(url).digest
            #expect(digest == Data(SHA256.hash(data: bytes.data)))
            #expect(digest.map { String(format: "%02x", $0) }.joined() == "b4668cbbe1ad1afe9c99baeeac69e97394d3a98a68c6057f44459f3eac2a2875")
        }
    }

    // MARK: - protectVideo

    private func protect(_ url: URL, expecting digest: Data?, signer: Bool = false) async throws
        -> (files: [String: Data], kas: TestEnvelopeKey) {
        let kas = try TestEnvelopeKey()
        let service = FMP4RecordingProtectionService(kasURL: URL(string: "https://platform.arkavo.net")!,
                                                     kasPublicKeyPEM: kas.publicKeyPEM)
        let refuse: @Sendable (Data) async throws -> FairPlayKeyEnvelope.DeviceSignature = { _ in
            Issue.record("the device was asked to sign")
            throw CancellationError()
        }
        let archive = try await service.protectVideo(videoURL: url, policyJSON: Self.policy, expectedVideoDigest: digest,
                                                     deviceSignature: signer ? refuse : nil)
        let zip = try Archive(data: archive, accessMode: .read)
        var files: [String: Data] = [:]
        for entry in zip { _ = try zip.extract(entry) { files[entry.path, default: Data()].append($0) } }
        return (files, kas)
    }

    /// The samples of `url`'s package, decrypted, after checking that the package shows each of them.
    private func packagedSamples(of url: URL, expecting digest: Data) async throws -> [Data] {
        let (files, kas) = try await protect(url, expecting: digest)
        let manifest = try #require(files["manifest.json"]), payload = try #require(files["0.payload"])
        let root = try #require(JSONSerialization.jsonObject(with: manifest) as? [String: Any])
        let information = try #require(root["encryptionInformation"] as? [String: Any])
        let access = try #require((information["keyAccess"] as? [[String: Any]])?.first)
        let dek = try kas.unwrap(try #require(access["wrappedKey"] as? String))
        let plaintext = try AES.GCM.open(.init(combined: payload), using: SymmetricKey(data: dek))
        let envelope = try #require(JSONSerialization.jsonObject(with: plaintext) as? [String: Any])
        let encodedKey = try #require((envelope["tracks"] as? [[String: String]])?.first?["key"])
        let segments = (0 ..< files.count).compactMap { files[FairPlayPackage.segmentName(.video, index: $0)] }
        let package = try FMP4PackageReader(initSegment: try #require(files["video-init.mp4"]), segments: segments,
                                            key: try #require(Data(base64Encoded: encodedKey)))
        let samples = try #require(package.samples[1])
        let durations = package.segments.joined().flatMap(\.durations)
        #expect(durations.count == samples.count && durations.allSatisfy { $0 > 0 })
        return samples
    }

    @Test("a package holds every sample the reader returns, whatever the encoder's layout", arguments: Edit.allCases)
    func packagedSamples(_ edit: Edit) async throws {
        try await withDirectory { directory in
            let url = try await movie(edit, in: directory)
            let (digest, _, samples) = try await read(url)
            #expect(try await packagedSamples(of: url, expecting: digest) == samples)
            // Besides the frames its edits show, a layout may need others, or some again where two edits meet.
            #expect(samples.count >= edit.shown)
        }
    }

    /// The answer to which pictures an app must check: all of these, not only those the edits show. The movie has two
    /// groups of six frames, written without an encoder, so which samples an edit hides is known.
    @Test("a package holds and shows the samples the edits hide: the lead-in, and what the last pictures need",
          arguments: FixedEdit.allCases)
    func hiddenSamples(_ edit: FixedEdit) async throws {
        try await withDirectory { directory in
            let url = directory.appendingPathComponent("fixed.mov")
            try await Self.write(Self.twoGroups, to: url)
            let movie = AVMutableMovie(url: url, options: nil)
            try edit.apply(to: try #require(movie.tracks(withMediaType: .video).first))
            try movie.writeHeader(to: url, fileType: .mov, options: .addMovieHeaderToDestination)

            let (digest, buffers, samples) = try await read(url)
            func frames(_ buffers: [CMSampleBuffer]) -> [Int64] {
                buffers.map { CMTimeConvertScale($0.presentationTimeStamp, timescale: 30, method: .default).value }
            }
            if let packaged = edit.packaged {
                #expect(frames(buffers) == packaged)
                #expect(frames(buffers.filter(isHidden)) == edit.hidden)
            } else {
                // Which samples the reader returns twice is its choice. It leaves none out.
                #expect(Set(frames(buffers)) == Set(0 ..< 12))
            }
            let bytes = Dictionary(uniqueKeysWithValues: Self.twoGroups.map { ($0.presented, $0.bytes) })
            #expect(samples == frames(buffers).map { bytes[$0] })
            #expect(try await packagedSamples(of: url, expecting: digest) == samples)
        }
    }

    /// Twelve frames in decode order: I P B B P B, twice, each group closed. By presentation: 0 3 1 2 5 4, 6 9 7 8 11 10.
    private static let twoGroups = [0, 3, 1, 2, 5, 4, 6, 9, 7, 8, 11, 10].map { (frame: Int64) in
        let isSync = frame % 6 == 0
        return FixedSample(frame, isSync: isSync,
                           H264TestStream.slice(isIDR: isSync, count: 64, filler: 0x40 + UInt8(frame)))
    }

    /// An edit of `twoGroups`, and by presentation frame the samples a reader returns for it.
    enum FixedEdit: CaseIterable, CustomTestStringConvertible {
        case none, headTrimmed, tailTrimmed, middleCut, repeated, slowed, slowedWithinGroups, delayed

        var testDescription: String { "\(self)" }

        func apply(to track: AVMutableMovieTrack) throws {
            func frames(_ start: Int64, _ end: Int64) -> CMTimeRange {
                CMTimeRange(start: CMTime(value: start, timescale: 30), end: CMTime(value: end, timescale: 30))
            }
            switch self {
            case .none: break
            case .headTrimmed: track.removeTimeRange(frames(0, 8))
            case .tailTrimmed: track.removeTimeRange(frames(8, 12))
            case .middleCut: track.removeTimeRange(frames(2, 8))
            case .repeated:
                try track.insertTimeRange(frames(8, 10), of: track, at: frames(12, 12).start, copySampleData: false)
            case .slowed: track.scaleTimeRange(frames(6, 12), toDuration: frames(0, 12).duration)
            case .slowedWithinGroups: track.scaleTimeRange(frames(2, 8), toDuration: frames(0, 12).duration)
            case .delayed: track.insertEmptyTimeRange(frames(0, 6))
            }
        }

        /// In decode order. Nil when edits that show all the media meet within a group: the reader may then go back to
        /// the group's sync sample.
        var packaged: [Int64]? {
            let all: [Int64] = [0, 3, 1, 2, 5, 4, 6, 9, 7, 8, 11, 10]
            return switch self {
            case .none, .slowed, .delayed: all
            case .slowedWithinGroups: nil
            // From the sync sample before frame 8.
            case .headTrimmed: [6, 9, 7, 8, 11, 10]
            // Through frame 7, which is decoded after 9.
            case .tailTrimmed: [0, 3, 1, 2, 5, 4, 6, 9, 7]
            // Through frame 1, which is decoded after 3, then from the sync sample before 8.
            case .middleCut: [0, 3, 1, 6, 9, 7, 8, 11, 10]
            case .repeated: all + [6, 9, 7, 8]
            }
        }

        var hidden: [Int64] {
            switch self {
            case .none, .slowed, .slowedWithinGroups, .delayed: []
            case .headTrimmed: [6, 7]
            case .tailTrimmed: [9]
            case .middleCut: [3, 6, 7]
            case .repeated: [6, 7]
            }
        }
    }

    @Test("a video whose bytes, samples or edits changed after the check is refused before the device signs")
    func mismatch() async throws {
        try await withDirectory { directory in
            func write(_ name: String, _ samples: [FixedSample]) async throws -> URL {
                let url = directory.appendingPathComponent(name)
                try await Self.write(samples, to: url)
                return url
            }
            let checked = try await write("checked.mov", Self.twoGroups)
            let digest = try await read(checked).digest

            var changedByte = Self.twoGroups
            changedByte[4].bytes[60] ^= 1
            var swapped = Self.twoGroups
            (swapped[2].bytes, swapped[3].bytes) = (swapped[3].bytes, swapped[2].bytes)
            let changedEdit = try await write("edit.mov", Self.twoGroups)
            let edited = AVMutableMovie(url: changedEdit, options: nil)
            try FixedEdit.slowed.apply(to: try #require(edited.tracks(withMediaType: .video).first))
            try edited.writeHeader(to: changedEdit, fileType: .mov, options: .addMovieHeaderToDestination)

            for url in [try await write("byte.mov", changedByte), try await write("swapped.mov", swapped), changedEdit,
                        try await write("shorter.mov", Self.twoGroups.dropLast(1))] {
                await #expect(throws: RecordingVideoDigest.Error.mismatch, "\(url.lastPathComponent)") {
                    try await protect(url, expecting: digest, signer: true)
                }
            }
            await #expect(throws: RecordingVideoDigest.Error.mismatch) {
                try await protect(checked, expecting: digest.dropLast(), signer: true)
            }
            _ = try await protect(checked, expecting: digest)
        }
    }

    @Test("several video tracks, or several formats in one, have no digest and are refused with one expected")
    func ambiguousVideo() async throws {
        try await withDirectory { directory in
            // The same slices under other parameter sets, so another format description. Nothing here decodes them.
            let baseline = H264SliceHeaderFixtures.baseline
            let first = directory.appendingPathComponent("first.mov")
            let second = directory.appendingPathComponent("second.mov")
            try await Self.write(Self.twoGroups, to: first)
            try await Self.write(Self.twoGroups, sets: [Data(hex: baseline.sps), Data(hex: baseline.pps)], to: second)
            for (tracks, error) in [(2, RecordingVideoDigest.Error.severalVideoTracks), (1, .severalFormats)] {
                let composition = AVMutableComposition()
                var target: AVMutableCompositionTrack?
                for asset in [AVURLAsset(url: first), AVURLAsset(url: second)] {
                    if target == nil || tracks == 2 {
                        target = composition.addMutableTrack(withMediaType: .video,
                                                             preferredTrackID: kCMPersistentTrackID_Invalid)
                    }
                    let track = try #require(try await asset.loadTracks(withMediaType: .video).first)
                    try target?.insertTimeRange(CMTimeRange(start: .zero, duration: CMTime(value: 12, timescale: 30)),
                                                of: track, at: tracks == 2 ? .zero : composition.duration)
                }
                let url = directory.appendingPathComponent("\(tracks).mov")
                let export = try #require(AVAssetExportSession(asset: composition, presetName: AVAssetExportPresetPassthrough))
                try await export.export(to: url, as: .mov)
                await #expect(throws: error) { try await self.read(url) }
                await #expect(throws: error) {
                    try await protect(url, expecting: Data(count: 32), signer: true)
                }
            }
        }
    }

    // MARK: - Helpers

    /// The parameter sets as Core Media reads them, SPS first.
    private static func parameterSets(of format: CMFormatDescription) throws -> [Data] {
        var count = 0, lengthSize: Int32 = 0
        #expect(CMVideoFormatDescriptionGetH264ParameterSetAtIndex(
            format, parameterSetIndex: 0, parameterSetPointerOut: nil, parameterSetSizeOut: nil,
            parameterSetCountOut: &count, nalUnitHeaderLengthOut: &lengthSize) == noErr)
        #expect(lengthSize == 4)
        return try (0 ..< count).map { index in
            var pointer: UnsafePointer<UInt8>?, size = 0
            #expect(CMVideoFormatDescriptionGetH264ParameterSetAtIndex(
                format, parameterSetIndex: index, parameterSetPointerOut: &pointer, parameterSetSizeOut: &size,
                parameterSetCountOut: nil, nalUnitHeaderLengthOut: nil) == noErr)
            return Data(bytes: try #require(pointer), count: size)
        }
    }

    /// One sample of a movie written without an encoder: a slice, and the frame it is presented as.
    private struct FixedSample {
        let presented: Int64
        let isSync: Bool
        var bytes: Data

        init(_ presented: Int64, isSync: Bool = false, _ slice: Data) {
            self.presented = presented
            self.isSync = isSync
            bytes = Data([0, 0, 0, UInt8(slice.count)]) + slice
        }
    }

    /// Writes `samples`, in decode order a thirtieth of a second apart, under one SPS and one PPS.
    private static func write(_ samples: [FixedSample], sets: [Data] = [H264TestStream.sps, H264TestStream.pps],
                              transform: CGAffineTransform = .identity, to url: URL) async throws {
        var format: CMFormatDescription?
        #expect(sets[0].withUnsafeBytes { sps in
            sets[1].withUnsafeBytes { pps in
                CMVideoFormatDescriptionCreateFromH264ParameterSets(
                    allocator: nil, parameterSetCount: 2,
                    parameterSetPointers: [sps.bindMemory(to: UInt8.self).baseAddress!, pps.bindMemory(to: UInt8.self).baseAddress!],
                    parameterSetSizes: [sps.count, pps.count], nalUnitHeaderLength: 4, formatDescriptionOut: &format)
            }
        } == noErr)
        let writer = try AVAssetWriter(outputURL: url, fileType: .mov)
        let input = AVAssetWriterInput(mediaType: .video, outputSettings: nil, sourceFormatHint: format)
        input.transform = transform
        input.mediaTimeScale = 600
        writer.add(input)
        #expect(writer.startWriting())
        writer.startSession(atSourceTime: .zero)
        for (index, sample) in samples.enumerated() {
            var block: CMBlockBuffer?, buffer: CMSampleBuffer?, size = sample.bytes.count
            #expect(CMBlockBufferCreateWithMemoryBlock(
                allocator: nil, memoryBlock: nil, blockLength: size, blockAllocator: nil, customBlockSource: nil,
                offsetToData: 0, dataLength: size, flags: kCMBlockBufferAssureMemoryNowFlag, blockBufferOut: &block) == noErr)
            let data = try #require(block)
            #expect(sample.bytes.withUnsafeBytes {
                CMBlockBufferReplaceDataBytes(with: $0.baseAddress!, blockBuffer: data, offsetIntoDestination: 0,
                                              dataLength: size)
            } == noErr)
            var timing = CMSampleTimingInfo(duration: CMTime(value: 1, timescale: 30),
                                            presentationTimeStamp: CMTime(value: sample.presented, timescale: 30),
                                            decodeTimeStamp: CMTime(value: Int64(index), timescale: 30))
            #expect(CMSampleBufferCreateReady(
                allocator: nil, dataBuffer: data, formatDescription: format, sampleCount: 1, sampleTimingEntryCount: 1,
                sampleTimingArray: &timing, sampleSizeEntryCount: 1, sampleSizeArray: &size, sampleBufferOut: &buffer) == noErr)
            let ready = try #require(buffer)
            if !sample.isSync, let attachments = CMSampleBufferGetSampleAttachmentsArray(ready, createIfNecessary: true) {
                CFDictionarySetValue(unsafeBitCast(CFArrayGetValueAtIndex(attachments, 0), to: CFMutableDictionary.self),
                                     Unmanaged.passUnretained(kCMSampleAttachmentKey_NotSync).toOpaque(),
                                     Unmanaged.passUnretained(kCFBooleanTrue).toOpaque())
            }
            while !input.isReadyForMoreMediaData { try await Task.sleep(nanoseconds: 2_000_000) }
            #expect(input.append(ready))
        }
        input.markAsFinished()
        await writer.finishWriting()
        #expect(writer.status == .completed)
    }
}

/// The bytes `RecordingVideoDigest` documents, written apart from it.
private struct DigestBytes {
    private(set) var data = Data("arkavo:recording-video-digest:1\n".utf8)

    mutating func header(track: Int32, timescale: Int32, size: CGSize, transform: CGAffineTransform, sps: [Data],
                         pps: [Data], edits: [(isEmpty: Bool, mapping: CMTimeMapping)]) {
        integer(Int64(track), bytes: 4)
        integer(Int64(timescale), bytes: 4)
        for value in [size.width, size.height, transform.a, transform.b, transform.c, transform.d, transform.tx, transform.ty] {
            integer(value.isZero ? 0 : Int64(bitPattern: Double(value).bitPattern), bytes: 8)
        }
        data += Data("avc1".utf8) + [4]
        for sets in [sps, pps] {
            integer(Int64(sets.count), bytes: 4)
            for set in sets {
                integer(Int64(set.count), bytes: 4)
                data += set
            }
        }
        integer(Int64(edits.count), bytes: 4)
        for edit in edits {
            data.append(edit.isEmpty ? 1 : 0)
            time(edit.mapping.source.start)
            time(edit.mapping.source.duration)
            time(edit.mapping.target.start)
            time(edit.mapping.target.duration)
        }
    }

    mutating func sample(presentation: CMTime, decode: CMTime, duration: CMTime, isSync: Bool, _ bytes: Data) {
        data.append(1)
        time(presentation)
        time(decode)
        time(duration)
        data.append(isSync ? 1 : 0)
        integer(Int64(bytes.count), bytes: 8)
        data += bytes
    }

    mutating func end(count: Int) {
        data.append(0)
        integer(Int64(count), bytes: 8)
    }

    private mutating func time(_ time: CMTime) {
        guard time.isNumeric else { return data.append(Data(count: 12)) }
        var value = time.value, timescale = Int64(time.timescale)
        // Lowest terms by trial division: the timescales here are small.
        var factor: Int64 = 2
        while factor <= timescale {
            if value % factor == 0, timescale % factor == 0 { value /= factor; timescale /= factor } else { factor += 1 }
        }
        integer(value, bytes: 8)
        integer(timescale, bytes: 4)
    }

    private mutating func integer(_ value: Int64, bytes: Int) {
        for shift in (0 ..< bytes).reversed() { data.append(UInt8(truncatingIfNeeded: value >> (8 * Int64(shift)))) }
    }
}
