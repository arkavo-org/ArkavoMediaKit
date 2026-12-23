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

    /// An edit of a 90-frame movie whose sync samples are at most 30 frames apart.
    enum Edit: CaseIterable, CustomTestStringConvertible {
        case none, headTrimmed, tailTrimmed, middleCut, repeated, slowed, delayed, reorderedHeadTrimmed, reorderedTailTrimmed

        var testDescription: String { "\(self)" }
        /// Whether the movie has B-frames.
        var reordered: Bool { self == .reorderedHeadTrimmed || self == .reorderedTailTrimmed }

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
            bytes.header(track: track.trackID, timescale: try await track.load(.naturalTimeScale), size: size,
                         transform: transform, sets: try Self.parameterSets(of: format),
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
            let sets = [H264TestStream.sps, H264TestStream.pps]
            // Decoded 0, 1, 2 and presented 0, 2, 1, in thirtieths of a second.
            func sample(_ presented: Int64, _ slice: Data) -> (presented: Int64, bytes: Data) {
                (presented, Data([0, 0, 0, UInt8(slice.count)]) + slice)
            }
            let samples = [sample(0, H264TestStream.slice(isIDR: true, count: 64)),
                           sample(2, H264TestStream.slice(isIDR: false, count: 40)),
                           sample(1, H264TestStream.slice(isIDR: false, count: 48, filler: 0x33))]
            // A quarter turn, as a portrait recording has.
            let transform = CGAffineTransform(a: 0, b: 1, c: -1, d: 0, tx: 180, ty: 0)
            let url = directory.appendingPathComponent("vector.mov")
            try await Self.write(samples, sets: sets, transform: transform, to: url)

            func time(_ frames: Int64) -> CMTime { CMTime(value: frames, timescale: 30) }
            let format = try #require(try await AVURLAsset(url: url).loadTracks(withMediaType: .video).first?
                .load(.formatDescriptions).first)
            let dimensions = CMVideoFormatDescriptionGetDimensions(format)
            let all = CMTimeRange(start: .zero, duration: time(3))
            var bytes = DigestBytes()
            bytes.header(track: 1, timescale: 600, size: CGSize(width: Int(dimensions.width), height: Int(dimensions.height)),
                         transform: transform, sets: sets, edits: [(false, CMTimeMapping(source: all, target: all))])
            for (index, sample) in samples.enumerated() {
                bytes.sample(presentation: time(sample.presented), decode: time(Int64(index)), duration: time(1),
                             isSync: index == 0, sample.bytes)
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

    /// The answer to which pictures an app must check: all of these, not only those its edits present.
    @Test("a package holds and shows every sample the reader returns, those the edits hide included", arguments: Edit.allCases)
    func packagedSamples(_ edit: Edit) async throws {
        try await withDirectory { directory in
            let url = try await movie(edit, in: directory)
            let (digest, buffers, samples) = try await read(url)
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
            #expect(package.samples[1] == samples)
            let durations = package.segments.joined().flatMap(\.durations)
            #expect(durations.count == samples.count && durations.allSatisfy { $0 > 0 })

            // The hidden samples lead in from the sync sample before an edit, or follow its end among B-frames.
            let hidden = buffers.filter(isHidden).map { Int(($0.presentationTimeStamp.seconds * 30).rounded()) }
            switch edit {
            case .headTrimmed: #expect(hidden.contains { (30 ..< 40).contains($0) })
            case .middleCut: #expect(hidden.contains { (60 ..< 70).contains($0) })
            case .reorderedHeadTrimmed, .reorderedTailTrimmed: #expect(!hidden.isEmpty)
            // Whether a sample follows the end is up to the encoder's B-frames.
            case .tailTrimmed: #expect(hidden.allSatisfy { $0 >= 50 })
            case .none, .repeated, .slowed, .delayed: #expect(hidden.isEmpty)
            }
            switch edit {
            case .repeated: #expect(samples.count == 120 && samples.suffix(30) == samples.prefix(30))
            case .none, .slowed, .delayed: #expect(samples.count == 90)
            default: #expect(samples.count < 90)
            }
        }
    }

    @Test("a video whose bytes, samples or edits changed after the check is refused before the device signs")
    func mismatch() async throws {
        try await withDirectory { directory in
            let checked = try await movie(.none, in: directory)
            let (digest, _, samples) = try await read(checked)

            let changedByte = directory.appendingPathComponent("byte.mov")
            var bytes = try Data(contentsOf: checked)
            let last = try #require(samples.last)
            let sample = try #require(bytes.range(of: last))
            bytes[sample.upperBound - 1] ^= 1
            try bytes.write(to: changedByte)

            let changedEdit = directory.appendingPathComponent("edit.mov")
            try FileManager.default.copyItem(at: checked, to: changedEdit)
            let edited = AVMutableMovie(url: changedEdit, options: nil)
            try Edit.slowed.apply(to: try #require(edited.tracks(withMediaType: .video).first))
            try edited.writeHeader(to: changedEdit, fileType: .mov, options: .addMovieHeaderToDestination)

            let another = try await SyntheticMovie.make(in: directory, frames: 89, keyFrameInterval: 30)
            for url in [changedByte, changedEdit, another] {
                await #expect(throws: RecordingVideoDigest.Error.mismatch) {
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
            let first = AVURLAsset(url: try await SyntheticMovie.make(in: directory))
            // Another H.264 profile, so another format description.
            let second = AVURLAsset(url: try await SyntheticMovie.make(in: directory, frameReordering: true))
            for (tracks, error) in [(2, RecordingVideoDigest.Error.severalVideoTracks), (1, .severalFormats)] {
                let composition = AVMutableComposition()
                var target: AVMutableCompositionTrack?
                for asset in [first, second] {
                    if target == nil || tracks == 2 {
                        target = composition.addMutableTrack(withMediaType: .video,
                                                             preferredTrackID: kCMPersistentTrackID_Invalid)
                    }
                    let track = try #require(try await asset.loadTracks(withMediaType: .video).first)
                    try target?.insertTimeRange(CMTimeRange(start: .zero, duration: CMTime(value: 1, timescale: 2)),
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
        #expect(count == 2 && lengthSize == 4)
        return try (0 ..< count).map { index in
            var pointer: UnsafePointer<UInt8>?, size = 0
            #expect(CMVideoFormatDescriptionGetH264ParameterSetAtIndex(
                format, parameterSetIndex: index, parameterSetPointerOut: &pointer, parameterSetSizeOut: &size,
                parameterSetCountOut: nil, nalUnitHeaderLengthOut: nil) == noErr)
            return Data(bytes: try #require(pointer), count: size)
        }
    }

    /// Writes `samples`, in decode order a thirtieth of a second apart, the first a sync sample.
    private static func write(_ samples: [(presented: Int64, bytes: Data)], sets: [Data], transform: CGAffineTransform,
                              to url: URL) async throws {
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
            if index > 0, let attachments = CMSampleBufferGetSampleAttachmentsArray(ready, createIfNecessary: true) {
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

    mutating func header(track: Int32, timescale: Int32, size: CGSize, transform: CGAffineTransform, sets: [Data],
                         edits: [(isEmpty: Bool, mapping: CMTimeMapping)]) {
        integer(Int64(track), bytes: 4)
        integer(Int64(timescale), bytes: 4)
        for value in [size.width, size.height, transform.a, transform.b, transform.c, transform.d, transform.tx, transform.ty] {
            integer(value.isZero ? 0 : Int64(bitPattern: Double(value).bitPattern), bytes: 8)
        }
        data += Data("avc1".utf8) + [4]
        // One SPS, then one PPS.
        for set in sets {
            integer(1, bytes: 4)
            integer(Int64(set.count), bytes: 4)
            data += set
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
