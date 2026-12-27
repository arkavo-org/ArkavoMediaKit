import AVFoundation
import CryptoKit
import Foundation
import OpenTDFKit
import Synchronization
import Testing
import ZIPFoundation
@testable import ArkavoMediaKit

/// `protectVideo(videoURL:to:…)`: the archive the other `protectVideo` returns, written to a file in little memory.
///
/// Serialized: each packager holds a thread of the cooperative pool while `AVAssetReader` reads, which does not go on
/// once all of them are held.
@Suite("Protect a video to a file", .serialized)
struct FMP4ProtectToFileTests {
    private static let kasURL = URL(string: "https://platform.arkavo.net")!
    private static let before = Data("the file before".utf8)

    private static func policy(_ uuid: String = "6a1d2c3b-4e5f-4a6b-8c7d-9e0f1a2b3c4d") -> Data {
        Data(#"{"uuid":"\#(uuid)","body":{"dataAttributes":[],"dissem":[]}}"#.utf8)
    }

    /// A packager whose packages of one input are the same bytes (`Variables.fixed`).
    private static func service(publicKeyPEM: String? = nil) throws -> FMP4RecordingProtectionService {
        FMP4RecordingProtectionService(
            kasURL: kasURL, kasPublicKeyPEM: try publicKeyPEM ?? TestEnvelopeKey().publicKeyPEM,
            envelopeKeyHTTP: URLSessionFairPlayHTTP(), variables: .fixed)
    }

    private func withDirectory(_ body: (URL) async throws -> Void) async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("to-file-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        try await body(directory)
    }

    /// The names in a directory.
    private static func names(in directory: URL) throws -> Set<String> {
        Set(try FileManager.default.contentsOfDirectory(atPath: directory.path))
    }

    /// Whether the packager's temporary directory for a policy is there.
    private static func hasWorkingFiles(of uuid: String) -> Bool {
        let directories = (try? FileManager.default.contentsOfDirectory(
            at: FileManager.default.temporaryDirectory, includingPropertiesForKeys: nil)) ?? []
        return directories.contains { directory in
            let playlist = try? String(contentsOf: directory.appendingPathComponent("video.m3u8"), encoding: .utf8)
            return playlist?.contains("skd://\(uuid)/video") == true
        }
    }

    private static func entries(_ archive: Data) throws -> [(name: String, data: Data)] {
        let zip = try Archive(data: archive, accessMode: .read)
        return try zip.map { entry in
            var data = Data()
            _ = try zip.extract(entry) { data.append($0) }
            return (entry.path, data)
        }
    }

    /// The fractions a packager reports.
    private final class Fractions: Sendable {
        private let list = Mutex<[Double]>([])
        var all: [Double] { list.withLock { $0 } }
        func add(_ fraction: Double) { list.withLock { $0.append(fraction) } }
    }

    // MARK: - The same bytes

    enum Input: CaseIterable, CustomTestStringConvertible {
        case short, keyFrames, oneGroup, aac, bFrames, variableFrameRate, longSound
        /// These the packager mixes: more tracks than one, not AAC, and sound that does not cover the video.
        case twoTracks, pcm, shortSound, lateSound
        /// One segment of 42 MB, more than is held in memory.
        case largeSegment

        var testDescription: String { "\(self)" }

        func movie(in directory: URL) async throws -> URL {
            switch self {
            case .short: try await SyntheticMovie.make(in: directory)
            case .keyFrames: try await SyntheticMovie.make(in: directory, frames: 600, keyFrameInterval: 50)
            case .oneGroup: try await SyntheticMovie.make(in: directory, frames: 400, keyFrameInterval: 10_000, sound: .aac(tracks: 1))
            case .aac: try await SyntheticMovie.make(in: directory, frames: 600, keyFrameInterval: 30, sound: .aac(tracks: 1))
            case .bFrames: try await SyntheticMovie.make(in: directory, frames: 400, keyFrameInterval: 45, sound: .aac(tracks: 1), frameReordering: true)
            case .variableFrameRate: try await SyntheticMovie.make(in: directory, frames: 400, variableFrameRate: true, sound: .aac(tracks: 1))
            case .longSound: try await SyntheticMovie.make(in: directory, sound: .aac(tracks: 1), soundExtra: 3)
            case .twoTracks: try await SyntheticMovie.make(in: directory, frames: 400, keyFrameInterval: 30, sound: .aac(tracks: 2))
            case .pcm: try await SyntheticMovie.make(in: directory, frames: 400, sound: .pcm)
            case .shortSound: try await SyntheticMovie.make(in: directory, frames: 400, sound: .aac(tracks: 1), soundExtra: -7)
            case .lateSound:
                try await SyntheticMovie.delayingAudio(
                    of: try await SyntheticMovie.make(in: directory, frames: 400, sound: .aac(tracks: 1)), by: 7, in: directory)
            case .largeSegment: try await fixed(FixedMovie(frames: 400, keyFrameInterval: 1_000, frameSize: 120_000, audioPackets: 640), in: directory)
            }
        }

        private func fixed(_ movie: FixedMovie, in directory: URL) async throws -> URL {
            let url = directory.appendingPathComponent("fixed.mov")
            try await movie.write(to: url)
            return url
        }
    }

    @Test("the file holds the bytes the other method returns", arguments: Input.allCases)
    func sameBytes(_ input: Input) async throws {
        try await withDirectory { directory in
            let movie = try await input.movie(in: directory)
            let service = try Self.service(), file = directory.appendingPathComponent("package.tdf")
            let data = try await service.protectVideo(videoURL: movie, policyJSON: Self.policy())
            try await service.protectVideo(videoURL: movie, to: file, policyJSON: Self.policy())
            #expect(try Data(contentsOf: file) == data)
            #expect(try Self.names(in: directory).subtracting(["package.tdf"]).allSatisfy { !$0.hasSuffix(".tdf") })

            let names = try Self.entries(data).map(\.name)
            let segments = names.count { $0.hasPrefix("video-segment") }
            #expect(names.count { $0.hasPrefix("audio-segment") } == ([.short, .keyFrames].contains(input) ? 0 : segments))
            switch input {
            case .keyFrames, .aac: #expect(segments > 2)
            case .short, .oneGroup, .longSound, .largeSegment: #expect(segments == 1)
            default: break
            }
        }
    }

    @Test("a package with assertions, a device signature and a named key is the same bytes, and signed once each time")
    func sameBytesWithOptions() async throws {
        try await withDirectory { directory in
            let movie = try await SyntheticMovie.make(in: directory, sound: .aac(tracks: 1))
            let service = try Self.service(), file = directory.appendingPathComponent("package.tdf")
            let assertion = TDFAssertion(
                id: "statement", type: "other", scope: "payload", appliesToState: "unencrypted",
                statement: .init(format: .init(rawValue: "string"), schema: nil, value: .string("value")), binding: nil)
            let policyDigests = Mutex<[Data]>([])
            let sign: @Sendable (Data) async throws -> FairPlayKeyEnvelope.DeviceSignature = { digest in
                policyDigests.withLock { $0.append(digest) }
                return .init(keyId: Data(repeating: 1, count: 32).base64EncodedString(), assertion: Data(repeating: 2, count: 200))
            }
            let data = try await service.protectVideo(
                videoURL: movie, policyJSON: Self.policy(), kasKeyID: "key", assertions: [assertion], deviceSignature: sign)
            try await service.protectVideo(
                videoURL: movie, to: file, policyJSON: Self.policy(), kasKeyID: "key", assertions: [assertion],
                deviceSignature: sign)
            #expect(try Data(contentsOf: file) == data)
            let digests = policyDigests.withLock { $0 }
            #expect(digests.count == 2 && digests.first == digests.last)
        }
    }

    /// RSA-OAEP draws its own random bytes, so the wrapped keys differ from package to package, whoever writes them.
    @Test("a legacy package is the same but for its wrapped keys")
    func sameLegacyPackage() async throws {
        try await withDirectory { directory in
            let movie = try await SyntheticMovie.make(in: directory, frames: 400, keyFrameInterval: 30, sound: .aac(tracks: 1))
            let service = try Self.service(publicKeyPEM: try TestKASKeyPair().spkiPublicKeyPEM)
            let file = directory.appendingPathComponent("package.tdf")
            let data = try await service.protectVideo(videoURL: movie, policyJSON: Self.policy(), profile: .legacyV2)
            try await service.protectVideo(videoURL: movie, to: file, policyJSON: Self.policy(), profile: .legacyV2)

            func manifest(_ data: Data) throws -> (rest: NSDictionary, wrappedKeys: [String]) {
                var root = try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
                var information = try #require(root["encryptionInformation"] as? [String: Any])
                var access = try #require(information["keyAccess"] as? [[String: Any]])
                let keys = try access.indices.map { try #require(access[$0].removeValue(forKey: "wrappedKey") as? String) }
                information["keyAccess"] = access
                root["encryptionInformation"] = information
                return (root as NSDictionary, keys)
            }
            let returned = try Self.entries(data), written = try Self.entries(Data(contentsOf: file))
            #expect(returned.map(\.name) == written.map(\.name))
            #expect(returned.dropFirst().map(\.data) == written.dropFirst().map(\.data))
            let one = try manifest(try #require(returned.first).data), other = try manifest(try #require(written.first).data)
            #expect(one.rest == other.rest)
            #expect(one.wrappedKeys.count == 2 && other.wrappedKeys.count == 2)
        }
    }

    /// Movies of fixed bytes, and the SHA-256 of the archives the packager made of them when it still held the video in
    /// memory. None has sound that is mixed: the system's encoder writes that, and need not write the same everywhere.
    enum Vector: CaseIterable, CustomTestStringConvertible {
        case inOrder
        /// Samples with composition offsets of none, one and two frames.
        case reordered
        /// Segments of 17, 17 and 34 MB, more than is held in memory. The first closes when the second has been read.
        case largeSegments

        var testDescription: String { "\(self)" }

        var movie: FixedMovie {
            switch self {
            case .inOrder: FixedMovie(frames: 700, keyFrameInterval: 50, audioPackets: 1_100)
            case .reordered: FixedMovie(frames: 700, keyFrameInterval: 45, reordersFrames: true, audioPackets: 1_110)
            case .largeSegments: FixedMovie(frames: 600, keyFrameInterval: 150, frameSize: 130_000, audioPackets: 950)
            }
        }

        var hash: String {
            switch self {
            case .inOrder: "386ba6a26552a8e6006e5eed781b6158f3199edb1ca7b43f0718340cb7ca3136"
            case .reordered: "be79bd5588435d89cd95f1e279c363093fa9881d34ec8f0ab77c682e5b8a91b6"
            case .largeSegments: "b71b272aa4fd4abcea9cde2a4b18a653a06faaa6872fd6f3155f6e26a0bb1059"
            }
        }
    }

    @Test("a package of fixed bytes never changes", arguments: Vector.allCases)
    func vector(_ vector: Vector) async throws {
        try await withDirectory { directory in
            let movie = directory.appendingPathComponent("fixed.mov"), file = directory.appendingPathComponent("package.tdf")
            try await vector.movie.write(to: movie)
            try await Self.service().protectVideo(videoURL: movie, to: file, policyJSON: Self.policy(),
                                                  kasKeyID: "82b4ef12d6182e3cfacd83c2a0203f69")
            let hash = SHA256.hash(data: try Data(contentsOf: file)).map { String(format: "%02x", $0) }.joined()
            #expect(hash == vector.hash)
        }
    }

    // MARK: - The expected video

    @Test("the digest of the packaged video passes, and another is refused before anything is signed or archived")
    func expectedVideoDigest() async throws {
        try await withDirectory { directory in
            let movie = try await SyntheticMovie.make(in: directory, frames: 60, sound: .aac(tracks: 1))
            let other = try await SyntheticMovie.make(in: directory, frames: 61, sound: .aac(tracks: 1))
            let service = try Self.service(), uuid = UUID().uuidString.lowercased(), policy = Self.policy(uuid)
            let file = directory.appendingPathComponent("package.tdf")
            try Self.before.write(to: file)
            let names = try Self.names(in: directory)

            let otherDigest = try await Self.digest(of: other), fractions = Fractions()
            await #expect(throws: RecordingVideoDigest.Error.mismatch) {
                try await service.protectVideo(
                    videoURL: movie, to: file, policyJSON: policy, expectedVideoDigest: otherDigest,
                    deviceSignature: { _ in
                        Issue.record("signed")
                        throw CancellationError()
                    }, progress: { fractions.add($0) })
            }
            #expect(try Data(contentsOf: file) == Self.before)
            #expect(try Self.names(in: directory) == names)
            #expect(!Self.hasWorkingFiles(of: uuid))
            // Refused with the video read, and nothing after it begun.
            #expect(try #require(fractions.all.last) <= PackagingProgress.Step.video.range.upperBound)

            let digest = try await Self.digest(of: movie)
            try await service.protectVideo(videoURL: movie, to: file, policyJSON: policy, expectedVideoDigest: digest)
            let data = try await service.protectVideo(videoURL: movie, policyJSON: policy, expectedVideoDigest: digest)
            #expect(try Data(contentsOf: file) == data)
        }
    }

    private static func digest(of movie: URL) async throws -> Data {
        let asset = AVURLAsset(url: movie)
        var digest = try await RecordingVideoDigest(asset: asset)
        let reader = try AVAssetReader(asset: asset)
        let output = AVAssetReaderTrackOutput(track: digest.track, outputSettings: nil)
        reader.add(output)
        #expect(reader.startReading())
        while let buffer = output.copyNextSampleBuffer() { _ = try digest.update(with: buffer) }
        #expect(reader.status == .completed)
        return digest.finalize()
    }

    // MARK: - Failures

    /// The task is cancelled at a fraction of the work: in the video, the sound, the hashes and the archive.
    @Test("a cancelled packager leaves the destination as it was, and no other file",
          arguments: [0.005, 0.2, 0.36, 0.46, 0.56, 0.9], [false, true])
    func cancelled(at fraction: Double, replacing: Bool) async throws {
        try await withDirectory { directory in
            let movie = directory.appendingPathComponent("fixed.mov"), file = directory.appendingPathComponent("package.tdf")
            try await FixedMovie(frames: 700, keyFrameInterval: 50, frameSize: 20_000, audioPackets: 1_100).write(to: movie)
            if replacing { try Self.before.write(to: file) }
            let names = try Self.names(in: directory), uuid = UUID().uuidString.lowercased()
            let service = try Self.service(), fractions = Fractions()
            let task = Task {
                try await service.protectVideo(videoURL: movie, to: file, policyJSON: Self.policy(uuid), progress: {
                    fractions.add($0)
                    if $0 >= fraction { withUnsafeCurrentTask { $0?.cancel() } }
                })
            }
            await #expect(throws: CancellationError.self) { try await task.value }
            #expect(try Self.names(in: directory) == names)
            if replacing { #expect(try Data(contentsOf: file) == Self.before) }
            #expect(!Self.hasWorkingFiles(of: uuid))
            // It stopped where it was cancelled, not at the end.
            let last = try #require(fractions.all.last)
            #expect(last >= fraction && last < fraction + 0.1)
        }
    }

    @Test("a destination that cannot be written is refused before any work")
    func impossibleDestinations() async throws {
        try await withDirectory { directory in
            let movie = directory.appendingPathComponent("missing.mov")  // reading it would fail
            let service = try Self.service()
            func refusal(_ destination: URL) async throws -> CocoaError.Code? {
                let error = await #expect(throws: CocoaError.self) {
                    try await service.protectVideo(videoURL: movie, to: destination, policyJSON: Self.policy(),
                                                   progress: { _ in Issue.record("worked") })
                }
                return error?.code
            }
            #expect(try await refusal(directory.appendingPathComponent("none/package.tdf")) == .fileNoSuchFile)
            #expect(try await refusal(directory) == .fileWriteFileExists)
            #expect(try await refusal(try #require(URL(string: "https://example.com/package.tdf"))) == .fileWriteUnsupportedScheme)

            let locked = directory.appendingPathComponent("locked")
            try FileManager.default.createDirectory(at: locked, withIntermediateDirectories: true,
                                                    attributes: [.posixPermissions: 0o555])
            #expect(try await refusal(locked.appendingPathComponent("package.tdf")) == .fileWriteNoPermission)
            #expect(try Self.names(in: directory) == ["locked"])
            #expect(try Self.names(in: locked).isEmpty)
        }
    }

    @Test("a destination that becomes impossible while the archive is written is an error, and nothing is left")
    func destinationLost() async throws {
        try await withDirectory { directory in
            let movie = try await SyntheticMovie.make(in: directory, frames: 60)
            let folder = directory.appendingPathComponent("folder"), uuid = UUID().uuidString.lowercased()
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
            let service = try Self.service(), fractions = Fractions()
            let error = await #expect(throws: CocoaError.self) {
                try await service.protectVideo(videoURL: movie, to: folder.appendingPathComponent("package.tdf"),
                                               policyJSON: Self.policy(uuid), progress: {
                    fractions.add($0)
                    if $0 > 0.9 { try? FileManager.default.removeItem(at: folder) }
                })
            }
            #expect(error?.code == .fileNoSuchFile)
            #expect(!FileManager.default.fileExists(atPath: folder.path))
            #expect(!Self.hasWorkingFiles(of: uuid))
            #expect(!fractions.all.contains(1))
        }
    }

    private struct WriteFailed: Error {}

    @Test("a file is moved to its destination whole, and a partial one is deleted")
    func archiveDestination() async throws {
        try await withDirectory { directory in
            let url = directory.appendingPathComponent("package.tdf"), partial = Mutex("")
            /// Writes some bytes, and notes where they are.
            func write(_ file: FileHandle) throws {
                var path = [CChar](repeating: 0, count: Int(MAXPATHLEN))
                #expect(fcntl(file.fileDescriptor, F_GETPATH, &path) == 0)
                partial.withLock { $0 = String(decoding: path.prefix { $0 != 0 }.map(UInt8.init(bitPattern:)), as: UTF8.self) }
                try file.write(contentsOf: Data("some bytes".utf8))
                #expect(FileManager.default.fileExists(atPath: partial.withLock { $0 }))
            }
            for existing in [nil, Self.before] {
                try existing?.write(to: url)
                #expect(throws: WriteFailed.self) {
                    try ArchiveDestination.write(to: url) { file in
                        try write(file)
                        throw WriteFailed()
                    }
                }
                #expect(!FileManager.default.fileExists(atPath: partial.withLock { $0 }))
                #expect(try Self.names(in: directory) == (existing == nil ? [] : ["package.tdf"]))
                #expect((try? Data(contentsOf: url)) == existing)
            }
            try ArchiveDestination.write(to: url) { file in
                try write(file)
                #expect(try Data(contentsOf: url) == Self.before)
            }
            #expect(try Data(contentsOf: url) == Data("some bytes".utf8))
            #expect(!FileManager.default.fileExists(atPath: partial.withLock { $0 }))
        }
    }

    // MARK: - Progress

    @Test("progress rises to 1, which comes once and with the archive in place", arguments: [Input.short, .aac, .twoTracks])
    func progress(_ input: Input) async throws {
        try await withDirectory { directory in
            let movie = try await input.movie(in: directory), file = directory.appendingPathComponent("package.tdf")
            let fractions = Fractions()
            try await Self.service().protectVideo(videoURL: movie, to: file, policyJSON: Self.policy(), progress: { fraction in
                fractions.add(fraction)
                #expect(!Thread.isMainThread)
                #expect(FileManager.default.fileExists(atPath: file.path) == (fraction == 1))
            })
            let all = fractions.all
            #expect(all.last == 1 && all.count > 3 && all.count <= 201)
            #expect(try #require(all.first) > 0)
            #expect(zip(all, all.dropFirst()).allSatisfy { $0 < $1 })
        }
    }

    // MARK: - Memory

    /// In a process of its own: the footprint is the whole process's, and other tests run beside this one.
    @Test("memory does not grow with the video", arguments: [30, 100_000])
    func memory(keyFrameInterval: Int) async throws {
        try await withDirectory { directory in
            let path = directory.path
            await #expect(processExitsWith: .success) { [path = path as String, keyFrameInterval = keyFrameInterval as Int] in
                let directory = URL(fileURLWithPath: path), movie = directory.appendingPathComponent("fixed.mov")
                let file = directory.appendingPathComponent("package.tdf")
                // Five minutes of 6.4 Mbit/s: 50 segments, or one with every sample.
                try await FixedMovie(frames: 9_000, keyFrameInterval: keyFrameInterval, frameSize: 30_000,
                                     audioPackets: 14_070).write(to: movie)
                let before = Footprint.now, peak = Mutex(before)
                try await FMP4ProtectToFileTests.service().protectVideo(
                    videoURL: movie, to: file, policyJSON: FMP4ProtectToFileTests.policy(),
                    progress: { _ in peak.withLock { $0 = max($0, Footprint.now) } })
                let size = try #require(FileManager.default.attributesOfItem(atPath: file.path)[.size] as? Int)
                let growth = max(peak.withLock { $0 }, Footprint.now) - before
                #expect(size > 230_000_000)
                #expect(growth < 100_000_000, "an archive of \(size) bytes")
            }
        }
    }

    /// The memory the system counts against the process.
    private enum Footprint {
        static var now: Int {
            var info = task_vm_info_data_t()
            var count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<natural_t>.size)
            let status = withUnsafeMutablePointer(to: &info) { info in
                info.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                    task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count)
                }
            }
            precondition(status == KERN_SUCCESS)
            return Int(info.phys_footprint)
        }
    }

    // MARK: - Segments

    @Test("a spool gives back what it was given, in order, whether in memory or in its file")
    func spool() async throws {
        try await withDirectory { directory in
            var random = SystemRandomNumberGenerator()
            for limit in [0, 1, 64, 1_000, 100_000] {
                let spool = SampleSpool(url: directory.appendingPathComponent("spool"), memoryLimit: limit)
                var expected = Data(), next: UInt8 = 0
                for _ in 0 ..< 300 {
                    if Bool.random(using: &random) {
                        let bytes = Data((0 ..< Int.random(in: 0 ... 200, using: &random)).map { _ in
                            next &+= 1
                            return next
                        })
                        try spool.append(bytes)
                        expected += bytes
                    } else {
                        let count = Int.random(in: 0 ... expected.count, using: &random)
                        var taken = Data()
                        try spool.takeFirst(count) { taken += $0 }
                        #expect(taken == expected.prefix(count))
                        expected = Data(expected.dropFirst(count))
                    }
                }
                var rest = Data()
                try spool.takeFirst(expected.count) { rest += $0 }
                #expect(rest == expected)
            }
        }
    }

    @Test("reading a file stops at the next piece once the task is cancelled")
    func cancelledReading() async throws {
        try await withDirectory { directory in
            let url = directory.appendingPathComponent("large"), pieces = Mutex(0)
            try Data(count: 3 * FileHandle.pieceSize).write(to: url)
            let task = Task {
                try FileHandle(forReadingFrom: url).forEachPiece { _ in
                    pieces.withLock { $0 += 1 }
                    withUnsafeCurrentTask { $0?.cancel() }
                }
            }
            await #expect(throws: CancellationError.self) { try await task.value }
            #expect(pieces.withLock { $0 } == 1)
        }
    }

    @Test("segments written as samples come are those made from samples in memory")
    func segmentFiles() async throws {
        try await withDirectory { directory in
            func writer() -> FMP4Writer {
                FMP4Writer(tracks: [.h264Video(trackID: 1, width: 320, height: 180, timescale: 600,
                                               sps: [H264TestStream.sps], pps: [H264TestStream.pps])],
                           encryption: .init(keyID: Data(count: 16), constantIV: Data(count: 16)))
            }
            let samples = (0 ..< 40).map { index in
                FMP4Writer.Sample(data: Data(repeating: UInt8(index), count: 100 + index), duration: 20 + UInt32(index % 3),
                                  isSync: index % 10 == 0, compositionTimeOffset: Int32(index % 4) * 20,
                                  subsamples: [SubsampleEntry(bytesOfClearData: 20, bytesOfProtectedData: UInt32(80 + index))])
            }
            var files = SegmentFiles(.video, writer: writer(), in: directory)
            // Ten samples close with five more waiting, then those five with the next five, then the rest.
            for (index, sample) in samples.enumerated() {
                if index == 15 || index == 20 { try files.closeSegment(of: 10) }
                try files.append(sample.data, duration: sample.duration, isSync: sample.isSync,
                                 compositionTimeOffset: sample.compositionTimeOffset, subsamples: sample.subsamples)
            }
            try files.closeSegment()

            let inMemory = writer()
            var decodeTime: UInt64 = 0
            for (index, range) in [0 ..< 10, 10 ..< 20, 20 ..< 40].enumerated() {
                let segment = inMemory.generateMediaSegment(fragments: [
                    .init(trackID: 1, samples: Array(samples[range]), baseDecodeTime: decodeTime),
                ])
                let duration = samples[range].reduce(UInt64(0)) { $0 + UInt64($1.duration) }
                #expect(try Data(contentsOf: directory.appendingPathComponent("video-segment\(index).m4s")) == segment)
                #expect(files.sizes[index] == segment.count && files.durations[index] == duration)
                decodeTime += duration
            }
            #expect(files.sizes.count == 3)
        }
    }
}
