import Foundation

/// Writes one component's media segments to files as its samples come. Of the open segment it holds no more bytes than
/// `SampleSpool` does, and what its `moof` says of each sample: with the `moof` made from it, about 0.6 KB a video
/// sample. Of the segments before it, it holds their sizes and durations.
struct SegmentFiles {
    private let component: FairPlayComponent
    private let writer: FMP4Writer
    private let directory: URL
    private let spool: SampleSpool
    /// The open segment's samples.
    private var samples: [FMP4Writer.SampleDescription] = []
    /// The open segment's `tfdt`: each segment starts where the one before it ends.
    private var decodeTime: UInt64
    /// Each closed segment's size in bytes, and its duration in the track's timescale.
    private(set) var sizes: [Int] = [], durations: [UInt64] = []

    /// - Parameters:
    ///   - writer: Writes the component's one track, track 1.
    ///   - directory: Where the segments go, each as the archive entry of its name.
    ///   - decodeTime: The first segment's decode time.
    init(_ component: FairPlayComponent, writer: FMP4Writer, in directory: URL, decodeTime: UInt64 = 0) {
        self.component = component
        self.writer = writer
        self.directory = directory
        self.decodeTime = decodeTime
        spool = SampleSpool(url: directory.appendingPathComponent("\(component.rawValue).spool"))
    }

    /// Adds a sample, encrypted, to the open segment.
    mutating func append(_ bytes: Data, duration: UInt32, isSync: Bool, compositionTimeOffset: Int32 = 0,
                         subsamples: [SubsampleEntry]? = nil) throws {
        try spool.append(bytes)
        samples.append(FMP4Writer.SampleDescription(
            size: bytes.count, duration: duration, isSync: isSync, compositionTimeOffset: compositionTimeOffset,
            subsamples: subsamples))
    }

    /// Writes the open segment: its first `count` samples, or all of them. The rest open the next one.
    mutating func closeSegment(of count: Int? = nil) throws {
        let closing = Array(samples.prefix(count ?? samples.count))
        let header = writer.mediaSegmentHeader(fragments: [
            FMP4Writer.FragmentDescription(trackID: 1, samples: closing, baseDecodeTime: decodeTime),
        ])
        let bytes = closing.reduce(0) { $0 + $1.size }
        let name = FairPlayPackage.segmentName(component, index: sizes.count)
        let file = try FileHandle.creatingFile(at: directory.appendingPathComponent(name))
        defer { try? file.close() }
        try file.write(contentsOf: header)
        try spool.takeFirst(bytes) { try file.write(contentsOf: $0) }
        try file.close()

        let duration = closing.reduce(UInt64(0)) { $0 + UInt64($1.duration) }
        samples.removeFirst(closing.count)
        sizes.append(header.count + bytes)
        durations.append(duration)
        decodeTime += duration
    }
}

/// Bytes waiting for their segment to close, first in, first out: in memory up to a limit, and past it in a file. A
/// segment closes only at a sync sample, so one of a video with few of them can be as long as the video.
///
/// The memory is one buffer for the spool's life. A `Data` that grows with every segment would leave each size it had in
/// the allocator's cache, which counts towards the process's footprint: hundreds of megabytes for a long video.
final class SampleSpool {
    /// A six-second segment of 20 Mbit/s, so that most recordings' samples are written once.
    static let defaultMemoryLimit = 16 << 20

    private let url: URL
    private let memory: UnsafeMutableRawBufferPointer
    /// How many bytes are in `memory`. They come after those in the file.
    private var memoryCount = 0
    private var file: FileHandle?
    private var fileCount = 0

    init(url: URL, memoryLimit: Int = SampleSpool.defaultMemoryLimit) {
        self.url = url
        memory = .allocate(byteCount: memoryLimit, alignment: MemoryLayout<Int>.alignment)
    }

    deinit {
        memory.deallocate()
        try? file?.close()
    }

    func append(_ bytes: Data) throws {
        if bytes.count > memory.count - memoryCount {
            try withMemory(0 ..< memoryCount, writeToFile)
            memoryCount = 0
            guard bytes.count <= memory.count else { return try writeToFile(bytes) }
        }
        bytes.withUnsafeBytes { UnsafeMutableRawBufferPointer(rebasing: memory[memoryCount...]).copyMemory(from: $0) }
        memoryCount += bytes.count
    }

    /// Takes out the first `count` bytes, which must be there, handing them to `body` in pieces, each good only until
    /// `body` returns.
    func takeFirst(_ count: Int, _ body: (Data) throws -> Void) throws {
        let fromFile = min(count, fileCount), fromMemory = count - fromFile
        if let file, fileCount > 0 {
            try file.seek(toOffset: 0)
            try file.forEachPiece(ofNext: fromFile, body)
            // What stays, at most what came after the last sync sample, moves to the front of the file.
            var kept = 0
            while fromFile + kept < fileCount {
                kept += try autoreleasepool {
                    try file.seek(toOffset: UInt64(fromFile + kept))
                    let piece = try file.read(upToCount: FileHandle.pieceSize) ?? Data()
                    guard !piece.isEmpty else { throw CocoaError(.fileReadCorruptFile) }
                    try file.seek(toOffset: UInt64(kept))
                    try file.write(contentsOf: piece)
                    return piece.count
                }
            }
            try file.truncate(atOffset: UInt64(kept))
            fileCount = kept
        }
        guard fromMemory > 0 else { return }
        try withMemory(0 ..< fromMemory, body)
        memory.copyMemory(from: UnsafeRawBufferPointer(rebasing: memory[fromMemory ..< memoryCount]))
        memoryCount -= fromMemory
    }

    private func withMemory(_ range: Range<Int>, _ body: (Data) throws -> Void) throws {
        guard !range.isEmpty, let start = memory.baseAddress else { return }
        try body(Data(bytesNoCopy: start + range.lowerBound, count: range.count, deallocator: .none))
    }

    private func writeToFile(_ bytes: Data) throws {
        let file = try file ?? FileHandle.creatingFile(at: url)
        self.file = file
        try file.seek(toOffset: UInt64(fileCount))
        try file.write(contentsOf: bytes)
        fileCount += bytes.count
    }
}

extension FileHandle {
    /// The most `forEachPiece` reads at once.
    static let pieceSize = 1 << 20

    /// An empty file at `url`, in place of any file there, open for reading and writing.
    static func creatingFile(at url: URL) throws -> FileHandle {
        try Data().write(to: url)
        return try FileHandle(forUpdating: url)
    }

    /// Reads the next `count` bytes, or to the file's end, in pieces, each freed before the next is read.
    /// - Throws: `CocoaError.fileReadCorruptFile` when the file ends before `count` bytes, and `CancellationError` before
    ///   the next piece once the task is cancelled.
    func forEachPiece(ofNext count: Int? = nil, _ body: (Data) throws -> Void) throws {
        var remaining = count ?? .max
        while remaining > 0 {
            try Task.checkCancellation()
            let size = try autoreleasepool {
                guard let piece = try read(upToCount: min(Self.pieceSize, remaining)), !piece.isEmpty else { return 0 }
                try body(piece)
                return piece.count
            }
            guard size > 0 else {
                if count != nil { throw CocoaError(.fileReadCorruptFile) }
                return
            }
            remaining -= size
        }
    }
}
