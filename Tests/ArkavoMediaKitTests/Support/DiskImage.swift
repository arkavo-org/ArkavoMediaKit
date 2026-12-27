#if os(macOS)
import Foundation
import Testing

/// A small volume of its own, on a disk image: another volume than the temporary directory's, and one that can be
/// filled.
struct DiskImage {
    private struct Failure: Error, CustomStringConvertible { let description: String }

    /// Where the volume is mounted.
    let volume: URL

    /// Calls `body` with a volume of `megabytes`, mounted in `directory`, then detaches the image and deletes it, also
    /// when `body` throws. Where no image can be made or mounted, as in a sandbox, the test ends as skipped.
    static func with(megabytes: Int, in directory: URL, _ body: (DiskImage) async throws -> Void) async throws {
        let image = directory.appendingPathComponent("volume.asif")
        let volume = directory.appendingPathComponent("volume", isDirectory: true)
        try FileManager.default.createDirectory(at: volume, withIntermediateDirectories: true)
        defer {
            detach(image)
            try? FileManager.default.removeItem(at: image)
        }
        do {
            try run("/usr/sbin/diskutil", "image", "create", "blank", "--size", "\(megabytes)m", "--volumeName",
                    "ArkavoMediaKitTests", "--fs", "APFS", image.path)
            try run("/usr/sbin/diskutil", "image", "attach", "--nobrowse", "--mountPoint", volume.path, image.path)
        } catch {
            try Test.cancel("No disk image can be made here: \(error)")
        }
        try await body(DiskImage(volume: volume))
    }

    /// The names of what is on the volume, but for the file system's own, and of what is where the system puts files that
    /// are to replace others there.
    func names() throws -> Set<String> {
        let own = try FileManager.default.url(for: .itemReplacementDirectory, in: .userDomainMask,
                                              appropriateFor: volume.appendingPathComponent("file"), create: true)
        try FileManager.default.removeItem(at: own)
        let replacements = try FileManager.default.contentsOfDirectory(atPath: own.deletingLastPathComponent().path)
        let names = try FileManager.default.contentsOfDirectory(atPath: volume.path)
        return Set(names.filter { ![".TemporaryItems", ".fseventsd", ".Spotlight-V100", ".Trashes"].contains($0) } + replacements)
    }

    /// Detaches `image` if it is attached, mounted or not, and whatever has a file open there.
    private static func detach(_ image: URL) {
        guard FileManager.default.fileExists(atPath: image.path) else { return }
        var failure: any Error = Failure(description: "")
        for _ in 0 ..< 10 {
            do {
                guard let device = try device(of: image) else { return }
                try run("/usr/bin/hdiutil", "detach", device, "-force")
            } catch {
                failure = error
                Thread.sleep(forTimeInterval: 0.5)  // not a task's sleep: the task may be cancelled
            }
        }
        Issue.record(failure, "\(image.path) may still be attached")
    }

    /// The device `image` is attached as; nil when it is not.
    private static func device(of image: URL) throws -> String? {
        let plist = try PropertyListSerialization.propertyList(from: run("/usr/bin/hdiutil", "info", "-plist"), format: nil)
        let images = (plist as? [String: Any])?["images"] as? [[String: Any]] ?? []
        let attached = images.first {
            ($0["image-path"] as? String).map { URL(fileURLWithPath: $0).resolvingSymlinksInPath() }
                == image.resolvingSymlinksInPath()
        }
        // The whole disk comes first.
        return (attached?["system-entities"] as? [[String: Any]])?.lazy.compactMap { $0["dev-entry"] as? String }.first
    }

    /// Runs a program, and returns what it wrote.
    @discardableResult
    private static func run(_ program: String, _ arguments: String...) throws -> Data {
        let process = Process(), output = Pipe(), errors = Pipe()
        process.executableURL = URL(fileURLWithPath: program)
        process.arguments = arguments
        process.standardOutput = output
        process.standardError = errors
        try process.run()
        // Neither program writes enough of an error to fill the pipe.
        let written = output.fileHandleForReading.readDataToEndOfFile()
        let message = String(decoding: errors.fileHandleForReading.readDataToEndOfFile() + written, as: UTF8.self)
        process.waitUntilExit()
        guard process.terminationStatus == 0 else {
            throw Failure(description: "\(program) \(arguments.joined(separator: " ")): \(message)")
        }
        return written
    }
}
#endif
