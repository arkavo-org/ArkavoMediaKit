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
    /// - Parameter directory: In one of `directoryName`, by which an image is found that a killed process left.
    static func with(megabytes: Int, in directory: URL, _ body: (DiskImage) async throws -> Void) async throws {
        removeAbandoned()
        let image = directory.appendingPathComponent("volume.asif")
        let volume = directory.appendingPathComponent("volume", isDirectory: true)
        try FileManager.default.createDirectory(at: volume, withIntermediateDirectories: true)
        defer {
            do { try detach(image) } catch { Issue.record(error, "\(image.path) may still be attached") }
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

    // MARK: - What a killed process leaves

    private static let directoryPrefix = "to-file-"

    /// A name for a test's directory in the temporary directory. It has the process's ID, so that one a killed process
    /// left can be told from one in use.
    static func directoryName() -> String { "\(directoryPrefix)\(getpid())-\(UUID().uuidString)" }

    /// Detaches the images in directories of `directoryName` whose process is gone, and deletes those directories.
    private static func removeAbandoned() {
        guard let images = try? attached().keys else { return }
        let temporary = FileManager.default.temporaryDirectory.resolvingSymlinksInPath()
        for image in images where image.path.hasPrefix(temporary.path + "/") {
            let name = image.pathComponents[temporary.pathComponents.count]
            let parts = name.dropFirst(directoryPrefix.count).split(separator: "-", maxSplits: 1)
            guard name.hasPrefix(directoryPrefix), parts.count == 2, UUID(uuidString: String(parts[1])) != nil,
                  let process = pid_t(parts[0]), process > 0, kill(process, 0) == -1, errno == ESRCH,
                  (try? detach(image)) != nil else { continue }
            try? FileManager.default.removeItem(at: temporary.appendingPathComponent(name))
        }
    }

    static func isAttached(_ image: URL) throws -> Bool { try attached()[image.resolvingSymlinksInPath()] != nil }

    /// Detaches `image` if it is attached, mounted or not, and whatever has a file open there.
    private static func detach(_ image: URL) throws {
        var failure = Failure(description: "it stayed attached")
        for _ in 0 ..< 10 {
            do {
                guard let place = try attached()[image.resolvingSymlinksInPath()] else { return }
                try run("/usr/sbin/diskutil", "eject", "force", place)
            } catch let error as Failure {
                failure = error
                Thread.sleep(forTimeInterval: 0.5)  // not a task's sleep: the task may be cancelled
            }
        }
        throw failure
    }

    /// The attached images, each with where its volume is mounted, or its device when it is not. The device alone would
    /// not do: another image may have it by the time this one is ejected.
    private static func attached() throws -> [URL: String] {
        let plist = try PropertyListSerialization.propertyList(from: run("/usr/bin/hdiutil", "info", "-plist"), format: nil)
        let images = (plist as? [String: Any])?["images"] as? [[String: Any]] ?? []
        var places: [URL: String] = [:]
        for image in images {
            guard let path = image["image-path"] as? String,
                  let entities = image["system-entities"] as? [[String: Any]] else { continue }
            func first(_ key: String) -> String? { entities.lazy.compactMap { $0[key] as? String }.first }
            places[URL(fileURLWithPath: path).resolvingSymlinksInPath()] = first("mount-point") ?? first("dev-entry")
        }
        return places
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
