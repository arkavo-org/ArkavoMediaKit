#if os(macOS)
import Foundation

/// A small volume of its own, on a disk image: another volume than the temporary directory's, and one that can be
/// filled.
struct DiskImage {
    struct Failure: Error, CustomStringConvertible { let description: String }

    /// Where the volume is mounted.
    let volume: URL

    /// Calls `body` with a volume of `megabytes`, mounted in `directory`, and ejects it.
    static func with(megabytes: Int, in directory: URL, _ body: (DiskImage) async throws -> Void) async throws {
        let image = directory.appendingPathComponent("volume.asif")
        let volume = directory.appendingPathComponent("volume", isDirectory: true)
        try diskutil("image", "create", "blank", "--size", "\(megabytes)m", "--volumeName", "ArkavoMediaKitTests",
                     "--fs", "APFS", image.path)
        defer { try? FileManager.default.removeItem(at: image) }
        try FileManager.default.createDirectory(at: volume, withIntermediateDirectories: true)
        try diskutil("image", "attach", "--nobrowse", "--mountPoint", volume.path, image.path)
        defer { try? diskutil("eject", volume.path) }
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

    private static func diskutil(_ arguments: String...) throws {
        let process = Process(), output = Pipe()
        process.executableURL = URL(fileURLWithPath: "/usr/sbin/diskutil")
        process.arguments = arguments
        process.standardOutput = output
        process.standardError = output
        try process.run()
        let message = String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        process.waitUntilExit()
        guard process.terminationStatus == 0 else {
            throw Failure(description: "diskutil \(arguments.joined(separator: " ")): \(message)")
        }
    }
}
#endif
