import Foundation

/// Where an archive goes: puts a file at a URL whole or not at all.
struct ArchiveDestination {
    /// The destination, its directory without symbolic links. The system chooses where the new file is written by this
    /// URL's volume, and for a linked directory it would take the link's volume, from which a file cannot be moved here.
    private let url: URL

    /// Refuses a destination that can be seen to be impossible, so that a caller does not wait for a package, or have a
    /// device sign one, that cannot be put there. What this accepts may still fail in `write`.
    init(_ url: URL) throws {
        guard url.isFileURL else { throw CocoaError(.fileWriteUnsupportedScheme, userInfo: [NSURLErrorKey: url]) }
        let directory = url.deletingLastPathComponent().resolvingSymlinksInPath()
        self.url = directory.appendingPathComponent(url.lastPathComponent)
        var isDirectory: ObjCBool = false
        if FileManager.default.fileExists(atPath: self.url.path, isDirectory: &isDirectory), isDirectory.boolValue {
            throw Self.error(EISDIR, at: url)
        }
        // EPERM is not an answer: a sandbox gives it for the directory of a file that a person chose, which can be
        // written.
        if access(directory.path, W_OK | X_OK) != 0, errno != EPERM { throw Self.error(errno, at: directory) }
        try withReplacementDirectory { replacement in
            if Self.areOnDifferentVolumes(replacement, directory) { throw Self.error(EXDEV, at: url) }
        }
    }

    /// Calls `body` to write a file on the destination's volume, then moves it there in one step, in place of any file
    /// there. When anything fails, or the task is cancelled, what was there still is, and the new file is gone.
    func write(_ body: (FileHandle) throws -> Void) throws {
        try withReplacementDirectory { directory in
            let partial = directory.appendingPathComponent(url.lastPathComponent)
            let file = try FileHandle.creatingFile(at: partial)
            defer { try? file.close() }
            try body(file)
            // A write that the system could only fail later fails here, not after the move.
            try file.synchronize()
            try file.close()
            try Task.checkCancellation()
            // Replaces a file, and never a directory.
            guard rename(partial.path, url.path) == 0 else { throw Self.error(errno, at: url) }
        }
    }

    /// Calls `body` with a new directory on the destination's volume, for a file that is to replace it, and deletes the
    /// directory.
    private func withReplacementDirectory(_ body: (URL) throws -> Void) throws {
        let directory = try FileManager.default.url(for: .itemReplacementDirectory, in: .userDomainMask,
                                                    appropriateFor: url, create: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        try body(directory)
    }

    /// Whether two directories are on different volumes; false when the system does not say. Not by `stat`, for which an
    /// app has to declare a reason in its privacy manifest.
    static func areOnDifferentVolumes(_ one: URL, _ other: URL) -> Bool {
        func volume(of directory: URL) -> (any NSObjectProtocol)? {
            (try? directory.resourceValues(forKeys: [.volumeIdentifierKey]))?.volumeIdentifier
        }
        guard let one = volume(of: one), let other = volume(of: other) else { return false }
        return !one.isEqual(other)
    }

    private static func error(_ code: Int32, at url: URL) -> CocoaError {
        let cocoaCode: CocoaError.Code = switch code {
        case ENOENT, ENOTDIR: .fileNoSuchFile
        case EACCES, EPERM: .fileWriteNoPermission
        case EROFS: .fileWriteVolumeReadOnly
        case ENOSPC, EDQUOT: .fileWriteOutOfSpace
        case EISDIR: .fileWriteFileExists
        default: .fileWriteUnknown
        }
        return CocoaError(cocoaCode, userInfo: [
            NSURLErrorKey: url, NSFilePathErrorKey: url.path,
            NSUnderlyingErrorKey: NSError(domain: NSPOSIXErrorDomain, code: Int(code)),
        ])
    }
}
