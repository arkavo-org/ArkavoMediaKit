import Foundation

/// Puts a file at a URL whole or not at all.
enum ArchiveDestination {
    /// Refuses a destination that can be seen to be impossible, so that a caller does not wait for a package that cannot
    /// be put there. One this accepts may still fail in `write`.
    static func check(_ url: URL) throws {
        guard url.isFileURL else { throw CocoaError(.fileWriteUnsupportedScheme, userInfo: [NSURLErrorKey: url]) }
        var isDirectory: ObjCBool = false
        if FileManager.default.fileExists(atPath: url.path, isDirectory: &isDirectory), isDirectory.boolValue {
            throw error(EISDIR, at: url)
        }
        let directory = url.deletingLastPathComponent()
        // EPERM is not an answer: a sandbox gives it for the directory of a file that a person chose, which can be
        // written.
        if access(directory.path, W_OK | X_OK) != 0, errno != EPERM { throw error(errno, at: directory) }
    }

    /// Calls `body` to write a file on the volume of `url`, then moves it there in one step, in place of any file there.
    /// When anything fails, or the task is cancelled, what was at `url` still is, and the new file is gone.
    static func write(to url: URL, _ body: (FileHandle) throws -> Void) throws {
        let directory = try FileManager.default.url(for: .itemReplacementDirectory, in: .userDomainMask,
                                                    appropriateFor: url, create: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let partial = directory.appendingPathComponent(url.lastPathComponent)
        let file = try FileHandle.creatingFile(at: partial)
        defer { try? file.close() }
        try body(file)
        // A write that the system could only fail later fails here, not after the move.
        try file.synchronize()
        try file.close()
        try Task.checkCancellation()
        // Replaces a file, and never a directory.
        guard rename(partial.path, url.path) == 0 else { throw error(errno, at: url) }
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
