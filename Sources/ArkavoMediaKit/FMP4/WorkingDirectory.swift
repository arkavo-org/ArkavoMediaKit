import Foundation

/// The directory a package's files are in until they are archived, under the system's temporary directory. Its name has
/// the ID of the process that made it, so that one a killed process left can be told from one in use.
enum WorkingDirectory {
    private static let prefix = "ArkavoMediaKit-protect-"

    /// Makes a new one in `parent`.
    static func make(in parent: URL) throws -> URL {
        let directory = parent.appendingPathComponent("\(prefix)\(getpid())-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        return directory
    }

    /// Deletes those in `parent` whose process is gone. One of a process that runs or is suspended stays, however long
    /// ago it changed, and so does one of a killed process while another process has its ID.
    ///
    /// Not a lock on the directory: iOS may terminate an app that is suspended while it holds a file lock.
    static func removeAbandoned(in parent: URL) {
        for name in names(in: parent) {
            // Signal 0 only asks whether the process exists. Any answer but "no such process" is taken as yes: a sandbox
            // refuses to signal one that does.
            guard let process = process(ofName: name), kill(process, 0) == -1, errno == ESRCH else { continue }
            try? FileManager.default.removeItem(at: parent.appendingPathComponent(name))
        }
    }

    /// The process that made the directory of this name; nil for a name that `make` does not give.
    private static func process(ofName name: String) -> pid_t? {
        guard name.hasPrefix(prefix) else { return nil }
        let parts = name.dropFirst(prefix.count).split(separator: "-", maxSplits: 1, omittingEmptySubsequences: false)
        guard parts.count == 2, let process = pid_t(parts[0]), process > 0, UUID(uuidString: String(parts[1])) != nil else {
            return nil
        }
        return process
    }

    /// The directories in `parent` whose names start as those `make` gives. `FileManager` would list all of its items at
    /// once, which takes tens of megabytes when a temporary directory has collected a hundred thousand.
    private static func names(in parent: URL) -> [String] {
        guard let stream = opendir(parent.path) else { return [] }
        defer { closedir(stream) }
        var names: [String] = []
        while let entry = readdir(stream), let offset = MemoryLayout<dirent>.offset(of: \.d_name) {
            guard entry.pointee.d_type == DT_DIR else { continue }
            let bytes = UnsafeRawBufferPointer(start: UnsafeRawPointer(entry) + offset, count: Int(entry.pointee.d_namlen))
            let name = String(decoding: bytes, as: UTF8.self)
            if name.hasPrefix(prefix) { names.append(name) }
        }
        return names
    }
}
