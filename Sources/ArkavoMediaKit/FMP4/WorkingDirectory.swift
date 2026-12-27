import Foundation

/// The directory a package's files are in until they are archived, under the system's temporary directory.
enum WorkingDirectory {
    /// The start of its name, so that one a killed process left can be told from other software's.
    private static let prefix = "ArkavoMediaKit-protect-"
    /// How long after its last change a directory is taken to be left over. A packager at work changes its own every few
    /// seconds. One that comes back after a longer pause, in a process that was suspended, fails and writes no archive.
    private static let staleAge: TimeInterval = 24 * 60 * 60

    /// Makes a new one in `parent`.
    static func make(in parent: URL) throws -> URL {
        let directory = parent.appendingPathComponent(prefix + UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        return directory
    }

    /// Deletes those in `parent` that a process left when it was killed. What cannot be read or deleted stays.
    static func removeStale(in parent: URL, now: Date = Date()) {
        for name in names(in: parent) {
            let url = parent.appendingPathComponent(name)
            guard let values = try? url.resourceValues(forKeys: [.isDirectoryKey, .contentModificationDateKey]),
                  values.isDirectory == true, let changed = values.contentModificationDate,
                  now.timeIntervalSince(changed) > staleAge else { continue }
            try? FileManager.default.removeItem(at: url)
        }
    }

    /// The names in `parent` that `make` gives. `FileManager` would list all of its items at once, which takes tens of
    /// megabytes when a temporary directory has collected a hundred thousand.
    private static func names(in parent: URL) -> [String] {
        guard let stream = opendir(parent.path) else { return [] }
        defer { closedir(stream) }
        var names: [String] = []
        while let entry = readdir(stream), let offset = MemoryLayout<dirent>.offset(of: \.d_name) {
            let bytes = UnsafeRawBufferPointer(start: UnsafeRawPointer(entry) + offset, count: Int(entry.pointee.d_namlen))
            let name = String(decoding: bytes, as: UTF8.self)
            if name.hasPrefix(prefix), UUID(uuidString: String(name.dropFirst(prefix.count))) != nil { names.append(name) }
        }
        return names
    }
}
