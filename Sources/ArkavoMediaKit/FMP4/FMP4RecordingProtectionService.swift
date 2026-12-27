import AVFoundation
import CryptoKit
import Foundation
import OpenTDFKit

// MARK: - fMP4 Recording Protection Service

/// fMP4-based FairPlay protection service for hardware-enforced DRM streaming
///
/// Uses fMP4 (CMAF) with CBCS encryption for:
/// - True FairPlay hardware-enforced DRM
/// - Screen recording protection (black output on capture)
/// - Per-NAL-unit encryption with 1:9 pattern
/// - HLS Version 7 compatible streaming
public actor FMP4RecordingProtectionService {
    public enum PackagingProfile: Sendable { case legacyV2, keyEnvelope }

    /// The key `protectVideo` wraps to: for `.legacyV2` the platform KAS RSA key, for `.keyEnvelope` the license
    /// service's ML-KEM-1024 envelope key and the `kid` written on the KAO.
    private enum WrappingKey {
        case platformKAS(SecKey)
        case envelope(MLKEM1024.PublicKey, kid: String)
    }

    private let kasURL: URL
    private let kasPublicKeyPEM: String?
    /// Fetches the license service's envelope key for `.keyEnvelope` when no PEM was given.
    private let envelopeKeyHTTP: any FairPlayHTTP
    private let variables: Variables
    /// Where each package's working directory goes.
    private let temporaryDirectory: URL

    /// What makes two packages of one input differ: the random values, and the time. Tests fix them to compare packages
    /// byte for byte.
    struct Variables: Sendable {
        var contentKey: @Sendable (FairPlayComponent) throws -> Data = { _ in try CBCSEncryptor.generateContentKey() }
        var constantIV: @Sendable () throws -> Data = { try CBCSEncryptor.generateConstantIV() }
        var now: @Sendable () -> Date = { Date() }
        var envelope = FairPlayKeyEnvelope.Randomness()
    }

    /// - Parameters:
    ///   - kasURL: KAS server root, e.g. `https://platform.arkavo.net`; the key access object names it. When
    ///     `kasPublicKeyPEM` is nil, the wrapping key is fetched from it: for `.legacyV2` the platform KAS key
    ///     (`kas/v2/kas_public_key`), for `.keyEnvelope` the license service's envelope key (`media/v1/envelope-key`).
    ///   - kasPublicKeyPEM: The public key to wrap to, when the caller already has it. Nothing is fetched. For
    ///     `.legacyV2` the platform KAS RSA key. For `.keyEnvelope` the license service's ML-KEM-1024 envelope key
    ///     (SubjectPublicKeyInfo PEM): any other key, RSA included, is refused.
    public init(kasURL: URL, kasPublicKeyPEM: String? = nil) {
        self.init(kasURL: kasURL, kasPublicKeyPEM: kasPublicKeyPEM, envelopeKeyHTTP: URLSessionFairPlayHTTP())
    }

    /// `init(kasURL:kasPublicKeyPEM:)`, fetching the envelope key through `envelopeKeyHTTP`.
    init(kasURL: URL, kasPublicKeyPEM: String?, envelopeKeyHTTP: any FairPlayHTTP,
         variables: Variables = Variables(), temporaryDirectory: URL = FileManager.default.temporaryDirectory) {
        self.kasURL = kasURL
        self.kasPublicKeyPEM = kasPublicKeyPEM
        self.envelopeKeyHTTP = envelopeKeyHTTP
        self.variables = variables
        self.temporaryDirectory = temporaryDirectory
    }

    /// Protect video content with fMP4/CBCS encryption for FairPlay streaming.
    /// `.keyEnvelope`, the default, writes the OpenTDF 4.3 key-envelope profile; `.legacyV2` writes profile v2
    /// (ADR-0055 in arkavo-ios), which was the default before.
    ///
    /// The video component holds every sample an `AVAssetReaderTrackOutput` without decoding returns, in its order, and
    /// shows them all, those the source's edits hide included: see `RecordingVideoDigest`.
    ///
    /// The archive holds `manifest.json` and `master.m3u8`. For each component it holds the media playlist
    /// `<id>.m3u8`, the init segment `<id>-init.mp4` and the segments `<id>-segment<N>.m4s`. The components are
    /// `video`, and `audio` when the source has sound. Each has its own content key, wrapped to the KAS in its own key
    /// access object. The policy gains `arkavo:components`, which ties each key to its component.
    ///
    /// The policy's `uuid`, the Policy ID, is the one identifier of the protected item: the key URIs
    /// `skd://<uuid>/<id>` and every asset id the archive records (the key envelope's `assetId`, the legacy profile's
    /// `meta.assetId`) are it. Protecting the same video again with a fresh policy makes a new item.
    ///
    /// Package one recording at a time: many calls at once can stall.
    ///
    /// The package's files are in a directory of their own under the temporary directory until the call ends, as they
    /// are in the archive: the media encrypted, the playlists and init segments not. Sound that has to be mixed is there
    /// unencrypted too, while it is mixed and until it is encrypted, or cannot be. A process that is killed leaves the
    /// directory; a later call deletes it, once no process has the ID that one had.
    ///
    /// - Parameters:
    ///   - videoURL: URL to the source video file
    ///   - policyJSON: TDF policy JSON (`{"uuid", "body": {"dataAttributes", "dissem"}}`), without
    ///     `arkavo:components`, which the packager adds.
    ///     - BOM-less UTF-8 without duplicate keys.
    ///     - Its `uuid` must be a lower-case UUID: each component's key URI is `skd://<uuid>/<id>`.
    ///     - Nil embeds `FairPlayPolicy.placeholderJSON()`, which the license service refuses (no data attributes).
    ///   - profile: `.keyEnvelope` wraps one independent 32-byte DEK with ML-KEM-1024 (`mlkem-wrapped`) and encrypts
    ///     media keys and inventory in the payload entry `0.payload`, which the manifest's `payload.url` names.
    ///     Requires an envelope-aware KSM and player. Without `kasPublicKeyPEM`, it wraps the DEK to the license
    ///     service's envelope key from `<kasURL>/media/v1/envelope-key`, never to the platform KAS key, which the
    ///     license service refuses for an envelope. `.legacyV2` is for viewers without key-envelope support, and must be
    ///     asked for.
    ///   - kasKeyID: The `kid` written on the envelope KAO, by which the license service picks the unwrapping key.
    ///     It overrides the envelope key's own `kid` (the fetched one, or for `kasPublicKeyPEM` the id derived from
    ///     the key). `.legacyV2` ignores it.
    ///   - assertions: TDF assertions to add to the manifest, for `.keyEnvelope` only. The package writes each one's
    ///     binding, keyed with the DEK. Each needs a unique `id`, a `type`, a `scope`, an `appliesToState`, a statement
    ///     `format` and a string statement `value`, none of them empty, and no `binding`. They are checked before any
    ///     other work, and take at most `FairPlayKeyEnvelope.maximumAssertionsSize` bytes. Empty: the manifest has no
    ///     `assertions`.
    ///   - expectedVideoDigest: The `RecordingVideoDigest` of the video the caller checked. The samples are hashed as
    ///     they are packaged, and another video, or one with several video tracks or formats, is refused.
    ///   - deviceSignature: Signs the package with the caller's device, for `.keyEnvelope` only. It is called once, with
    ///     the 32-byte SHA-256 of the final policy's bytes (those whose base64 is the manifest's
    ///     `encryptionInformation.policy`), after `expectedVideoDigest` is checked and before the package has a DEK.
    ///     What it returns goes in the encrypted envelope, as `deviceSignature`, for the license service alone. An error
    ///     it throws ends the protection, as does cancelling the task meanwhile. Nil: the envelope has no such member.
    /// - Returns: The TDF ZIP archive.
    /// - Throws: `FMP4ProtectionError.packagingFailed` for more than 4,093 segments, an archive over 4,294,967,295
    ///   bytes (a ZIP without ZIP64), a source whose NAL unit lengths are not 4 bytes, or a video sample of more than 42
    ///   subsamples; `unsupportedAudio` for sound that cannot be made into an audio component covering the video,
    ///   rather than drop it. `FairPlayEnvelopeKeyError` when `.keyEnvelope` gets no usable envelope key, fetched or
    ///   given as `kasPublicKeyPEM`. `FairPlayKeyEnvelope.AssertionError` for `assertions` with another profile, or that
    ///   the package cannot bind or hold. `FairPlayKeyEnvelope.DeviceSignatureError` likewise for `deviceSignature`.
    ///   `RecordingVideoDigest.Error` for a video that is not the one of `expectedVideoDigest`. `CancellationError`, or
    ///   what a key fetch or `deviceSignature` throws when it is cancelled, for a cancelled task: the work stops within
    ///   a sample or a mebibyte.
    public func protectVideo(
        videoURL: URL,
        policyJSON: Data? = nil,
        profile: PackagingProfile = .keyEnvelope,
        kasKeyID: String? = nil,
        assertions: [TDFAssertion] = [],
        expectedVideoDigest: Data? = nil,
        deviceSignature: (@Sendable (_ policyDigest: Data) async throws -> FairPlayKeyEnvelope.DeviceSignature)? = nil
    ) async throws -> Data {
        try await package(
            videoURL: videoURL, policyJSON: policyJSON, profile: profile, kasKeyID: kasKeyID, assertions: assertions,
            expectedVideoDigest: expectedVideoDigest, deviceSignature: deviceSignature, progress: PackagingProgress(nil)
        ) { files in
            let archive = try Self.createTDFArchive(tempDir: files.directory, manifestData: files.manifest,
                                                    entryNames: files.entryNames)
            print("✅ fMP4 FairPlay protection complete: \(archive.count) bytes")
            return archive
        }
    }

    /// Protects a video as `protectVideo(videoURL:policyJSON:profile:kasKeyID:assertions:expectedVideoDigest:deviceSignature:)`
    /// does, and writes the archive to a file. It accepts and refuses the same, and writes the bytes that would return.
    ///
    /// Its memory stays flat, tens of megabytes, however long or large a video with ordinary keyframe spacing is: the
    /// samples are read, encrypted and written as they come, and the archive is copied together from files. A segment
    /// ends only at a keyframe, and memory also grows by about 0.6 KB for each video sample of the longest segment:
    /// more than 100 MB for two hours at 30 fps with a single keyframe.
    ///
    /// It takes free space, besides the video's own, for about one archive and its longest segment. With the destination
    /// on another volume than the temporary directory, it takes that on the temporary directory's, and one archive on
    /// the destination's.
    ///
    /// Nothing is at `destinationURL` before the whole archive is: it is written elsewhere on the destination's volume
    /// and then moved there, in place of any file that was there, whose POSIX permissions it gets. When this throws, or
    /// its task is cancelled, that file is as it was and nothing else is left behind. A process that is killed can leave
    /// the package's directory, as with the other method, and a partial archive, encrypted as the whole one is, where the
    /// system keeps temporary files on the destination's volume. No later call deletes that one.
    ///
    /// Package one recording at a time: many calls at once, of either method, can stall.
    ///
    /// - Parameters:
    ///   - destinationURL: Where the archive goes: a file URL in a directory that exists, or in a symbolic link to one.
    ///     A directory there is refused, and a symbolic link to a file is replaced, not followed.
    ///   - expectedVideoDigest: Checked before any of the archive is written to the destination's volume and before the
    ///     device signs, against the samples as they are packaged: the video is not read again for it.
    ///   - progress: Called with the fraction of the work done, rising from 0 to 1, at most a few hundred times. 1 comes
    ///     once, when the archive is in place. The calls are in order, never on the main actor, and the work waits for
    ///     each, so return quickly. The fraction follows bytes and media time: it stands still while keys are
    ///     fetched or the device signs.
    /// - Throws: What the other method throws, and for files that cannot be written a `CocoaError`, such as
    ///   `.fileWriteOutOfSpace` for a full disk, `.fileWriteNoPermission` or `.fileNoSuchFile`. A destination that can be
    ///   seen to be impossible is refused before any other work, and so before the device signs.
    public func protectVideo(
        videoURL: URL,
        to destinationURL: URL,
        policyJSON: Data? = nil,
        profile: PackagingProfile = .keyEnvelope,
        kasKeyID: String? = nil,
        assertions: [TDFAssertion] = [],
        expectedVideoDigest: Data? = nil,
        deviceSignature: (@Sendable (_ policyDigest: Data) async throws -> FairPlayKeyEnvelope.DeviceSignature)? = nil,
        progress: (@Sendable (_ fraction: Double) -> Void)? = nil
    ) async throws {
        let destination = try ArchiveDestination(destinationURL)
        let progress = PackagingProgress(progress)
        try await package(
            videoURL: videoURL, policyJSON: policyJSON, profile: profile, kasKeyID: kasKeyID, assertions: assertions,
            expectedVideoDigest: expectedVideoDigest, deviceSignature: deviceSignature, progress: progress
        ) { files in
            let size = try Self.checkedArchiveSize(tempDir: files.directory, manifestData: files.manifest,
                                                   entryNames: files.entryNames)
            try destination.write { file in
                var written = 0
                try Self.writeTDFArchive(tempDir: files.directory, manifestData: files.manifest,
                                         entryNames: files.entryNames, removingEntries: true) { piece in
                    try file.write(contentsOf: piece)
                    written += piece.count
                    progress.report(.archive, Double(written) / Double(size))
                }
            }
            print("✅ fMP4 FairPlay protection complete: \(size) bytes")
        }
        progress.finish()
    }

    /// A package before it is an archive: the manifest, and the other entries, in order, as files of their names.
    private struct PackageFiles {
        let directory: URL
        let manifest: Data
        let entryNames: [String]
    }

    /// Packages a video into files, and makes the archive of them with `assemble`. The files are gone when it returns.
    private func package<Archive>(
        videoURL: URL, policyJSON: Data?, profile: PackagingProfile, kasKeyID: String?, assertions: [TDFAssertion],
        expectedVideoDigest: Data?,
        deviceSignature: (@Sendable (_ policyDigest: Data) async throws -> FairPlayKeyEnvelope.DeviceSignature)?,
        progress: PackagingProgress, assemble: (PackageFiles) throws -> Archive
    ) async throws -> Archive {
        guard assertions.isEmpty || profile == .keyEnvelope else {
            throw FairPlayKeyEnvelope.AssertionError.unsupportedProfile
        }
        guard deviceSignature == nil || profile == .keyEnvelope else {
            throw FairPlayKeyEnvelope.DeviceSignatureError.unsupportedProfile
        }
        try FairPlayKeyEnvelope.checkAssertions(assertions)
        let policy = policyJSON ?? FairPlayPolicy.placeholderJSON()
        let contentKeyID = try FairPlayPolicy.uuid(ofPolicyJSON: policy)
        // The packager writes the component list from the keys it makes: a policy that has one is refused first.
        try FairPlayComponents.checkInsertable(policy)

        // Create temporary directory for fMP4 conversion
        WorkingDirectory.removeAbandoned(in: temporaryDirectory)
        let tempDir = try WorkingDirectory.make(in: temporaryDirectory)

        defer {
            try? FileManager.default.removeItem(at: tempDir)
        }

        // 1. Analyze the source
        print("🎬 Analyzing source video...")
        let asset = AVURLAsset(url: videoURL)
        let tracks = try await asset.loadTracks(withMediaType: .video)
        guard let videoTrack = tracks.first else {
            throw FMP4ProtectionError.noVideoTrack
        }
        // Refuses several video tracks or formats, of which only the first would be packaged.
        var videoDigest = try await expectedVideoDigest == nil ? nil : RecordingVideoDigest(asset: asset)
        let formatDescriptions = try await videoTrack.load(.formatDescriptions)
        guard let formatDesc = formatDescriptions.first else {
            throw FMP4ProtectionError.noFormatDescription
        }
        let dimensions = try await videoTrack.load(.naturalSize)
        let (videoWidth, videoHeight) = try Self.validateDimensions(dimensions)
        let rawTimescale = try await videoTrack.load(.naturalTimeScale)
        let validatedTimescale = try Self.validateTimescale(rawTimescale)
        let timescale = rawTimescale
        let (trackSegments, totalSampleBytes) = try await videoTrack.load(.segments, .totalSampleDataLength)
        guard let h264Params = Self.extractParameterSets(from: formatDesc),
              let videoCodec = h264Params.sps.first.flatMap(FairPlayPackage.avc1Codec(sps:)) else {
            throw FMP4ProtectionError.noParameterSets
        }
        print("📏 NAL length size from avcC: \(h264Params.nalLengthSize) bytes")
        try Self.checkParameterSets(sps: h264Params.sps, pps: h264Params.pps)
        // The init's avcC declares 4-byte NAL unit lengths, and the samples are written as the source has them.
        try Self.checkNALLengthSize(h264Params.nalLengthSize)
        // Every video sample byte is written: an archive that would hold more than a ZIP can is refused now, before
        // anything is encrypted.
        try Self.checkArchiveSize(UInt64(max(totalSampleBytes, 0)))
        // Profile v2 carries the sound as its own component whenever the source has sound (ADR-0055 §1).
        let audioTracks = try await asset.loadTracks(withMediaType: .audio)

        // 2. One independent 16-byte content key per component, and one constant IV for the package (ADR-0055 §3)
        print("🔑 Generating content encryption keys...")
        let videoKey = try variables.contentKey(.video)
        let audioKey = audioTracks.isEmpty ? nil : try variables.contentKey(.audio)
        let constantIV = try variables.constantIV()
        let componentKeys = [FairPlayComponentKey(component: .video, key: videoKey)]
            + (audioKey.map { [FairPlayComponentKey(component: .audio, key: $0)] } ?? [])

        // 3. Wrap each key with the KAS public key, under the policy with its component list
        print("🔐 Wrapping content keys with KAS public key...")
        let manifestBuilder = TDFManifestBuilder(kasURL: kasURL)
        let wrappingKey: WrappingKey
        switch (profile, kasPublicKeyPEM) {
        case let (.keyEnvelope, pem?):
            // The caller's kid wins over the one derived from the key.
            let key = try FairPlayEnvelopeKey.publicKey(fromPEM: pem)
            wrappingKey = .envelope(key, kid: kasKeyID ?? FairPlayEnvelopeKey.keyID(for: key))
        case (.keyEnvelope, nil):
            // The license service's KSM-only key, never the platform KAS key. The caller's kid wins over its own.
            let envelopeKey = try await FairPlayEnvelopeKey.fetch(kasURL: kasURL, http: envelopeKeyHTTP)
            wrappingKey = .envelope(envelopeKey.publicKey, kid: kasKeyID ?? envelopeKey.kid)
        case let (.legacyV2, pem?):
            wrappingKey = .platformKAS(try manifestBuilder.publicKey(fromPEM: pem))
        case (.legacyV2, nil):
            wrappingKey = .platformKAS(try await manifestBuilder.fetchKASPublicKey())
        }

        // 4. The video component: one H.264 track, 1:9 pattern encrypted under the video key
        print("📦 Creating fMP4 writers with CBCS encryption...")
        let encryptionConfig = FMP4Writer.EncryptionConfig(keyID: Self.keyID, constantIV: constantIV)
        let videoWriter = FMP4Writer(
            tracks: [.h264Video(trackID: 1, width: videoWidth, height: videoHeight,
                                timescale: validatedTimescale, sps: h264Params.sps, pps: h264Params.pps)],
            encryption: encryptionConfig, now: variables.now)
        let encryptor = CBCSEncryptor(key: videoKey, iv: constantIV)
        let nalLengthSize = h264Params.nalLengthSize
        // Protection starts after each slice header, measured from the stream's own parameter sets.
        let sliceHeaders = try H264SliceHeaderParser(sps: h264Params.sps, pps: h264Params.pps)

        print("🔒 Encrypting video samples...")
        let reader = try AVAssetReader(asset: asset)
        let output = AVAssetReaderTrackOutput(track: videoTrack, outputSettings: nil)
        reader.add(output)
        guard reader.startReading() else {
            throw FMP4ProtectionError.readFailed(reader.error?.localizedDescription ?? "reader did not start")
        }

        defer { reader.cancelReading() }

        // Each segment is written as soon as it closes, at a sync sample about 6 seconds after the one it opens on.
        var videoFiles = SegmentFiles(.video, writer: videoWriter, in: tempDir)
        var segmenter = Segmenter(targetDuration: UInt64(timescale) * 6)  // not Int32 6 * timescale: overflows past 357,913,941
        var timeline = VideoTimeline(timescale: timescale)
        var bytesRead: Int64 = 0
        var readEnd = CMTime.zero  // latest presentation end among the samples read
        var firstDecodeTime: CMTime?  // the first sample's, where the package's timeline starts

        // A sample's buffers are freed before the next one is read.
        while try autoreleasepool(invoking: {
            try Task.checkCancellation()
            guard let sampleBuffer = output.copyNextSampleBuffer() else { return false }
            guard let dataBuffer = CMSampleBufferGetDataBuffer(sampleBuffer) else { return true }

            // Copy via CMBlockBufferCopyDataBytes so non-contiguous CMBlockBuffers never cause heap over-reads
            let sampleData = try Self.copyBlockBufferData(dataBuffer)
            bytesRead += Int64(sampleData.count)
            // The digest is of the bytes encrypted below, not of another copy.
            try videoDigest?.update(with: sampleBuffer, bytes: sampleData)

            // Encrypt the sample using the actual NAL length size from the source video
            let encryptedResult = try encryptor.encryptVideoSample(sampleData, nalLengthSize: nalLengthSize,
                                                                   sliceHeaders: sliceHeaders)
            try Self.checkSubsampleCount(encryptedResult.subsamples.count)

            // CRITICAL ALIGNMENT CHECK: sum(clear + protected) must equal sample_size
            let originalSize = sampleData.count
            let encryptedSize = encryptedResult.encryptedData.count
            let totalClear = encryptedResult.subsamples.reduce(0) { $0 + Int($1.bytesOfClearData) }
            let totalProtected = encryptedResult.subsamples.reduce(0) { $0 + Int($1.bytesOfProtectedData) }
            let subsampleSum = totalClear + totalProtected

            if timeline.sampleCount < 5 || subsampleSum != encryptedSize {
                // Log first few samples and any misalignments
                let aligned = subsampleSum == encryptedSize
                let prefix = aligned ? "✅" : "❌ MISMATCH"
                print("\(prefix) [Sample \(timeline.sampleCount)] Alignment check:")
                print("   Original size: \(originalSize)")
                print("   Encrypted size: \(encryptedSize)")
                print("   Subsamples (\(encryptedResult.subsamples.count)): \(encryptedResult.subsamples.map { "[\($0.bytesOfClearData)c/\($0.bytesOfProtectedData)p]" }.joined(separator: " "))")
                print("   Sum(clear+protected): \(totalClear) + \(totalProtected) = \(subsampleSum)")
                if !aligned {
                    print("   ⚠️ CRITICAL: subsample sum (\(subsampleSum)) != encrypted size (\(encryptedSize))")
                    print("   ⚠️ This WILL cause AVPlayer to fail decryption!")
                }
            }

            // Get timing info safely (reject invalid/indefinite CMTime or overflow instead of trapping)
            let duration = CMSampleBufferGetDuration(sampleBuffer)
            let durationValue = try Self.sampleDuration(from: duration, timescale: timescale)

            // Calculate Composition Time Offset (CTS) for B-frame support
            let pts = CMSampleBufferGetPresentationTimeStamp(sampleBuffer)
            if pts.isNumeric, duration.isNumeric {
                readEnd = max(readEnd, pts + duration)
            }
            let dts = CMSampleBufferGetDecodeTimeStamp(sampleBuffer)
            if firstDecodeTime == nil { firstDecodeTime = dts.isNumeric ? dts : (pts.isNumeric ? pts : nil) }
            let compositionTimeOffset = try Self.compositionTimeOffset(pts: pts, dts: dts, timescale: timescale)

            let isSync = Self.isSync(sampleBuffer)
            for count in segmenter.add(SegmentSample(duration: durationValue, isSync: isSync)) {
                try videoFiles.closeSegment(of: count)
            }
            try videoFiles.append(encryptedResult.encryptedData, duration: durationValue, isSync: isSync,
                                  compositionTimeOffset: compositionTimeOffset, subsamples: encryptedResult.subsamples)
            timeline.add(duration: durationValue, compositionTimeOffset: compositionTimeOffset)
            progress.report(.video, Double(bytesRead) / Double(max(totalSampleBytes, 1)))
            return true
        }) {}
        // copyNextSampleBuffer() returns nil on failure as well as at the end.
        guard reader.status == .completed else {
            throw FMP4ProtectionError.readFailed(reader.error?.localizedDescription ?? "reader status \(reader.status.rawValue)")
        }
        guard timeline.sampleCount > 0 else {
            throw FMP4ProtectionError.readFailed("no video samples")
        }
        // On a truncated file the reader can also finish .completed short of the end.
        // A whole read took every sample byte, or reached the end of the last edit's
        // media (an edit that trims the tail leaves bytes unread). Not the track's
        // duration: empty and dwell edits make that differ from the samples'.
        let mediaEnd = trackSegments.last { !$0.isEmpty }?.timeMapping.source.end ?? .zero
        guard bytesRead == totalSampleBytes || readEnd >= mediaEnd else {
            throw FMP4ProtectionError.readFailed(
                "read \(bytesRead) of \(totalSampleBytes) sample bytes, to \(readEnd.seconds) s of \(mediaEnd.seconds) s")
        }
        guard videoDigest?.finalize() == expectedVideoDigest else { throw RecordingVideoDigest.Error.mismatch }
        guard timeline.decodeEnd > 0 else {
            throw FMP4ProtectionError.readFailed("the video has no duration")
        }
        try videoFiles.closeSegment()

        // 5. What every component's segments share: segment N of each names the video's segment N
        try Self.checkSegmentCount(videoFiles.sizes.count)
        let durations = videoFiles.durations.map { Double($0) / Double(timescale) }
        var segmentStart: UInt64 = 0
        let segmentStarts = videoFiles.durations.map { duration in
            defer { segmentStart += duration }
            return Double(segmentStart) / Double(timescale)
        }

        // 6. The audio component: the sound as one AAC-LC track, whole-block full-sample encrypted under the audio
        // key. It is placed on the video's timeline: the package's time 0 is the first video sample's decode time,
        // and both tracks' edits map media to presentation. It covers the video's presented span, from the first
        // presented frame (after time 0 for a B-frame stream) to the end of the last (after the last decode ends, for a
        // B-frame stream), so every segment holds audio. EXTINF, the segments and FRAME-RATE stay on the decode
        // durations.
        var audio: AudioComponent?
        if let audioKey {
            let audioOffset = Self.audioTimeOffset(videoPresentationOffset: Self.presentationOffset(of: trackSegments),
                                                   firstVideoDecodeTime: firstDecodeTime?.seconds ?? 0)
            audio = try await Self.packageAudio(
                of: asset, tracks: audioTracks, into: tempDir, key: audioKey, iv: constantIV, now: variables.now,
                timeOffset: audioOffset,
                covering: VideoSpan(start: timeline.firstPresentation, end: timeline.presentedEnd,
                                    segmentStarts: segmentStarts),
                progress: progress)
        }

        // 7. Each component's init segment
        print("📝 Generating init segments...")
        try videoWriter.generateInitSegment().write(to: tempDir.appendingPathComponent(FairPlayPackage.initName(.video)))
        try audio?.initSegment.write(to: tempDir.appendingPathComponent(FairPlayPackage.initName(.audio)))
        print("   Created \(durations.count) segments per component")

        // 8. The playlists: one media playlist per component, each with the video's EXTINF values and target duration,
        // and the master playlist (ADR-0055 §4)
        print("📋 Generating HLS playlists...")
        let components: [FairPlayComponent] = audio == nil ? [.video] : [.video, .audio]
        let targetDuration = Self.targetDuration(forSegmentDurations: durations)
        for component in components {
            let playlist = FairPlayPackage.mediaPlaylist(component: component, policyUUID: contentKeyID, iv: constantIV,
                                                         durations: durations, targetDuration: targetDuration)
            try Data(playlist.utf8).write(to: tempDir.appendingPathComponent(FairPlayPackage.playlistName(component)))
        }
        let bandwidth = FairPlayPackage.bandwidth(
            segmentBytes: [videoFiles.sizes] + (audio.map { [$0.segmentSizes] } ?? []), durations: durations)
        guard let master = FairPlayPackage.masterPlaylist(FairPlayPackage.MasterPlaylist(
            bandwidth: bandwidth.peak,
            averageBandwidth: bandwidth.average,
            videoCodec: videoCodec,
            width: Int(videoWidth),
            height: Int(videoHeight),
            frameRate: Double(timeline.sampleCount) / (Double(timeline.decodeEnd) / Double(timescale)),
            audioChannels: audio?.channels
        )) else {
            // passThrough admitted only channel counts the master playlist states.
            throw FMP4ProtectionError.packagingFailed("the master playlist cannot state the audio's channel count")
        }
        try Data(master.utf8).write(to: tempDir.appendingPathComponent(FairPlayPackage.masterPlaylistName))

        // 9. Package into TDF archive (ZIP)
        print("📦 Packaging into TDF archive...")
        let enhancedManifestData: Data
        var entryNames = [FairPlayPackage.masterPlaylistName] + components.flatMap { component in
            [FairPlayPackage.playlistName(component), FairPlayPackage.initName(component)]
                + durations.indices.map { FairPlayPackage.segmentName(component, index: $0) }
        }
        switch wrappingKey {
        case let .envelope(envelopeKey, kid):
            // Stream-hash each media file from disk instead of loading the entire video into RAM
            let mediaDigests = try Dictionary(uniqueKeysWithValues: entryNames.enumerated().map { index, name in
                progress.report(.digests, Double(index) / Double(entryNames.count))
                return (name, try Self.sha256Base64(ofFileAt: tempDir.appendingPathComponent(name)))
            })
            let draft = try FairPlayKeyEnvelope.draft(
                componentKeys: componentKeys, iv: constantIV, policyJSON: policy, mediaDigests: mediaDigests)
            // The device signs the final policy while there is no DEK yet.
            var signature: FairPlayKeyEnvelope.DeviceSignature?
            if let deviceSignature {
                try Task.checkCancellation()
                signature = try await deviceSignature(Data(SHA256.hash(data: draft.policyJSON)))
                try Task.checkCancellation()
            }
            let envelope = try FairPlayKeyEnvelope.seal(
                draft, deviceSignature: signature, kasURL: kasURL, publicKey: envelopeKey, kasKeyID: kid,
                assertions: assertions, randomness: variables.envelope)
            enhancedManifestData = envelope.manifest
            try envelope.payload.write(to: tempDir.appendingPathComponent(FairPlayKeyEnvelope.payloadName))
            entryNames.append(FairPlayKeyEnvelope.payloadName)
        case let .platformKAS(kasKey):
            let manifest = try manifestBuilder.buildManifest(
                componentKeys: componentKeys, iv: constantIV, policyJSON: policy, publicKey: kasKey)
            enhancedManifestData = try addFMP4Metadata(
                to: manifestBuilder.serializeManifest(manifest), policyID: contentKeyID,
                playlistFilename: FairPlayPackage.masterPlaylistName)
        }
        return try assemble(PackageFiles(directory: tempDir, manifest: enhancedManifestData, entryNames: entryNames))
    }

    /// All-zero KID: FairPlay keys off the skd:// URI, not the KID, which is CENC bookkeeping only.
    private static let keyID = Data(repeating: 0, count: 16)

    // MARK: - Safe Sample Buffer, Timing, and Dimension Helpers

    /// Validates H.264 SPS/PPS counts and byte lengths against ISO/IEC 14496-15 `avcC` limits
    /// before handing them to `FMP4Writer` / `AVCDecoderConfigurationRecord`.
    static func checkParameterSets(sps: [Data], pps: [Data]) throws {
        guard sps.count <= 31 else {
            throw FMP4ProtectionError.packagingFailed("H.264 stream has \(sps.count) SPS entries (maximum 31)")
        }
        guard pps.count <= 255 else {
            throw FMP4ProtectionError.packagingFailed("H.264 stream has \(pps.count) PPS entries (maximum 255)")
        }
        guard sps.allSatisfy({ $0.count <= Int(UInt16.max) }) else {
            throw FMP4ProtectionError.packagingFailed("H.264 SPS entry exceeds 65535 bytes")
        }
        guard pps.allSatisfy({ $0.count <= Int(UInt16.max) }) else {
            throw FMP4ProtectionError.packagingFailed("H.264 PPS entry exceeds 65535 bytes")
        }
    }

    /// Copies all bytes from a `CMBlockBuffer` safely via `CMBlockBufferCopyDataBytes`,
    /// handling non-contiguous buffers without heap buffer over-reads.
    static func copyBlockBufferData(_ blockBuffer: CMBlockBuffer) throws -> Data {
        let totalLength = CMBlockBufferGetDataLength(blockBuffer)
        guard totalLength > 0 else { return Data() }
        var data = Data(count: totalLength)
        let status = data.withUnsafeMutableBytes { buffer -> OSStatus in
            guard let baseAddress = buffer.baseAddress else {
                return kCMBlockBufferBadPointerParameterErr
            }
            return CMBlockBufferCopyDataBytes(blockBuffer, atOffset: 0, dataLength: totalLength, destination: baseAddress)
        }
        guard status == kCMBlockBufferNoErr else {
            throw FMP4ProtectionError.readFailed("CMBlockBufferCopyDataBytes failed (\(status))")
        }
        return data
    }

    /// Whether a sample is a sync sample, as one without the `NotSync` attachment is.
    static func isSync(_ sampleBuffer: CMSampleBuffer) -> Bool {
        let attachments = CMSampleBufferGetSampleAttachmentsArray(sampleBuffer, createIfNecessary: false)
        guard let first = (attachments as? [[CFString: Any]])?.first,
              let notSync = first[kCMSampleAttachmentKey_NotSync] as? Bool else { return true }
        return !notSync
    }

    static func validateDimensions(_ size: CGSize) throws -> (width: UInt16, height: UInt16) {
        guard size.width.isFinite, size.height.isFinite,
              size.width >= 1, size.height >= 1,
              size.width <= Double(UInt16.max), size.height <= Double(UInt16.max),
              let width = UInt16(exactly: size.width.rounded()),
              let height = UInt16(exactly: size.height.rounded()),
              width > 0, height > 0
        else {
            throw FMP4ProtectionError.readFailed("invalid video track dimensions: \(size.width)x\(size.height)")
        }
        return (width, height)
    }

    static func validateTimescale(_ timescale: CMTimeScale) throws -> UInt32 {
        guard timescale > 0, let value = UInt32(exactly: timescale) else {
            throw FMP4ProtectionError.readFailed("invalid video track timescale: \(timescale)")
        }
        return value
    }

    /// Converts a sample's `CMTime` duration into `timescale` ticks without division-by-zero or integer overflow traps.
    static func sampleDuration(from duration: CMTime, timescale: CMTimeScale) throws -> UInt32 {
        guard timescale > 0,
              duration.isNumeric,
              duration.timescale > 0,
              duration.value >= 0
        else {
            throw FMP4ProtectionError.readFailed("invalid video sample duration")
        }
        let converted = CMTimeConvertScale(duration, timescale: timescale, method: .default)
        guard converted.isNumeric,
              converted.value >= 0,
              let exact = UInt32(exactly: converted.value)
        else {
            throw FMP4ProtectionError.readFailed("video sample duration out of UInt32 range")
        }
        return exact
    }

    /// Computes composition time offset (`PTS - DTS`) in `timescale` ticks safely without trapping on invalid/indefinite `CMTime`.
    static func compositionTimeOffset(pts: CMTime, dts: CMTime, timescale: CMTimeScale) throws -> Int32 {
        guard timescale > 0,
              pts.isNumeric, dts.isNumeric,
              pts.timescale > 0, dts.timescale > 0,
              pts != dts
        else {
            return 0
        }
        let delta = CMTimeSubtract(pts, dts)
        guard delta.isNumeric else {
            return 0
        }
        let converted = CMTimeConvertScale(delta, timescale: timescale, method: .default)
        guard converted.isNumeric, let exact = Int32(exactly: converted.value) else {
            throw FMP4ProtectionError.readFailed("composition time offset out of Int32 range")
        }
        return exact
    }

    /// Streams a file in pieces to compute its base64 SHA-256 digest without buffering the whole file in RAM.
    private static func sha256Base64(ofFileAt url: URL) throws -> String {
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        var hasher = SHA256()
        try handle.forEachPiece { hasher.update(data: $0) }
        return Data(hasher.finalize()).base64EncodedString()
    }

    // MARK: - Audio

    /// The source's sound: one AAC-LC track, packaged as track 1 of the audio component at its sample rate.
    struct AudioSource {
        /// The asset the track is read from: the source, or the mix of its audio.
        let asset: AVURLAsset
        let track: AVAssetTrack
        let config: FMP4Writer.TrackConfig
        let sampleRate: UInt32
        /// The AudioSpecificConfig's channel count (`FairPlayPackage.channelCount(ofAudioSpecificConfig:)`: 1 to 6, or
        /// 8): the master playlist's `CHANNELS`.
        let channels: Int
        /// Seconds from a packet's media time to its presentation time: the track's first edit.
        let presentationOffset: Double
    }

    /// Seconds to add to an audio packet's presentation time to place it on the package's timeline, which starts at
    /// the first video sample's decode time: a video sample of media presentation time p is presented at p plus the
    /// video's edit offset, and in the package at p less that decode time.
    static func audioTimeOffset(videoPresentationOffset: Double, firstVideoDecodeTime: Double) -> Double {
        -(videoPresentationOffset + firstVideoDecodeTime)
    }

    /// Seconds from media time to presentation time in a track's first edit that shows media (an empty edit before
    /// it delays the track; an edit that starts into the media skips priming or reordering delay), or 0 with none.
    static func presentationOffset(of segments: [AVAssetTrackSegment]) -> Double {
        guard let edit = segments.first(where: { !$0.isEmpty }) else { return 0 }
        return edit.timeMapping.target.start.seconds - edit.timeMapping.source.start.seconds
    }

    /// The video's samples on the package's timeline, laid end to end from 0 in decode order as the segments place them.
    struct VideoTimeline {
        let timescale: CMTimeScale
        private(set) var sampleCount = 0
        /// Where the last sample's decode duration ends, in the timescale.
        private(set) var decodeEnd: Int64 = 0
        private var earliest = Int64.max, latest = Int64.min

        init(timescale: CMTimeScale) { self.timescale = timescale }

        mutating func add(duration: UInt32, compositionTimeOffset: Int32) {
            sampleCount += 1
            earliest = min(earliest, decodeEnd + Int64(compositionTimeOffset))
            latest = max(latest, decodeEnd + Int64(compositionTimeOffset) + Int64(duration))
            decodeEnd += Int64(duration)
        }

        /// Where the package presents its first frame, in seconds: the earliest decode time plus composition offset.
        /// Never before 0. A B-frame stream presents its first frame after its first decode (two frames later in the
        /// device spike's source).
        var firstPresentation: Double {
            sampleCount > 0 && timescale > 0 ? Double(max(earliest, 0)) / Double(timescale) : 0
        }

        /// Where the package stops presenting video, in seconds: the latest decode time plus composition offset plus
        /// duration. A B-frame stream presents its last frame after its last decode ends; without reordering this is
        /// the decode durations' sum. The audio covers to here; EXTINF stays on the decode durations.
        var presentedEnd: Double {
            sampleCount > 0 && timescale > 0 ? Double(max(latest, 0)) / Double(timescale) : 0
        }
    }

    /// What the audio must cover of the video, in seconds on the package's timeline.
    struct VideoSpan {
        /// Where the package presents its first frame, and where it stops presenting its last.
        let start: Double, end: Double
        /// Where each video segment starts, the first at 0.
        let segmentStarts: [Double]
    }

    /// The audio component, its media segments written: the rest of what the package says of it.
    struct AudioComponent {
        let initSegment: Data
        /// Each segment's size in bytes.
        let segmentSizes: [Int]
        let channels: Int
    }

    /// Writes the audio component's media segments into `directory`: the source's sound as one AAC-LC track, encrypted,
    /// placed on the package's timeline and cut to the video's span, which it covers (`AudioPlacer.coversVideo`).
    ///
    /// One AAC-LC track that covers it is packaged as it is. Anything else is mixed and encoded once, as AAC-LC, with
    /// silence where there is no sound, into `directory`, and that file is deleted when this returns or throws:
    /// - several tracks, as a recorder writes one per source;
    /// - audio in another format;
    /// - AAC-LC whose channel configuration states no channel count a playlist may carry: 0 (a program config element
    ///   sets the channels, as Apple's encoder writes a quadraphonic track) or 8 to 15 (11 for 6.1);
    /// - a track that starts after the first presented frame or stops before the video's end;
    /// - a track whose packets are not contiguous: a gap or an overlap of more than a packet.
    ///
    /// Profile v2 needs every segment of each component to name the same span, with the audio's decode times
    /// contiguous (ADR-0055 §4), and sound is never dropped.
    /// - Throws: `unsupportedAudio` when the mix is not AAC-LC of a supported channel count, or even the mix does not
    ///   cover the video.
    static func packageAudio(
        of asset: AVURLAsset, tracks: [AVAssetTrack], into directory: URL, key: Data, iv: Data,
        now: @escaping @Sendable () -> Date, timeOffset: Double, covering video: VideoSpan, progress: PackagingProgress
    ) async throws -> AudioComponent {
        /// The component of `source`'s packets, or nil when they do not cover the video. What it wrote is then replaced:
        /// segments that do cover it are as many.
        func component(of source: AudioSource, timeOffset: Double) throws -> AudioComponent? {
            let writer = FMP4Writer(tracks: [source.config], encryption: .init(keyID: keyID, constantIV: iv), now: now)
            guard let sizes = try writeAudioSegments(
                of: source, writer: writer, into: directory, encryptor: CBCSEncryptor(key: key, iv: iv),
                timeOffset: timeOffset, covering: video, progress: progress) else { return nil }
            return AudioComponent(initSegment: writer.generateInitSegment(), segmentSizes: sizes,
                                  channels: source.channels)
        }
        if tracks.count == 1, let source = try await passThrough(tracks[0], of: asset),
           let component = try component(of: source, timeOffset: timeOffset) {
            return component
        }
        // The mix is not encrypted: it is there only while it is made and packaged.
        let mix = directory.appendingPathComponent("audio.m4a")
        defer { try? FileManager.default.removeItem(at: mix) }
        // It is on the source's timeline, where package time t is at t less the offset.
        let mixed = try await Self.mix(tracks, of: asset, into: mix,
                                       from: CMTime(seconds: video.start - timeOffset, preferredTimescale: 48_000),
                                       through: CMTime(seconds: video.end - timeOffset, preferredTimescale: 48_000),
                                       progress: progress)
        let mixedAsset = AVURLAsset(url: mixed.url)
        guard let track = try await mixedAsset.loadTracks(withMediaType: .audio).first,
              let source = try await passThrough(track, of: mixedAsset) else {
            throw FMP4ProtectionError.unsupportedAudio(
                "mixing the audio did not produce AAC-LC with a channel count a playlist may state")
        }
        // The mix's time 0 is its origin on the source's timeline.
        guard let component = try component(of: source, timeOffset: timeOffset + mixed.origin.seconds) else {
            throw FMP4ProtectionError.unsupportedAudio("the mixed audio does not cover the video")
        }
        return component
    }

    /// Writes `source`'s packets as the audio component's media segments, each encrypted, segment by segment.
    /// - Returns: Each segment's size in bytes, or nil when the packets do not cover the video.
    private static func writeAudioSegments(
        of source: AudioSource, writer: FMP4Writer, into directory: URL, encryptor: CBCSEncryptor, timeOffset: Double,
        covering video: VideoSpan, progress: PackagingProgress
    ) throws -> [Int]? {
        var placer = AudioPlacer(sampleRate: source.sampleRate, video: video)
        var files: SegmentFiles?
        var openSegment = 0
        // Every packet is read, those past the video's end or a gap included: a track that cannot be read is refused.
        try forEachPacket(of: source, timeOffset: timeOffset) { packet, duration, time in
            guard let place = placer.place(duration: duration, at: time), placer.mayCoverVideo else { return }
            if files == nil {
                files = SegmentFiles(.audio, writer: writer, in: directory, decodeTime: place.decodeTime)
            }
            if place.segment > openSegment {
                try files?.closeSegment()
                openSegment = place.segment
            }
            try files?.append(encryptor.encryptAudioSample(packet).encryptedData, duration: duration, isSync: true)
            progress.report(.audio, time / video.end)
        }
        guard placer.coversVideo, var files else { return nil }
        try files.closeSegment()
        return files.sizes
    }

    /// Places audio packets on the package's timeline, one at a time in their order, and tells whether they cover the
    /// video.
    ///
    /// The segments emit the packets end to end from the first one's time (never before 0), at the sample rate: the
    /// audio's decode times are contiguous from segment to segment (ADR-0055 §4). So a packet is cut, grouped into a
    /// segment and checked by where it is emitted, not by its own time, which may differ by jitter, or because the
    /// first packet was moved to 0.
    struct AudioPlacer {
        let sampleRate: UInt32
        let video: VideoSpan
        /// Where the next packet is emitted, at the sample rate; nil before the first.
        private var nextDecodeTime: UInt64?
        /// The last packet placed: its segment, and where it is emitted, in seconds.
        private var last: (segment: Int, emitted: Double, duration: UInt32)?
        /// Whether, so far, the first packet starts in time, every packet is emitted near its own time, and no segment
        /// was passed over without one.
        private(set) var mayCoverVideo = true

        init(sampleRate: UInt32, video: VideoSpan) {
            self.sampleRate = sampleRate
            self.video = video
        }

        /// The segment that emits a packet, and its decode time at the sample rate; nil for a packet outside the
        /// package's span: one that ends before its start, or that would be emitted at the video's end or later. The
        /// first packet is moved to no earlier than 0.
        /// - Parameters:
        ///   - duration: The packet's, at the sample rate.
        ///   - time: The packet's presentation time on the package's timeline, in seconds.
        mutating func place(duration: UInt32, at time: Double) -> (segment: Int, decodeTime: UInt64)? {
            let rate = Double(sampleRate), length = Double(duration) / rate
            guard sampleRate > 0, time + length > 0 else { return nil }
            let time = max(time, 0)
            let decodeTime = nextDecodeTime ?? UInt64((time * rate).rounded())
            nextDecodeTime = decodeTime + UInt64(duration)
            let emitted = Double(decodeTime) / rate
            guard emitted < video.end else { return nil }

            let segment = FMP4RecordingProtectionService.segment(at: emitted, from: last?.segment ?? 0,
                                                                 segmentStarts: video.segmentStarts)
            // The sound may start before the first presented frame, or within a packet after it.
            let isInTime = last != nil || emitted <= max(video.start, 0) + length
            // Jitter within a packet is absorbed; a longer gap or overlap is not contiguous.
            let isContiguous = abs(time - emitted) <= length
            if !isInTime || !isContiguous || segment > last.map({ $0.segment + 1 }) ?? 0 { mayCoverVideo = false }
            last = (segment, emitted, duration)
            return (segment, decodeTime)
        }

        /// Whether the packets placed cover the video's span: each segment emits at least one, the first starts within
        /// its own duration of the first presented frame, the last ends within its own duration of the video's end, and
        /// each is emitted within its own duration of its own time (ADR-0055 §4).
        var coversVideo: Bool {
            guard mayCoverVideo, let last else { return false }
            return last.segment == video.segmentStarts.count - 1
                && last.emitted + 2 * Double(last.duration) / Double(sampleRate) >= video.end
        }
    }

    /// The segment `time` falls in, at or after segment `current`: the last that starts at or before it.
    static func segment(at time: Double, from current: Int, segmentStarts: [Double]) -> Int {
        var segment = current
        while segment + 1 < segmentStarts.count, time >= segmentStarts[segment + 1] { segment += 1 }
        return segment
    }

    /// `track` packaged as it is, when it is AAC-LC whose channel configuration states a channel count a playlist may
    /// carry (`FairPlayPackage.channelCount(ofAudioSpecificConfig:)`); otherwise nil, and the caller mixes it. Not
    /// configuration 0 (a program config element sets the channels) or 8 to 15.
    private static func passThrough(_ track: AVAssetTrack, of asset: AVURLAsset) async throws -> AudioSource? {
        let descriptions = try await track.load(.formatDescriptions)
        guard descriptions.count == 1, let format = descriptions.first,
              CMFormatDescriptionGetMediaSubType(format) == kAudioFormatMPEG4AAC,
              let description = CMAudioFormatDescriptionGetStreamBasicDescription(format)?.pointee,
              description.mSampleRate > 0, description.mChannelsPerFrame > 0,
              let config = audioSpecificConfig(of: format), config.count >= 2, config[config.startIndex] >> 3 == 2,
              let channels = FairPlayPackage.channelCount(ofAudioSpecificConfig: config)
        else { return nil }
        let sampleRate = UInt32(description.mSampleRate)
        return AudioSource(
            asset: asset,
            track: track,
            // Track 1 of the audio component's own init segment (ADR-0055 §5).
            config: .aacAudio(trackID: 1, channelCount: UInt16(description.mChannelsPerFrame),
                              sampleRate: sampleRate, audioSpecificConfig: config),
            sampleRate: sampleRate,
            channels: channels,
            presentationOffset: presentationOffset(of: try await track.load(.segments)))
    }

    /// `tracks` mixed and encoded into an M4A at `url`: each track through its own edits, on the asset's timeline, as
    /// AAC-LC at 48 kHz, stereo when any of them is. The M4A covers `start` to at least `end` on that timeline:
    /// - the mix renders a gap in a track's edits as silence;
    /// - silence is added before the sound when it starts after `start`, which may be before the asset's 0 (a video
    ///   whose edit starts into a group of pictures, whose earlier frames the package keeps and presents);
    /// - and silence is added from where the sound ends to `end`.
    /// - Returns: The M4A, and its origin: where its time 0 is on the asset's timeline, which is where its first sample
    ///   is: the sound's start, or the silence's before it.
    static func mix(_ tracks: [AVAssetTrack], of asset: AVURLAsset, into url: URL, from start: CMTime,
                    through end: CMTime, progress: PackagingProgress = PackagingProgress(nil)) async throws
        -> (url: URL, origin: CMTime) {
        var channels = 1
        for track in tracks {
            for format in try await track.load(.formatDescriptions)
            where (CMAudioFormatDescriptionGetStreamBasicDescription(format)?.pointee.mChannelsPerFrame ?? 1) > 1 {
                channels = 2
            }
        }
        let reader = try AVAssetReader(asset: asset)
        let output = AVAssetReaderAudioMixOutput(audioTracks: tracks, audioSettings: [
            AVFormatIDKey: kAudioFormatLinearPCM, AVSampleRateKey: 48_000, AVNumberOfChannelsKey: channels,
            AVLinearPCMBitDepthKey: 32, AVLinearPCMIsFloatKey: true, AVLinearPCMIsBigEndianKey: false,
            AVLinearPCMIsNonInterleaved: false,
        ])
        reader.add(output)
        let writer = try AVAssetWriter(outputURL: url, fileType: .m4a)
        let input = AVAssetWriterInput(mediaType: .audio, outputSettings: [
            AVFormatIDKey: kAudioFormatMPEG4AAC, AVSampleRateKey: 48_000, AVNumberOfChannelsKey: channels,
            AVEncoderBitRateKey: channels == 1 ? 96_000 : 160_000,
        ])
        input.expectsMediaDataInRealTime = false
        guard writer.canAdd(input) else { throw FMP4ProtectionError.encodingFailed("the audio mix cannot be written") }
        writer.add(input)
        guard reader.startReading() else {
            throw FMP4ProtectionError.readFailed(reader.error?.localizedDescription ?? "audio mix did not start")
        }
        guard writer.startWriting() else {
            throw FMP4ProtectionError.encodingFailed(writer.error?.localizedDescription ?? "audio mix writer")
        }
        defer {
            reader.cancelReading()
            if writer.status == .writing { writer.cancelWriting() }
        }
        writer.startSession(atSourceTime: .zero)
        var origin: CMTime?  // the M4A's time 0 on the asset's timeline: its first sample's time
        // `buffer`, at its time on the asset's timeline less the origin.
        func append(_ buffer: CMSampleBuffer) async throws {
            let buffer = try retimed(buffer, by: origin ?? .zero)
            while !input.isReadyForMoreMediaData {
                guard writer.status == .writing else {
                    throw FMP4ProtectionError.encodingFailed(writer.error?.localizedDescription ?? "audio mix writer")
                }
                try await Task.sleep(nanoseconds: 1_000_000)
            }
            guard input.append(buffer) else {
                throw FMP4ProtectionError.encodingFailed(writer.error?.localizedDescription ?? "audio mix append")
            }
        }
        // `frames` frames of silence from `time` on the asset's timeline, appended in buffers of at most 4,096.
        func appendSilence(frames: CMTimeValue, at time: CMTime, like format: CMFormatDescription) async throws {
            var written: CMTimeValue = 0
            while written < frames {
                let count = min(4_096, frames - written)
                try await append(try silence(frames: Int(count), like: format,
                                             at: time + CMTime(value: written, timescale: 48_000)))
                written += count
            }
        }
        var written = CMTime.zero  // where the last buffer appended ends, on the asset's timeline
        var format: CMFormatDescription?
        while let buffer = autoreleasepool(invoking: { output.copyNextSampleBuffer() }) {
            try Task.checkCancellation()
            let time = CMSampleBufferGetPresentationTimeStamp(buffer)
            progress.report(.audio, (time - start).seconds / (end - start).seconds)
            if origin == nil {
                guard let first = CMSampleBufferGetFormatDescription(buffer) else {
                    throw FMP4ProtectionError.encodingFailed("audio mix without a format")
                }
                // Silence before the sound, when it starts after `start`, ending where the sound starts.
                let lead = max(0, (time - start).convertScale(48_000, method: .roundAwayFromZero).value)
                let leadStart = time - CMTime(value: lead, timescale: 48_000)
                origin = leadStart
                try await appendSilence(frames: lead, at: leadStart, like: first)
            }
            try await append(buffer)
            written = time + CMSampleBufferGetDuration(buffer)
            format = CMSampleBufferGetFormatDescription(buffer)
        }
        guard reader.status == .completed else {
            throw FMP4ProtectionError.readFailed(reader.error?.localizedDescription ?? "audio mix did not finish")
        }
        guard let origin, let format else { throw FMP4ProtectionError.unsupportedAudio("the audio mix is empty") }
        // Silence to `end`, so a sound that stops before the video still covers its span.
        if written < end {
            try await appendSilence(frames: (end - written).convertScale(48_000, method: .roundAwayFromZero).value,
                                    at: written, like: format)
        }
        input.markAsFinished()
        await writer.finishWriting()
        guard writer.status == .completed else {
            throw FMP4ProtectionError.encodingFailed(writer.error?.localizedDescription ?? "audio mix did not finish")
        }
        return (url, origin)
    }

    /// `buffer` with every timestamp `offset` earlier; `buffer` itself when `offset` is zero.
    private static func retimed(_ buffer: CMSampleBuffer, by offset: CMTime) throws -> CMSampleBuffer {
        guard offset != .zero else { return buffer }
        var count = 0
        guard CMSampleBufferGetSampleTimingInfoArray(buffer, entryCount: 0, arrayToFill: nil,
                                                     entriesNeededOut: &count) == noErr, count > 0 else {
            throw FMP4ProtectionError.encodingFailed("audio mix timing")
        }
        var timings = [CMSampleTimingInfo](repeating: CMSampleTimingInfo(), count: count)
        guard CMSampleBufferGetSampleTimingInfoArray(buffer, entryCount: count, arrayToFill: &timings,
                                                     entriesNeededOut: &count) == noErr else {
            throw FMP4ProtectionError.encodingFailed("audio mix timing")
        }
        for index in timings.indices {
            timings[index].presentationTimeStamp = timings[index].presentationTimeStamp - offset
            if timings[index].decodeTimeStamp.isNumeric {
                timings[index].decodeTimeStamp = timings[index].decodeTimeStamp - offset
            }
        }
        var copy: CMSampleBuffer?
        let status = CMSampleBufferCreateCopyWithNewTiming(allocator: nil, sampleBuffer: buffer,
                                                           sampleTimingEntryCount: count, sampleTimingArray: &timings,
                                                           sampleBufferOut: &copy)
        guard status == noErr, let copy else { throw FMP4ProtectionError.encodingFailed("audio mix retiming \(status)") }
        return copy
    }

    /// `frames` frames of silence at `time`, in the linear PCM format of `format`.
    static func silence(frames: Int, like format: CMFormatDescription, at time: CMTime) throws -> CMSampleBuffer {
        guard let description = CMAudioFormatDescriptionGetStreamBasicDescription(format)?.pointee,
              description.mBytesPerFrame > 0 else {
            throw FMP4ProtectionError.encodingFailed("silence needs linear PCM")
        }
        let length = frames * Int(description.mBytesPerFrame)
        var block: CMBlockBuffer?
        var status = CMBlockBufferCreateWithMemoryBlock(
            allocator: nil, memoryBlock: nil, blockLength: length, blockAllocator: nil, customBlockSource: nil,
            offsetToData: 0, dataLength: length, flags: kCMBlockBufferAssureMemoryNowFlag, blockBufferOut: &block)
        guard status == noErr, let block else { throw FMP4ProtectionError.encodingFailed("silence block \(status)") }
        status = CMBlockBufferFillDataBytes(with: 0, blockBuffer: block, offsetIntoDestination: 0, dataLength: length)
        guard status == noErr else { throw FMP4ProtectionError.encodingFailed("silence fill \(status)") }
        var buffer: CMSampleBuffer?
        status = CMAudioSampleBufferCreateReadyWithPacketDescriptions(
            allocator: nil, dataBuffer: block, formatDescription: format, sampleCount: frames,
            presentationTimeStamp: time, packetDescriptions: nil, sampleBufferOut: &buffer)
        guard status == noErr, let buffer else { throw FMP4ProtectionError.encodingFailed("silence buffer \(status)") }
        return buffer
    }

    // MARK: - Limits

    /// Refuses NAL unit lengths other than 4 bytes: the init's avcC declares 4, and the samples are written as the
    /// source has them, so shorter ones would be undecodable.
    static func checkNALLengthSize(_ size: Int) throws {
        guard size == 4 else {
            throw FMP4ProtectionError.packagingFailed(
                "the video's NAL unit lengths are \(size) bytes; profile v2 packages 4-byte lengths only")
        }
    }

    /// The most subsamples a video sample may have: its `senc` entry is 2 bytes plus 6 a subsample, and `saiz` states
    /// that size in one byte (at most 255), so 42.
    static let maxSubsamples = (255 - 2) / 6

    /// Refuses a video sample of more than 42 subsamples (NAL units): its `senc` entry would be larger than `saiz` can
    /// state, which would leave the two disagreeing.
    static func checkSubsampleCount(_ count: Int) throws {
        guard count <= maxSubsamples else {
            throw FMP4ProtectionError.packagingFailed(
                "a video sample has \(count) NAL units; its senc entry would exceed saiz's 255 bytes (at most 42)")
        }
    }

    // MARK: - Segment count

    /// Refuses more than 4,093 segments. A component holds `<id>-segment0.m4s` to `<id>-segment4092.m4s`
    /// (ADR-0055 §2), about six hours 49 minutes at six-second segments.
    static func checkSegmentCount(_ count: Int) throws {
        guard count <= FairPlayPackage.maxSegmentIndex + 1 else {
            throw FMP4ProtectionError.packagingFailed("\(count) segments; profile v2 holds at most 4,093")
        }
    }

    /// The AudioSpecificConfig of an AAC format description: its magic cookie, which is an MPEG-4 ES_Descriptor (the
    /// body of an `esds`, perhaps with the full box's version and flags first) or the bare AudioSpecificConfig.
    static func audioSpecificConfig(of format: CMAudioFormatDescription) -> Data? {
        var size = 0
        guard let cookie = CMAudioFormatDescriptionGetMagicCookie(format, sizeOut: &size), size > 0 else { return nil }
        let bytes = [UInt8](UnsafeRawBufferPointer(start: cookie, count: size))
        return audioSpecificConfig(fromMagicCookie: bytes)
    }

    /// Parses AudioSpecificConfig from raw magic cookie bytes (bare AudioSpecificConfig or MPEG-4 ES_Descriptor).
    /// Follows ISO/IEC 14496-1 §7.2.6.5 field order: `streamDependenceFlag` (0x80), `URL_Flag` (0x40), `OCRstreamFlag` (0x20).
    static func audioSpecificConfig(fromMagicCookie rawBytes: [UInt8]) -> Data? {
        var bytes = rawBytes
        if bytes.count > 4, bytes[0 ..< 4] == [0, 0, 0, 0], bytes[4] == 0x03 { bytes.removeFirst(4) }
        guard bytes.first == 0x03 else { return bytes.isEmpty ? nil : Data(bytes) }
        // ES_Descriptor: ES_ID (2B), flags (1B), then optional fields in ISO/IEC 14496-1 order:
        // 0x80 streamDependenceFlag (2B) -> 0x40 URL_Flag (1B len + len B) -> 0x20 OCRstreamFlag (2B),
        // followed by DecoderConfigDescriptor (tag 4), whose 13 fixed bytes precede DecoderSpecificInfo (tag 5).
        guard let stream = descriptor(bytes, at: 0), stream.tag == 0x03, stream.body.count >= 3 else { return nil }
        let flags = bytes[stream.body.lowerBound + 2]
        var cursor = stream.body.lowerBound + 3
        if flags & 0x80 != 0 {
            cursor += 2
        }
        if flags & 0x40 != 0 {
            guard cursor < stream.body.upperBound else { return nil }
            cursor += 1 + Int(bytes[cursor])
        }
        if flags & 0x20 != 0 {
            cursor += 2
        }
        guard cursor <= stream.body.upperBound else { return nil }
        while cursor < stream.body.upperBound {
            guard let next = descriptor(bytes, at: cursor), next.body.upperBound <= stream.body.upperBound else {
                return nil
            }
            if next.tag == 0x04, next.body.count > 13 {
                var inner = next.body.lowerBound + 13
                while inner < next.body.upperBound {
                    guard let info = descriptor(bytes, at: inner), info.body.upperBound <= next.body.upperBound else {
                        return nil
                    }
                    if info.tag == 0x05 { return Data(bytes[info.body]) }
                    inner = info.body.upperBound
                }
            }
            cursor = next.body.upperBound
        }
        return nil
    }

    /// An MPEG-4 descriptor at `offset`: its tag and its body, whose length is the expandable size (ISO/IEC 14496-1).
    private static func descriptor(_ bytes: [UInt8], at offset: Int) -> (tag: UInt8, body: Range<Int>)? {
        guard offset < bytes.count else { return nil }
        var length = 0, cursor = offset + 1
        for _ in 0 ..< 4 {
            guard cursor < bytes.count else { return nil }
            let byte = bytes[cursor]
            cursor += 1
            length = length << 7 | Int(byte & 0x7F)
            if byte & 0x80 == 0 { break }
        }
        guard cursor + length <= bytes.count else { return nil }
        return (bytes[offset], cursor ..< cursor + length)
    }

    /// Reads every AAC packet of the audio track, in order, calling `body` with its bytes, its duration at the sample
    /// rate and its presentation time plus `timeOffset`, in seconds. A sample buffer of compressed audio holds several
    /// packets; each is its own sample.
    private static func forEachPacket(of source: AudioSource, timeOffset: Double,
                                      _ body: (_ packet: Data, _ duration: UInt32, _ time: Double) throws -> Void) throws {
        let reader = try AVAssetReader(asset: source.asset)
        let output = AVAssetReaderTrackOutput(track: source.track, outputSettings: nil)
        reader.add(output)
        guard reader.startReading() else {
            throw FMP4ProtectionError.readFailed(reader.error?.localizedDescription ?? "audio reader did not start")
        }
        defer { reader.cancelReading() }
        while try autoreleasepool(invoking: {
            try Task.checkCancellation()
            guard let buffer = output.copyNextSampleBuffer() else { return false }
            let count = CMSampleBufferGetNumSamples(buffer)
            guard count > 0, let block = CMSampleBufferGetDataBuffer(buffer) else { return true }
            var bytes = [UInt8](repeating: 0, count: CMBlockBufferGetDataLength(block))
            guard CMBlockBufferCopyDataBytes(block, atOffset: 0, dataLength: bytes.count,
                                             destination: &bytes) == noErr else {
                throw FMP4ProtectionError.readFailed("audio sample data")
            }
            // One size or one timing entry stands for every packet of the buffer.
            var sizes = [Int](repeating: 0, count: count), sizeEntries = 0
            guard CMSampleBufferGetSampleSizeArray(buffer, entryCount: count, arrayToFill: &sizes,
                                                   entriesNeededOut: &sizeEntries) == noErr else {
                throw FMP4ProtectionError.readFailed("audio packet sizes")
            }
            if sizeEntries == 1 { sizes = Array(repeating: sizes[0], count: count) }
            var timings = [CMSampleTimingInfo](repeating: CMSampleTimingInfo(), count: count), timingEntries = 0
            guard CMSampleBufferGetSampleTimingInfoArray(buffer, entryCount: count, arrayToFill: &timings,
                                                         entriesNeededOut: &timingEntries) == noErr else {
                throw FMP4ProtectionError.readFailed("audio packet timing")
            }
            if timingEntries == 1 {
                // One entry: the first packet's time, and every packet's duration.
                timings = (0 ..< count).map { index in
                    var timing = timings[0]
                    timing.presentationTimeStamp = timings[0].presentationTimeStamp
                        + CMTimeMultiply(timings[0].duration, multiplier: Int32(index))
                    return timing
                }
            }
            guard sizes.reduce(0, +) == bytes.count else {
                throw FMP4ProtectionError.readFailed("audio packet sizes do not cover the buffer")
            }
            var offset = 0
            for index in 0 ..< count {
                let packet = Data(bytes[offset ..< offset + sizes[index]])
                offset += sizes[index]
                let duration = timings[index].duration, time = timings[index].presentationTimeStamp
                guard duration.isNumeric, duration.value > 0, time.isNumeric else {
                    throw FMP4ProtectionError.readFailed("audio packet without a duration or a time")
                }
                try body(packet, UInt32((duration.seconds * Double(source.sampleRate)).rounded()),
                         time.seconds + source.presentationOffset + timeOffset)
            }
            return true
        }) {}
        guard reader.status == .completed else {
            throw FMP4ProtectionError.readFailed(reader.error?.localizedDescription ?? "audio reader did not finish")
        }
    }

    // MARK: - Segmentation

    /// A sample's duration (in the track timescale) and whether it is a sync sample.
    struct SegmentSample: Equatable {
        let duration: UInt32
        let isSync: Bool
    }

    /// Cuts the samples into media segments as they come. Each segment opens on a sync
    /// sample, as `#EXT-X-INDEPENDENT-SEGMENTS` promises: a segment closes at
    /// whichever sync sample lands nearer `targetDuration`, the first at or
    /// past it or the last short of it (if at least half way), so a keyframe
    /// a few ticks early does not stretch the segment a whole GOP.
    struct Segmenter {
        let targetDuration: UInt64
        /// The open segment's samples, and their duration.
        private var count = 0, accumulated: UInt64 = 0
        /// The same up to its last sync sample before the target.
        private var shortOfTarget: (count: Int, accumulated: UInt64)?

        init(targetDuration: UInt64) { self.targetDuration = targetDuration }

        /// Adds the next sample.
        /// - Returns: The segments that close before it, first to last, as how many samples each takes from the open
        ///   segment's start.
        mutating func add(_ sample: SegmentSample) -> [Int] {
            var closed: [Int] = []
            while count > 0, sample.isSync {
                if accumulated < targetDuration {
                    shortOfTarget = (count, accumulated)
                    break
                }
                if let earlier = shortOfTarget, earlier.accumulated * 2 >= targetDuration,
                   targetDuration - earlier.accumulated < accumulated - targetDuration {
                    // Close at the earlier one, then weigh this sample again in the new segment.
                    closed.append(earlier.count)
                    count -= earlier.count
                    accumulated -= earlier.accumulated
                    shortOfTarget = nil
                    continue
                }
                closed.append(count)
                count = 0
                accumulated = 0
                shortOfTarget = nil
            }
            count += 1
            accumulated += UInt64(sample.duration)
            return closed
        }
    }

    /// `#EXT-X-TARGETDURATION` for segments that end at sync samples, not at
    /// 6 s. RFC 8216: every EXTINF, rounded to the nearest integer, at most the
    /// target; at least 1.
    static func targetDuration(forSegmentDurations durations: [Double]) -> Int {
        max(1, Int((durations.max() ?? 0).rounded()))
    }

    // MARK: - Private Helpers

    /// Result of extracting H.264 parameters from format description
    struct H264Parameters {
        let sps: [Data]
        let pps: [Data]
        let nalLengthSize: Int  // 1, 2, or 4 bytes
    }

    static func extractParameterSets(from formatDesc: CMFormatDescription) -> H264Parameters? {
        guard let extensions = CMFormatDescriptionGetExtensions(formatDesc) as? [String: Any],
              let sampleDescriptionExtensions = extensions["SampleDescriptionExtensionAtoms"] as? [String: Any],
              let avcCData = sampleDescriptionExtensions["avcC"] as? Data
        else {
            return nil
        }

        // Parse avcC to extract SPS/PPS and NAL length size (safe for non-zero Data.startIndex slices)
        // Format: configVersion(1) + profile(1) + compatibility(1) + level(1) + lengthSizeMinusOne(1)
        //         + numSPS(1) + [spsLen(2) + sps]* + numPPS(1) + [ppsLen(2) + pps]*
        let bytes = [UInt8](avcCData)
        guard bytes.count >= 8 else { return nil }

        // Extract NAL length size from byte 4 (lower 2 bits + 1)
        // Values: 0 → 1 byte, 1 → 2 bytes, 3 → 4 bytes
        let lengthSizeMinusOne = Int(bytes[4] & 0x03)
        let nalLengthSize = lengthSizeMinusOne + 1

        var sps: [Data] = []
        var pps: [Data] = []
        var offset = 5  // Skip header (configVersion + profile + compatibility + level + lengthSizeMinusOne)

        // Number of SPS (lower 5 bits)
        let numSPS = Int(bytes[offset] & 0x1F)
        offset += 1

        for _ in 0..<numSPS {
            guard offset + 2 <= bytes.count else { break }
            let spsLen = Int(bytes[offset]) << 8 | Int(bytes[offset + 1])
            offset += 2
            guard offset + spsLen <= bytes.count else { break }
            sps.append(Data(bytes[offset..<(offset + spsLen)]))
            offset += spsLen
        }

        guard offset < bytes.count else {
            return sps.isEmpty ? nil : H264Parameters(sps: sps, pps: pps, nalLengthSize: nalLengthSize)
        }

        let numPPS = Int(bytes[offset])
        offset += 1

        for _ in 0..<numPPS {
            guard offset + 2 <= bytes.count else { break }
            let ppsLen = Int(bytes[offset]) << 8 | Int(bytes[offset + 1])
            offset += 2
            guard offset + ppsLen <= bytes.count else { break }
            pps.append(Data(bytes[offset..<(offset + ppsLen)]))
            offset += ppsLen
        }

        return sps.isEmpty ? nil : H264Parameters(sps: sps, pps: pps, nalLengthSize: nalLengthSize)
    }

    /// Legacy profile v2 metadata. This historical plaintext base64 in encryptedMetadata is NOT standard OpenTDF.
    /// The key-envelope profile never calls this helper. No legacy reader decides anything from it
    /// (ADR-0047 §2 in arkavo-ios). It names the master playlist for players that look the playlist up. Its
    /// `assetId` and `contentKeyId` are both `policyID`, the policy's `uuid`.
    private func addFMP4Metadata(
        to manifestData: Data,
        policyID: String,
        playlistFilename: String
    ) throws -> Data {
        // Parse existing manifest
        guard var manifest = try JSONSerialization.jsonObject(with: manifestData) as? [String: Any] else {
            throw FMP4ProtectionError.manifestParsingFailed
        }

        let protectedAtTimestamp = ISO8601DateFormatter().string(from: variables.now())

        // Create fMP4 metadata (unencrypted, just base64-encoded)
        let fmp4Meta: [String: Any] = [
            "type": "fmp4-fairplay",
            "assetId": policyID,
            "contentKeyId": policyID,
            "playlistFilename": playlistFilename,
            "encryption": "cbcs-1-9",
            "protectedAt": protectedAtTimestamp
        ]

        // Encode metadata as base64 JSON
        let metadataJSON = try JSONSerialization.data(withJSONObject: fmp4Meta, options: [.sortedKeys])
        let metadataBase64 = metadataJSON.base64EncodedString()

        // Add encryptedMetadata to the first key access object (per TDF spec)
        if var encInfo = manifest["encryptionInformation"] as? [String: Any],
           var keyAccessArray = encInfo["keyAccess"] as? [[String: Any]],
           !keyAccessArray.isEmpty {
            keyAccessArray[0]["encryptedMetadata"] = metadataBase64
            encInfo["keyAccess"] = keyAccessArray
            manifest["encryptionInformation"] = encInfo
        }

        // Add top-level meta section (required by IrohContentService). Both ids are
        // the policy uuid, which is also the key URIs' uuid.
        manifest["meta"] = [
            "assetId": policyID,
            "contentKeyId": policyID,
            "protectedAt": protectedAtTimestamp
        ]

        // Re-serialize
        return try JSONSerialization.data(withJSONObject: manifest, options: [.sortedKeys])
    }

    // MARK: - Archive

    /// The largest archive a ZIP without ZIP64 can describe: every size and offset in it is 32 bits.
    static let maxArchiveSize = UInt64(UInt32.max)

    /// The exact size of the stored ZIP of `entries` that `createTDFArchive` writes: for each entry its local header (30
    /// bytes), name and data, then for each its central directory entry (46 bytes) and name, then the end record (22
    /// bytes). No extra fields, comments or data descriptors.
    static func archiveSize(entries: [(name: String, size: Int)]) -> UInt64 {
        entries.reduce(22) { total, entry in
            total + 30 + 46 + 2 * UInt64(entry.name.utf8.count) + UInt64(max(entry.size, 0))
        }
    }

    /// Refuses an archive larger than a ZIP without ZIP64 can describe (4,294,967,295 bytes). At or below it, no size,
    /// offset or count in the archive is 0xFFFFFFFF, which a reader would take for ZIP64.
    static func checkArchiveSize(_ size: UInt64) throws {
        guard size <= maxArchiveSize else {
            throw FMP4ProtectionError.packagingFailed(
                "the archive would be \(size) bytes; a ZIP without ZIP64 holds at most 4,294,967,295")
        }
    }

    static func fileSize(_ url: URL) throws -> Int {
        guard let size = try url.resourceValues(forKeys: [.fileSizeKey]).fileSize else {
            throw FMP4ProtectionError.packagingFailed("the size of \(url.lastPathComponent) is unknown")
        }
        return size
    }

    /// A stored ZIP of `manifest.json` (`manifestData`), then each of `entryNames`, read from `tempDir`, in order.
    /// - Parameter entrySize: An entry's size, before it is read (the file's size on disk).
    /// - Throws: `packagingFailed` when the archive would be larger than 4,294,967,295 bytes (`archiveSize`), before any
    ///   entry is read.
    static func createTDFArchive(
        tempDir: URL,
        manifestData: Data,
        entryNames: [String],
        entrySize: (URL) throws -> Int = fileSize
    ) throws -> Data {
        var archive = Data()
        archive.reserveCapacity(try checkedArchiveSize(tempDir: tempDir, manifestData: manifestData,
                                                       entryNames: entryNames, entrySize: entrySize))
        try writeTDFArchive(tempDir: tempDir, manifestData: manifestData, entryNames: entryNames) { archive.append($0) }
        return archive
    }

    /// The archive's size, from its entries' sizes: nothing is read for an archive a ZIP cannot hold.
    static func checkedArchiveSize(tempDir: URL, manifestData: Data, entryNames: [String],
                                   entrySize: (URL) throws -> Int = fileSize) throws -> Int {
        let sizes = try entryNames.map { (name: $0, size: try entrySize(tempDir.appendingPathComponent($0))) }
        let size = archiveSize(entries: [(FairPlayPackage.manifestName, manifestData.count)] + sizes)
        try checkArchiveSize(size)
        return Int(size)
    }

    /// Hands `output` the bytes of `createTDFArchive`'s archive, in order and in pieces, holding one piece at a time.
    /// Each entry is read twice, first for the CRC-32 and size its header states before its data.
    /// - Parameter removingEntries: Deletes each entry's file once it is in the archive, so that the two never take the
    ///   space of two archives.
    static func writeTDFArchive(
        tempDir: URL,
        manifestData: Data,
        entryNames: [String],
        removingEntries: Bool = false,
        to output: (Data) throws -> Void
    ) throws {
        // Within the ceiling every field fits; a conversion that does not is a failure, never a trap.
        func field32(_ value: Int) throws -> UInt32 {
            guard let field = UInt32(exactly: value) else {
                throw FMP4ProtectionError.packagingFailed("\(value) does not fit a ZIP field")
            }
            return field
        }
        func field16(_ value: Int) throws -> UInt16 {
            guard let field = UInt16(exactly: value) else {
                throw FMP4ProtectionError.packagingFailed("\(value) does not fit a ZIP field")
            }
            return field
        }

        var written = 0  // the archive's bytes so far
        func write(_ data: Data) throws {
            try output(data)
            written += data.count
        }
        var centralDirectory = Data()
        let totalEntryCount = 1 + entryNames.count

        func appendEntry(name: String, data: EntryData) throws {
            let localOffset = try field32(written)
            var checksum = CRC32()
            try data.read { checksum.update($0) }

            var localHeader = Data()
            localHeader.append(contentsOf: [0x50, 0x4B, 0x03, 0x04]) // Signature
            localHeader.append(contentsOf: [0x14, 0x00])            // Version needed (2.0)
            localHeader.append(contentsOf: [0x00, 0x00])            // General purpose bit flag
            localHeader.append(contentsOf: [0x00, 0x00])            // Compression method (store)
            localHeader.append(contentsOf: [0x00, 0x00])            // Last mod time
            localHeader.append(contentsOf: [0x00, 0x00])            // Last mod date

            let crc = checksum.value
            localHeader.append(crc.littleEndianData)

            let size = try field32(checksum.count)
            localHeader.append(size.littleEndianData)
            localHeader.append(size.littleEndianData)

            let filenameData = Data(name.utf8)
            let filenameLength = try field16(filenameData.count)
            localHeader.append(filenameLength.littleEndianData)
            localHeader.append(contentsOf: [0x00, 0x00])            // Extra field length
            localHeader.append(filenameData)

            try write(localHeader)
            let dataOffset = written
            try data.read(write)
            guard written - dataOffset == checksum.count else {
                throw FMP4ProtectionError.packagingFailed("\(name) changed while it was archived")
            }

            var cdEntry = Data()
            cdEntry.append(contentsOf: [0x50, 0x4B, 0x01, 0x02]) // Signature
            cdEntry.append(contentsOf: [0x14, 0x00])            // Version made by
            cdEntry.append(contentsOf: [0x14, 0x00])            // Version needed
            cdEntry.append(contentsOf: [0x00, 0x00])            // General purpose bit flag
            cdEntry.append(contentsOf: [0x00, 0x00])            // Compression method
            cdEntry.append(contentsOf: [0x00, 0x00])            // Last mod time
            cdEntry.append(contentsOf: [0x00, 0x00])            // Last mod date
            cdEntry.append(crc.littleEndianData)
            cdEntry.append(size.littleEndianData)
            cdEntry.append(size.littleEndianData)
            cdEntry.append(filenameLength.littleEndianData)
            cdEntry.append(contentsOf: [0x00, 0x00])            // Extra field length
            cdEntry.append(contentsOf: [0x00, 0x00])            // Comment length
            cdEntry.append(contentsOf: [0x00, 0x00])            // Disk number start
            cdEntry.append(contentsOf: [0x00, 0x00])            // Internal file attributes
            cdEntry.append(contentsOf: [0x00, 0x00, 0x00, 0x00]) // External file attributes
            cdEntry.append(localOffset.littleEndianData)       // Relative offset
            cdEntry.append(filenameData)

            centralDirectory.append(cdEntry)
        }

        // Write manifest first, then stream each media/envelope entry one at a time
        try appendEntry(name: FairPlayPackage.manifestName, data: .memory(manifestData))
        for name in entryNames {
            let url = tempDir.appendingPathComponent(name)
            let file = try FileHandle(forReadingFrom: url)
            defer { try? file.close() }
            try appendEntry(name: name, data: .file(file))
            if removingEntries { try? FileManager.default.removeItem(at: url) }
        }

        let cdOffset = written
        try write(centralDirectory)

        // End of central directory
        var eocd = Data()
        eocd.append(contentsOf: [0x50, 0x4B, 0x05, 0x06]) // Signature
        eocd.append(contentsOf: [0x00, 0x00])            // Disk number
        eocd.append(contentsOf: [0x00, 0x00])            // CD start disk
        eocd.append(try field16(totalEntryCount).littleEndianData)
        eocd.append(try field16(totalEntryCount).littleEndianData)
        eocd.append(try field32(centralDirectory.count).littleEndianData)
        eocd.append(try field32(cdOffset).littleEndianData)
        eocd.append(contentsOf: [0x00, 0x00])            // Comment length

        try write(eocd)
    }

    /// An archive entry's data, to be read from its start as often as asked.
    private enum EntryData {
        case memory(Data)
        case file(FileHandle)

        func read(_ body: (Data) throws -> Void) throws {
            switch self {
            case let .memory(data):
                try body(data)
            case let .file(file):
                try file.seek(toOffset: 0)
                try file.forEachPiece(body)
            }
        }
    }

    private static let crcTable: [UInt32] = makeCRCTable()

    /// Simple CRC-32 implementation using cached lookup table
    private struct CRC32 {
        private var register: UInt32 = 0xFFFFFFFF
        /// The number of bytes added.
        private(set) var count = 0

        var value: UInt32 { ~register }

        mutating func update(_ data: Data) {
            var crc = register
            crcTable.withUnsafeBufferPointer { table in
                data.withUnsafeBytes { bytes in
                    for byte in bytes { crc = table[Int((crc ^ UInt32(byte)) & 0xFF)] ^ (crc >> 8) }
                }
            }
            register = crc
            count += data.count
        }
    }

    private static func makeCRCTable() -> [UInt32] {
        var table = [UInt32](repeating: 0, count: 256)
        for n in 0..<256 {
            var c = UInt32(n)
            for _ in 0..<8 {
                if c & 1 != 0 {
                    c = 0xEDB88320 ^ (c >> 1)
                } else {
                    c >>= 1
                }
            }
            table[n] = c
        }
        return table
    }
}

// MARK: - Extension for little-endian data

private extension UInt16 {
    var littleEndianData: Data {
        var value = self.littleEndian
        return Data(bytes: &value, count: 2)
    }
}

private extension UInt32 {
    var littleEndianData: Data {
        var value = self.littleEndian
        return Data(bytes: &value, count: 4)
    }
}

// MARK: - Errors

/// fMP4 recording protection errors
public enum FMP4ProtectionError: Error, LocalizedError {
    case noVideoTrack
    case noFormatDescription
    case noParameterSets
    case encodingFailed(String)
    case packagingFailed(String)
    case manifestParsingFailed
    case readFailed(String)
    /// Sound that could not be made into profile v2's audio component, one AAC-LC track covering the video: refused
    /// rather than dropped.
    case unsupportedAudio(String)

    public var errorDescription: String? {
        switch self {
        case .noVideoTrack:
            "No video track found in source"
        case .noFormatDescription:
            "No format description in video track"
        case .noParameterSets:
            "Could not extract SPS/PPS from video"
        case let .encodingFailed(reason):
            "fMP4 encoding failed: \(reason)"
        case let .packagingFailed(reason):
            "TDF packaging failed: \(reason)"
        case .manifestParsingFailed:
            "Failed to parse manifest JSON"
        case let .readFailed(reason):
            "Reading the source video failed: \(reason)"
        case let .unsupportedAudio(reason):
            "The source's audio cannot be protected: \(reason)"
        }
    }
}
