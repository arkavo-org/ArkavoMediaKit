import AVFoundation
import Foundation
@testable import ArkavoMediaKit

/// A `.mov` written from fixed bytes, without an encoder: its samples are the same on every machine and system, and one
/// of hundreds of megabytes takes a moment to make. Nothing can decode it.
///
/// The video is 30 fps H.264 under `H264TestStream`'s parameter sets: real slice headers, then filler. The sound is
/// AAC-LC packets of filler, 48 kHz mono.
struct FixedMovie {
    enum Failure: Error { case status(OSStatus), rejected }

    /// The number of video samples, a thirtieth of a second each.
    var frames: Int
    /// The samples from one sync sample to the next.
    var keyFrameInterval = 30
    /// Whether the samples are out of order, as with B-frames: after each sync sample, a frame decodes before the one it
    /// follows (0, 2, 1, 4, 3, …), and every frame is presented one frame's time after its place.
    var reordersFrames = false
    /// A video sample's bytes, its 4-byte length included. Sizes vary by up to a quarter below it.
    var frameSize = 400
    /// The AAC packets, 1,024 frames each; none: no audio track.
    var audioPackets = 0

    func write(to url: URL) async throws {
        let writer = try AVAssetWriter(outputURL: url, fileType: .mov)
        let videoFormat = try Self.videoFormat(), audioFormat = try Self.audioFormat()
        let video = AVAssetWriterInput(mediaType: .video, outputSettings: nil, sourceFormatHint: videoFormat)
        video.mediaTimeScale = 600
        let audio = AVAssetWriterInput(mediaType: .audio, outputSettings: nil, sourceFormatHint: audioFormat)
        for input in audioPackets > 0 ? [video, audio] : [video] {
            input.expectsMediaDataInRealTime = false
            guard writer.canAdd(input) else { throw Failure.rejected }
            writer.add(input)
        }
        guard writer.startWriting() else { throw writer.error ?? Failure.rejected }
        writer.startSession(atSourceTime: .zero)

        var frame = 0, packet = 0
        while frame < frames || packet < audioPackets {
            try Task.checkCancellation()
            guard writer.status == .writing else { throw writer.error ?? Failure.rejected }
            var isWaiting = true
            if frame < frames, video.isReadyForMoreMediaData {
                guard video.append(try sample(frame, videoFormat)) else { throw writer.error ?? Failure.rejected }
                frame += 1
                if frame == frames { video.markAsFinished() }
                isWaiting = false
            }
            if packet < audioPackets, audio.isReadyForMoreMediaData {
                guard audio.append(try Self.packet(packet, audioFormat)) else { throw writer.error ?? Failure.rejected }
                packet += 1
                if packet == audioPackets { audio.markAsFinished() }
                isWaiting = false
            }
            if isWaiting { try await Task.sleep(nanoseconds: 1_000_000) }
        }
        await writer.finishWriting()
        guard writer.status == .completed else { throw writer.error ?? Failure.rejected }
    }

    private func sample(_ frame: Int, _ format: CMFormatDescription) throws -> CMSampleBuffer {
        let isSync = frame % keyFrameInterval == 0
        let count = frameSize - 4 - frame * 7_919 % max(1, frameSize / 4)
        let slice = H264TestStream.slice(isIDR: isSync, count: count, filler: UInt8(truncatingIfNeeded: frame &* 31 &+ 7))
        let presented = CMTime(value: CMTimeValue(presentationIndex(frame)), timescale: 30)
        let buffer = try Self.buffer(UInt32(count).bigEndianData + slice, format, at: presented,
                                     decodedAt: reordersFrames ? CMTime(value: CMTimeValue(frame), timescale: 30) : .invalid,
                                     duration: CMTime(value: 1, timescale: 30))
        if !isSync, let attachments = CMSampleBufferGetSampleAttachmentsArray(buffer, createIfNecessary: true) {
            CFDictionarySetValue(unsafeBitCast(CFArrayGetValueAtIndex(attachments, 0), to: CFMutableDictionary.self),
                                 Unmanaged.passUnretained(kCMSampleAttachmentKey_NotSync).toOpaque(),
                                 Unmanaged.passUnretained(kCFBooleanTrue).toOpaque())
        }
        return buffer
    }

    /// When the sample decoded `frame`th is presented, in frames.
    private func presentationIndex(_ frame: Int) -> Int {
        guard reordersFrames else { return frame }
        let index = frame % keyFrameInterval
        if index == 0 { return frame + 1 }
        if index % 2 == 0 { return frame }
        let isLast = index + 1 == keyFrameInterval || frame + 1 == frames
        return isLast ? frame + 1 : frame + 2
    }

    private static func packet(_ index: Int, _ format: CMFormatDescription) throws -> CMSampleBuffer {
        try buffer(Data(repeating: UInt8(truncatingIfNeeded: index &* 13 &+ 5), count: 150 + index % 90), format,
                   at: CMTime(value: CMTimeValue(index * 1_024), timescale: 48_000),
                   duration: CMTime(value: 1_024, timescale: 48_000))
    }

    private static func buffer(_ bytes: Data, _ format: CMFormatDescription, at time: CMTime,
                               decodedAt decodeTime: CMTime = .invalid, duration: CMTime) throws -> CMSampleBuffer {
        var block: CMBlockBuffer?, buffer: CMSampleBuffer?, size = bytes.count
        try check(CMBlockBufferCreateWithMemoryBlock(
            allocator: nil, memoryBlock: nil, blockLength: size, blockAllocator: nil, customBlockSource: nil,
            offsetToData: 0, dataLength: size, flags: kCMBlockBufferAssureMemoryNowFlag, blockBufferOut: &block))
        guard let block else { throw Failure.rejected }
        try check(bytes.withUnsafeBytes {
            CMBlockBufferReplaceDataBytes(with: $0.baseAddress!, blockBuffer: block, offsetIntoDestination: 0,
                                          dataLength: size)
        })
        var timing = CMSampleTimingInfo(duration: duration, presentationTimeStamp: time, decodeTimeStamp: decodeTime)
        try check(CMSampleBufferCreateReady(
            allocator: nil, dataBuffer: block, formatDescription: format, sampleCount: 1, sampleTimingEntryCount: 1,
            sampleTimingArray: &timing, sampleSizeEntryCount: 1, sampleSizeArray: &size, sampleBufferOut: &buffer))
        guard let buffer else { throw Failure.rejected }
        return buffer
    }

    private static func videoFormat() throws -> CMFormatDescription {
        var format: CMFormatDescription?
        let sps = [UInt8](H264TestStream.sps), pps = [UInt8](H264TestStream.pps)
        try sps.withUnsafeBufferPointer { sps in
            try pps.withUnsafeBufferPointer { pps in
                try check(CMVideoFormatDescriptionCreateFromH264ParameterSets(
                    allocator: nil, parameterSetCount: 2, parameterSetPointers: [sps.baseAddress!, pps.baseAddress!],
                    parameterSetSizes: [sps.count, pps.count], nalUnitHeaderLength: 4, formatDescriptionOut: &format))
            }
        }
        guard let format else { throw Failure.rejected }
        return format
    }

    private static func audioFormat() throws -> CMFormatDescription {
        var description = AudioStreamBasicDescription(
            mSampleRate: 48_000, mFormatID: kAudioFormatMPEG4AAC, mFormatFlags: 0, mBytesPerPacket: 0,
            mFramesPerPacket: 1_024, mBytesPerFrame: 0, mChannelsPerFrame: 1, mBitsPerChannel: 0, mReserved: 0)
        // An ES_Descriptor (ISO/IEC 14496-1) of AAC-LC, 48 kHz, one channel: AudioSpecificConfig 11 88.
        let cookie: [UInt8] = [0x03, 0x19, 0, 0, 0, 0x04, 0x11, 0x40, 0x15] + [UInt8](repeating: 0, count: 11)
            + [0x05, 0x02, 0x11, 0x88, 0x06, 0x01, 0x02]
        var format: CMAudioFormatDescription?
        try check(CMAudioFormatDescriptionCreate(
            allocator: nil, asbd: &description, layoutSize: 0, layout: nil, magicCookieSize: cookie.count,
            magicCookie: cookie, extensions: nil, formatDescriptionOut: &format))
        guard let format else { throw Failure.rejected }
        return format
    }

    private static func check(_ status: OSStatus) throws {
        guard status == noErr else { throw Failure.status(status) }
    }
}
