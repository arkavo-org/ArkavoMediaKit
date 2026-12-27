import CoreMedia
import Foundation
@testable import ArkavoMediaKit

/// The packager cuts, places and measures samples one at a time, as they come. These run those steps over whole arrays,
/// the way the tests state their cases.
extension FMP4RecordingProtectionService {
    typealias Packet = (sample: FMP4Writer.Sample, time: Double)

    /// The sample indexes of each media segment (`Segmenter`).
    static func segmentRanges(for samples: [SegmentSample], targetDuration: UInt64) -> [Range<Int>] {
        var segmenter = Segmenter(targetDuration: targetDuration)
        var ranges: [Range<Int>] = [], start = 0
        for sample in samples {
            for count in segmenter.add(sample) {
                ranges.append(start ..< start + count)
                start += count
            }
        }
        if start < samples.count { ranges.append(start ..< samples.count) }
        return ranges
    }

    static func firstPresentation(of samples: [FMP4Writer.Sample], timescale: CMTimeScale) -> Double {
        timeline(of: samples, timescale: timescale).firstPresentation
    }

    static func presentedEnd(of samples: [FMP4Writer.Sample], timescale: CMTimeScale) -> Double {
        timeline(of: samples, timescale: timescale).presentedEnd
    }

    private static func timeline(of samples: [FMP4Writer.Sample], timescale: CMTimeScale) -> VideoTimeline {
        var timeline = VideoTimeline(timescale: timescale)
        for sample in samples {
            timeline.add(duration: sample.duration, compositionTimeOffset: sample.compositionTimeOffset)
        }
        return timeline
    }

    /// The packets the package keeps of a video that ends at `end`, the first moved to no earlier than 0
    /// (`AudioPlacer`).
    static func trim(_ packets: [Packet], sampleRate: UInt32, to end: Double) -> [Packet] {
        var placer = AudioPlacer(sampleRate: sampleRate, video: VideoSpan(start: 0, end: end, segmentStarts: [0]))
        return packets.compactMap { packet in
            placer.place(duration: packet.sample.duration, at: packet.time).map { _ in
                (packet.sample, max(packet.time, 0))
            }
        }
    }

    static func covers(_ packets: [Packet], sampleRate: UInt32, segmentStarts: [Double], start: Double,
                       end: Double) -> Bool {
        var placer = AudioPlacer(sampleRate: sampleRate,
                                 video: VideoSpan(start: start, end: end, segmentStarts: segmentStarts))
        for packet in packets { _ = placer.place(duration: packet.sample.duration, at: packet.time) }
        return placer.coversVideo
    }

    /// The indexes of each segment's packets, and the segment's decode time, for packets that `trim` returned.
    static func audioSegments(_ packets: [Packet], sampleRate: UInt32,
                              segmentStarts: [Double]) -> (ranges: [Range<Int>], decodeTimes: [UInt64]) {
        var placer = AudioPlacer(sampleRate: sampleRate,
                                 video: VideoSpan(start: 0, end: .infinity, segmentStarts: segmentStarts))
        let places = packets.compactMap { placer.place(duration: $0.sample.duration, at: $0.time) }
        let ranges = segmentStarts.indices.map { segment in
            let start = places.firstIndex { $0.segment >= segment } ?? places.count
            return start ..< (places.firstIndex { $0.segment > segment } ?? places.count)
        }
        return (ranges, ranges.map { $0.isEmpty ? 0 : places[$0.lowerBound].decodeTime })
    }

    /// The indexes of each segment's start times (`segment(at:from:segmentStarts:)`).
    static func audioRanges(startTimes: [Double], segmentStarts: [Double]) -> [Range<Int>] {
        var current = 0
        let segments = startTimes.map { time in
            current = segment(at: time, from: current, segmentStarts: segmentStarts)
            return current
        }
        return segmentStarts.indices.map { segment in
            let start = segments.firstIndex { $0 >= segment } ?? segments.count
            return start ..< (segments.firstIndex { $0 > segment } ?? segments.count)
        }
    }

    /// The decode time of the first packet of each of `ranges`.
    static func audioDecodeTimes(_ packets: [Packet], ranges: [Range<Int>], sampleRate: UInt32) -> [UInt64] {
        var placer = AudioPlacer(sampleRate: sampleRate, video: VideoSpan(start: 0, end: .infinity, segmentStarts: [0]))
        let places = packets.compactMap { placer.place(duration: $0.sample.duration, at: $0.time) }
        return ranges.map { places[$0.lowerBound].decodeTime }
    }
}
