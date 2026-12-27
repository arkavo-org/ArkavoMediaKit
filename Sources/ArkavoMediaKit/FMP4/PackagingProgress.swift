import Foundation
import Synchronization

/// Tells a caller how much of a package is made, as a fraction that rises to 1.
final class PackagingProgress: Sendable {
    /// What the work spends its time on, in order, each with its rough share of it. The fraction jumps over a step that a
    /// package does without.
    enum Step {
        case video, audio, digests, archive

        var range: ClosedRange<Double> {
            switch self {
            case .video: 0 ... 0.35
            case .audio: 0.35 ... 0.45
            case .digests: 0.45 ... 0.55
            case .archive: 0.55 ... 1
            }
        }
    }

    /// The least the fraction rises between two calls.
    private static let step = 0.005

    private let handler: (@Sendable (Double) -> Void)?
    private let reported = Mutex(0.0)

    init(_ handler: (@Sendable (Double) -> Void)?) { self.handler = handler }

    /// Reports that `fraction` of `step` is done. A fraction that does not rise is not reported, nor one of 1, which
    /// `finish` reports.
    func report(_ step: Step, _ fraction: Double) {
        guard let handler, fraction.isFinite else { return }
        let range = step.range
        let value = range.lowerBound + min(max(fraction, 0), 1) * (range.upperBound - range.lowerBound)
        let isNew = reported.withLock { reported in
            guard value >= reported + Self.step, value < 1 else { return false }
            reported = value
            return true
        }
        if isNew { handler(value) }
    }

    func finish() { handler?(1) }
}
