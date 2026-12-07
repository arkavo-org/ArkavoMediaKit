import AVFoundation
import Foundation

/// A key a package's playlists ask for (ADR-0055 §6 and §7 in arkavo-ios).
struct FairPlayKeyTarget: Equatable, Sendable {
    /// The policy uuid: the library asset id, and every session's and key request's `assetId`.
    let policyUUID: String
    /// The component id; nil for a profile v1 package, whose one key is the uuid's.
    let component: String?

    /// The SPC content identifier: the key URI without its scheme.
    var contentIdentifier: String { component.map { "\(policyUUID)/\($0)" } ?? policyUUID }

    /// The playlist's key URI.
    var uri: String { "skd://" + contentIdentifier }

    /// Whether `identifier`, the key URI a playlist names, is this key's: `uri` exactly, or, when the uuid is a Policy
    /// ID, with its uuid part in either case and the scheme and component exact (as arkavo-rs#198 compares the SPC).
    func matches(_ identifier: String) -> Bool {
        if identifier == uri { return true }
        guard FairPlayPolicy.isUUIDShaped(policyUUID) else { return false }
        let given = Array(identifier.utf8), expected = Array(uri.utf8)
        let uuidPart = 6 ..< 42 // after "skd://"
        guard given.count == expected.count else { return false }
        return given.indices.allSatisfy { index in
            let byte = given[index]
            let folded = uuidPart.contains(index) && (UInt8(ascii: "A")...UInt8(ascii: "Z")).contains(byte)
                ? byte + 0x20 : byte
            return folded == expected[index]
        }
    }

    /// Every key the manifest's playlists ask for, in component order. There is one per entry of the policy's
    /// `arkavo:components`, or, without the list (or without an archive manifest), profile v1's one key. The uuid is the
    /// archive manifest's Policy ID, or `assetID` when the caller gives no archive manifest
    /// (`TDFContentKeyDelegate.contentID(for:)`).
    ///
    /// Throws `FairPlayPolicy.Error.missingUUID` or `.invalidUUID` when the archive manifest has no Policy ID
    /// (`FairPlayPolicy.policyID(ofManifestJSON:)`), and `FairPlayComponents.Error.malformedComponents` when it has the
    /// list but not as the v2 list, or cannot be read unambiguously (`FairPlayComponents.componentIDs(ofManifestJSON:)`):
    /// such a package has no keys, and is never played as profile v1.
    static func targets(for manifest: some FairPlayManifestProtocol) throws -> [FairPlayKeyTarget] {
        let uuid = try manifest.tdfManifestJSON.map(FairPlayPolicy.policyID(ofManifestJSON:)) ?? manifest.assetID
        guard let json = manifest.tdfManifestJSON, let ids = try FairPlayComponents.componentIDs(ofManifestJSON: json)
        else {
            return [FairPlayKeyTarget(policyUUID: uuid, component: nil)]
        }
        return ids.map { FairPlayKeyTarget(policyUUID: uuid, component: $0) }
    }
}

/// A key request the delegate answers: AVFoundation's, or a test's.
protocol FairPlayKeyRequesting: Sendable {
    /// The request's identifier as text: the playlist's `skd://` URI.
    var keyIdentifier: String? { get }
    func makeServerPlaybackContext(certificate: Data, contentIdentifier: Data) async throws -> Data
    func process(ckc: Data)
    func fail(_ error: Error)
}

/// AVFoundation's key request. `AVContentKeyRequest` is Sendable (`NS_SWIFT_SENDABLE`): AVFoundation lets any thread
/// make its SPC and give it a response or an error.
struct AVFoundationKeyRequest: FairPlayKeyRequesting {
    let request: AVContentKeyRequest

    var keyIdentifier: String? {
        switch request.identifier {
        case let text as String: text
        case let url as URL: url.absoluteString
        default: nil
        }
    }

    func makeServerPlaybackContext(certificate: Data, contentIdentifier: Data) async throws -> Data {
        try await request.makeStreamingContentKeyRequestData(forApp: certificate, contentIdentifier: contentIdentifier)
    }

    func process(ckc: Data) {
        request.processContentKeyResponse(AVContentKeyResponse(fairPlayStreamingKeyResponseData: ckc))
    }

    func fail(_ error: Error) {
        request.processContentKeyResponseError(error)
    }
}

/// The delegate's HTTP, and the packager's for the envelope key: URLSession, or a test's.
protocol FairPlayHTTP: Sendable {
    func data(for request: URLRequest) async throws -> (Data, URLResponse)
    func data(for request: URLRequest, maxBytes: Int) async throws -> (Data, URLResponse)
}

extension FairPlayHTTP {
    func data(for request: URLRequest, maxBytes: Int) async throws -> (Data, URLResponse) {
        let (data, response) = try await data(for: request)
        if response.expectedContentLength > Int64(maxBytes) || data.count > maxBytes {
            throw BoundedResponseError.responseTooLarge(limit: maxBytes)
        }
        return (data, response)
    }
}

/// URLSession, never following a redirect. Every request the delegate makes carries the bearer token, and the key
/// request also the SPC and the archive manifest: a redirect (a 307 or 308 re-sends the body) would hand them to
/// another server. Refused, the 3xx is the answer, which the delegate treats as a failure like any other non-2xx.
/// The packager's envelope-key fetch fails on one too: the key it wraps to comes from the KAS server and nowhere else.
final class URLSessionFairPlayHTTP: FairPlayHTTP {
    /// Default maximum response size when callers do not pass a tighter per-endpoint limit (1 MiB).
    static let defaultMaxResponseBytes = 1 * 1024 * 1024

    /// The session every delegate shares. Ephemeral (no disk cache or persistent cookies), with explicit timeouts,
    /// and never following redirects.
    private static let shared: URLSession = {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 30
        config.timeoutIntervalForResource = 60
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        config.urlCache = nil
        return URLSession(configuration: config, delegate: RedirectRefusal(), delegateQueue: nil)
    }()

    private let session: URLSession
    private let ownsSession: Bool

    init() {
        session = Self.shared
        ownsSession = false
    }

    /// A session of its own with `configuration`, which also refuses every redirect and cleans up on deinit.
    init(configuration: URLSessionConfiguration) {
        let config = (configuration.copy() as? URLSessionConfiguration) ?? configuration
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        session = URLSession(configuration: config, delegate: RedirectRefusal(), delegateQueue: nil)
        ownsSession = true
    }

    deinit {
        if ownsSession {
            session.finishTasksAndInvalidate()
        }
    }

    func data(for request: URLRequest) async throws -> (Data, URLResponse) {
        try await session.boundedData(for: request, maxBytes: Self.defaultMaxResponseBytes)
    }

    func data(for request: URLRequest, maxBytes: Int) async throws -> (Data, URLResponse) {
        try await session.boundedData(for: request, maxBytes: maxBytes)
    }
}

/// Answers every redirect with nil: the task completes with the redirect response, and nothing is sent to its
/// `Location`. Sendable: it has no state.
final class RedirectRefusal: NSObject, URLSessionTaskDelegate, Sendable {
    func urlSession(_: URLSession, task _: URLSessionTask, willPerformHTTPRedirection _: HTTPURLResponse,
                    newRequest _: URLRequest) async -> URLRequest? {
        nil
    }
}
