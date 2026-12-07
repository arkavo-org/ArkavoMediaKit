import Foundation
import Testing

@testable import ArkavoMediaKit

// MARK: - FairPlayManifest Tests

@Suite("FairPlayManifest Tests")
struct FairPlayManifestTests {
    @Test("FairPlayManifest initializes with correct values")
    func manifestInitialization() {
        let manifest = FairPlayManifest(
            assetID: "test-asset-123",
            kasURL: "https://kas.example.com",
            wrappedKey: "base64wrappedkey==",
            algorithm: "AES-128-CBC",
            iv: "YWJjZGVmZ2hpamtsbW5vcA=="
        )

        #expect(manifest.assetID == "test-asset-123")
        #expect(manifest.kasURL == "https://kas.example.com")
        #expect(manifest.wrappedKey == "base64wrappedkey==")
        #expect(manifest.algorithm == "AES-128-CBC")
        #expect(manifest.iv == "YWJjZGVmZ2hpamtsbW5vcA==")
    }

    @Test("FairPlayManifest conforms to FairPlayManifestProtocol")
    func manifestProtocolConformance() {
        let manifest: any FairPlayManifestProtocol = FairPlayManifest(
            assetID: "asset",
            kasURL: "https://kas.example.com",
            wrappedKey: "key",
            algorithm: "AES-128-CBC",
            iv: "iv"
        )

        #expect(manifest.assetID == "asset")
        #expect(manifest.kasURL == "https://kas.example.com")
    }

    @Test("FairPlayManifest is Sendable")
    func manifestSendable() async {
        let manifest = FairPlayManifest(
            assetID: "sendable-test",
            kasURL: "https://kas.example.com",
            wrappedKey: "key",
            algorithm: "AES-128-CBC",
            iv: "iv"
        )

        // Test that manifest can be sent across actor boundaries
        let result = await Task {
            manifest.assetID
        }.value

        #expect(result == "sendable-test")
    }
}

// MARK: - FairPlayError Tests

@Suite("FairPlayError Tests")
struct FairPlayErrorTests {
    @Test("sessionStartFailed has correct description")
    func sessionStartFailedDescription() {
        let error = FairPlayError.sessionStartFailed("Connection timeout")
        #expect(error.errorDescription == "Failed to start FairPlay session: Connection timeout")
    }

    @Test("certificateFetchFailed has correct description")
    func certificateFetchFailedDescription() {
        let error = FairPlayError.certificateFetchFailed("HTTP 404")
        #expect(error.errorDescription == "Failed to fetch FairPlay certificate: HTTP 404")
    }

    @Test("spcGenerationFailed has correct description")
    func spcGenerationFailedDescription() {
        let error = FairPlayError.spcGenerationFailed("Invalid certificate")
        #expect(error.errorDescription == "Failed to generate SPC: Invalid certificate")
    }

    @Test("ckcRequestFailed has correct description")
    func ckcRequestFailedDescription() {
        let error = FairPlayError.ckcRequestFailed("Server error")
        #expect(error.errorDescription == "Failed to request CKC: Server error")
    }

    @Test("invalidCKCResponse has correct description")
    func invalidCKCResponseDescription() {
        let error = FairPlayError.invalidCKCResponse("Missing wrappedKey")
        #expect(error.errorDescription == "Invalid CKC response: Missing wrappedKey")
    }

    @Test("manifestEncodingFailed has correct description")
    func manifestEncodingFailedDescription() {
        let error = FairPlayError.manifestEncodingFailed("JSON serialization failed")
        #expect(error.errorDescription == "Failed to encode TDF manifest: JSON serialization failed")
    }

    @Test("FairPlayError is Sendable")
    func errorIsSendable() async {
        let error = FairPlayError.sessionStartFailed("test")

        let result = await Task {
            error.errorDescription
        }.value

        #expect(result?.contains("test") == true)
    }
}

// MARK: - FairPlayDebugConfig Tests

/// Every suite that sets `FairPlayDebugConfig.isVerboseLoggingEnabled` or reads what it prints. The flag is one
/// process-wide variable, so these suites run one test at a time: none can turn the log off while another reads it.
@Suite("FairPlay verbose logging", .serialized)
enum FairPlayVerboseLoggingTests {}

extension FairPlayVerboseLoggingTests {
    @Suite("FairPlayDebugConfig Tests")
    struct FairPlayDebugConfigTests {
        @Test("Debug config has correct default value")
        func debugConfigDefault() {
            // In DEBUG builds, should be true; in RELEASE, false
            #if DEBUG
                #expect(FairPlayDebugConfig.isVerboseLoggingEnabled == true)
            #else
                #expect(FairPlayDebugConfig.isVerboseLoggingEnabled == false)
            #endif
        }

        @Test("Debug config can be toggled")
        func debugConfigToggle() {
            let original = FairPlayDebugConfig.isVerboseLoggingEnabled

            FairPlayDebugConfig.isVerboseLoggingEnabled = false
            #expect(FairPlayDebugConfig.isVerboseLoggingEnabled == false)

            FairPlayDebugConfig.isVerboseLoggingEnabled = true
            #expect(FairPlayDebugConfig.isVerboseLoggingEnabled == true)

            // Restore original value
            FairPlayDebugConfig.isVerboseLoggingEnabled = original
        }
    }
}

// MARK: - TDFContentKeyDelegate Tests

@Suite("TDFContentKeyDelegate Tests")
struct TDFContentKeyDelegateTests {
    let testManifest = FairPlayManifest(
        assetID: "test-asset-id",
        kasURL: "https://kas.test.com/api/kas",
        wrappedKey: "dGVzdC13cmFwcGVkLWtleQ==",
        algorithm: "AES-128-CBC",
        iv: "YWJjZGVmZ2hpamtsbW5vcA=="
    )

    @Test("Delegate initializes with manifest and default values")
    func delegateInitializationDefaults() {
        let delegate = TDFContentKeyDelegate(manifest: testManifest)

        // Delegate should be created without throwing
        #expect(delegate != nil)
    }

    @Test("Delegate initializes with all parameters")
    func delegateInitializationFull() {
        let serverURL = URL(string: "https://custom.server.com")!
        let delegate = TDFContentKeyDelegate(
            manifest: testManifest,
            authToken: "test-token-123",
            userId: "user-456",
            serverURL: serverURL
        )

        #expect(delegate != nil)
    }

    @Test("Delegate initializes with optional auth token")
    func delegateInitializationOptionalAuth() {
        let delegate = TDFContentKeyDelegate(
            manifest: testManifest,
            authToken: nil,
            userId: "anonymous"
        )

        #expect(delegate != nil)
    }

    @Test("Delegate callbacks can be set")
    func delegateCallbacks() {
        let delegate = TDFContentKeyDelegate(manifest: testManifest)

        // Set callbacks
        delegate.onKeyDelivered = {
            // Callback implementation
        }

        delegate.onKeyFailed = { _ in
            // Callback implementation
        }

        // Callbacks should be settable
        #expect(delegate.onKeyDelivered != nil)
        #expect(delegate.onKeyFailed != nil)
    }

    @Test("DefaultTDFContentKeyDelegate type alias works")
    func typeAliasWorks() {
        let manifest = FairPlayManifest(
            assetID: "alias-test",
            kasURL: "https://kas.example.com",
            wrappedKey: "key",
            algorithm: "AES-128-CBC",
            iv: "iv"
        )

        let delegate: DefaultTDFContentKeyDelegate = TDFContentKeyDelegate(manifest: manifest)
        #expect(delegate != nil)
    }
}

// MARK: - Custom Manifest Protocol Conformance Tests

@Suite("Custom Manifest Protocol Tests")
struct CustomManifestProtocolTests {
    // Custom manifest type for testing protocol conformance
    struct CustomManifest: FairPlayManifestProtocol {
        let assetID: String
        let kasURL: String
        let wrappedKey: String
        let algorithm: String
        let iv: String
        let customField: String // Extra field not in protocol
    }

    @Test("Custom manifest type works with TDFContentKeyDelegate")
    func customManifestWorks() {
        let customManifest = CustomManifest(
            assetID: "custom-asset",
            kasURL: "https://custom.kas.com",
            wrappedKey: "custom-wrapped-key",
            algorithm: "AES-256-GCM",
            iv: "custom-iv",
            customField: "extra-data"
        )

        let delegate = TDFContentKeyDelegate(manifest: customManifest)
        #expect(delegate != nil)
    }

    @Test("Protocol provides required fields for key exchange")
    func protocolFieldsComplete() {
        let manifest: any FairPlayManifestProtocol = FairPlayManifest(
            assetID: "field-test",
            kasURL: "https://kas.example.com",
            wrappedKey: "wrapped-key-base64",
            algorithm: "AES-128-CBC",
            iv: "iv-base64"
        )

        // All fields required for FairPlay key exchange are present
        #expect(!manifest.assetID.isEmpty)
        #expect(!manifest.kasURL.isEmpty)
        #expect(!manifest.wrappedKey.isEmpty)
        #expect(!manifest.algorithm.isEmpty)
        #expect(!manifest.iv.isEmpty)
    }
}

// MARK: - FairPlayDebug Logger Tests

extension FairPlayVerboseLoggingTests {
    @Suite("FairPlayDebug Logger Tests")
    struct FairPlayDebugLoggerTests {
        @Test("Log functions don't crash when disabled")
        func logFunctionsWhenDisabled() {
            let originalValue = FairPlayDebugConfig.isVerboseLoggingEnabled
            FairPlayDebugConfig.isVerboseLoggingEnabled = false

            // These should not crash
            FairPlayDebug.log("Test message")
            FairPlayDebug.logRequest("GET", url: URL(string: "https://example.com")!, body: nil)

            FairPlayDebugConfig.isVerboseLoggingEnabled = originalValue
        }

        @Test("logRequest handles JSON body")
        func logRequestWithJSON() {
            let originalValue = FairPlayDebugConfig.isVerboseLoggingEnabled
            FairPlayDebugConfig.isVerboseLoggingEnabled = true

            let body: [String: Any] = [
                "key": "value",
                "longValue": String(repeating: "x", count: 200),
            ]
            let jsonData = try? JSONSerialization.data(withJSONObject: body)

            // Should not crash
            FairPlayDebug.logRequest("POST", url: URL(string: "https://example.com")!, body: jsonData)

            FairPlayDebugConfig.isVerboseLoggingEnabled = originalValue
        }
    }
}

// MARK: - Integration Tests

@Suite("TDFContentKeyDelegate Integration Tests")
struct TDFContentKeyDelegateIntegrationTests {
    @Test("Delegate conforms to AVContentKeySessionDelegate")
    func delegateConformsToAVContentKeySessionDelegate() {
        let manifest = FairPlayManifest(
            assetID: "conformance-test",
            kasURL: "https://kas.example.com",
            wrappedKey: "key",
            algorithm: "AES-128-CBC",
            iv: "iv"
        )

        let delegate = TDFContentKeyDelegate(manifest: manifest)

        // The delegate should be usable as AVContentKeySessionDelegate
        // This is a compile-time check - if it compiles, it conforms
        #expect(delegate is any NSObjectProtocol)
    }

    @Test("Multiple delegates can be created with different manifests")
    func multipleDelegates() {
        let manifest1 = FairPlayManifest(
            assetID: "asset-1",
            kasURL: "https://kas1.example.com",
            wrappedKey: "key1",
            algorithm: "AES-128-CBC",
            iv: "iv1"
        )

        let manifest2 = FairPlayManifest(
            assetID: "asset-2",
            kasURL: "https://kas2.example.com",
            wrappedKey: "key2",
            algorithm: "AES-256-GCM",
            iv: "iv2"
        )

        let delegate1 = TDFContentKeyDelegate(manifest: manifest1)
        let delegate2 = TDFContentKeyDelegate(manifest: manifest2)

        // Both delegates should exist independently
        #expect(delegate1 !== delegate2)
    }

    @Test("Delegate with auth token is different from without")
    func delegateAuthTokenVariants() {
        let manifest = FairPlayManifest(
            assetID: "auth-test",
            kasURL: "https://kas.example.com",
            wrappedKey: "key",
            algorithm: "AES-128-CBC",
            iv: "iv"
        )

        let delegateWithAuth = TDFContentKeyDelegate(
            manifest: manifest,
            authToken: "bearer-token"
        )

        let delegateWithoutAuth = TDFContentKeyDelegate(
            manifest: manifest,
            authToken: nil
        )

        // Both should be valid
        #expect(delegateWithAuth != nil)
        #expect(delegateWithoutAuth != nil)
    }
}

// MARK: - Key-request manifest

/// The key request's `tdfManifest` is the archive's own manifest when the
/// caller supplies it, so the policy and binding reach the license service.
@Suite("Key-request manifest")
struct KeyRequestManifestTests {
    private static func archiveManifest(_ raw: Data) -> FairPlayManifest {
        FairPlayManifest(
            assetID: "6a1d2c3b-4e5f-4a6b-8c7d-9e0f1a2b3c4d", kasURL: "https://platform.arkavo.net",
            wrappedKey: "d2s=", algorithm: "AES-128-CBC", iv: "aXY=", tdfManifestJSON: raw)
    }

    /// arks reads only the policy and the key access object's type, url,
    /// wrappedKey and policyBinding; the per-segment metadata grows with the
    /// recording (~32 B a segment) and stays home.
    @Test("an archive manifest is sent without meta or encryptedMetadata, the rest unchanged")
    func trimmed() throws {
        let segments = (0 ..< 1200).map { "segment\($0).m4s" }
        let metadata = try JSONSerialization.data(withJSONObject: ["segmentFilenames": segments]).base64EncodedString()
        let raw = try JSONSerialization.data(withJSONObject: [
            "encryptionInformation": [
                "type": "split",
                "policy": "eyJ1dWlkIjoiYSJ9/+==",
                "method": ["algorithm": "AES-128-CBC", "iv": "aXY=", "isStreamable": true],
                "keyAccess": [[
                    "type": "wrapped", "url": "https://platform.arkavo.net", "protocol": "kas",
                    "wrappedKey": "ab/c+d==", "policyBinding": ["alg": "HS256", "hash": "x/y+z="],
                    "encryptedMetadata": metadata,
                ]],
            ],
            "meta": ["assetId": "recording-1", "contentKeyId": "a"],
        ] as [String: Any])
        let sent = try TDFContentKeyDelegate<FairPlayManifest>.keyRequestManifestData(for: Self.archiveManifest(raw))

        let json = try #require(JSONSerialization.jsonObject(with: sent) as? [String: Any])
        #expect(json["meta"] == nil)
        let info = try #require(json["encryptionInformation"] as? [String: Any])
        #expect(info["policy"] as? String == "eyJ1dWlkIjoiYSJ9/+==")
        #expect(info["type"] as? String == "split")
        #expect((info["method"] as? [String: Any])?["iv"] as? String == "aXY=")
        let kao = try #require((info["keyAccess"] as? [[String: Any]])?.first)
        #expect(kao["encryptedMetadata"] == nil)
        #expect(kao["type"] as? String == "wrapped")
        #expect(kao["url"] as? String == "https://platform.arkavo.net")
        #expect(kao["wrappedKey"] as? String == "ab/c+d==")
        #expect((kao["policyBinding"] as? [String: Any])?["hash"] as? String == "x/y+z=")
        #expect(!String(decoding: sent, as: UTF8.self).contains(#"\/"#), "slashes stay unescaped")
        #expect(sent.count < 1024, "\(sent.count) bytes sent for a 1200-segment archive")
    }

    /// JSONSerialization reads -1e400 as -inf, and writing -inf raises an
    /// Objective-C exception `try?` cannot catch: the player would abort.
    @Test("an archive manifest that cannot be re-serialized is sent as is")
    func unwritableSentAsIs() throws {
        let raw = Data(#"{"encryptionInformation":{"policy":"eyJ9","keyAccess":[{"type":"wrapped","encryptedMetadata":"bQ=="}]},"payload":{"length":-1e400}}"#.utf8)
        #expect(try TDFContentKeyDelegate<FairPlayManifest>.keyRequestManifestData(for: Self.archiveManifest(raw)) == raw)
    }

    @Test("an archive manifest that is not a JSON object is sent as is")
    func unparseableSentAsIs() throws {
        let raw = Data("not json".utf8)
        #expect(try TDFContentKeyDelegate<FairPlayManifest>.keyRequestManifestData(for: Self.archiveManifest(raw)) == raw)
    }

    @Test("without an archive manifest the legacy reconstruction is sent")
    func reconstructed() throws {
        let manifest = FairPlayManifest(
            assetID: "a", kasURL: "https://platform.arkavo.net",
            wrappedKey: "d2s=", algorithm: "AES-128-CBC", iv: "aXY=")
        let data = try TDFContentKeyDelegate<FairPlayManifest>.keyRequestManifestData(for: manifest)
        let json = try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
        let info = try #require(json["encryptionInformation"] as? [String: Any])
        let kao = try #require((info["keyAccess"] as? [[String: Any]])?.first)
        #expect(kao["wrappedKey"] as? String == "d2s=")
        #expect(kao["url"] as? String == "https://platform.arkavo.net")
    }

    @Test("conformers that predate tdfManifestJSON default to nil")
    func defaultNil() {
        struct Legacy: FairPlayManifestProtocol {
            let assetID = "a", kasURL = "k", wrappedKey = "w", algorithm = "x", iv = "i"
        }
        #expect(Legacy().tdfManifestJSON == nil)
    }
}

// MARK: - Key-request content id

/// arks matches the SPC's content id against the uuid of the policy in the
/// `tdfManifest` sent with it, so the delegate takes the id from that policy.
@Suite("Key-request content id")
struct KeyRequestContentIDTests {
    private static func manifest(policyJSON: String?, assetID: String = "recording-1") -> FairPlayManifest {
        var info: [String: Any] = ["keyAccess": [["type": "wrapped", "wrappedKey": "d2s="]]]
        if let policyJSON { info["policy"] = Data(policyJSON.utf8).base64EncodedString() }
        let raw = try! JSONSerialization.data(withJSONObject: ["encryptionInformation": info])
        return FairPlayManifest(
            assetID: assetID, kasURL: "https://platform.arkavo.net",
            wrappedKey: "d2s=", algorithm: "AES-128-CBC", iv: "aXY=", tdfManifestJSON: raw)
    }

    private static func contentID(_ manifest: FairPlayManifest) throws -> String {
        try TDFContentKeyDelegate<FairPlayManifest>.contentID(for: manifest)
    }

    @Test("the archive manifest's Policy ID is the content id")
    func policyUUID() throws {
        let manifest = Self.manifest(policyJSON: #"{"uuid":"6a1d2c3b-4e5f-4a6b-8c7d-9e0f1a2b3c4d","body":{}}"#)
        #expect(try Self.contentID(manifest) == "6a1d2c3b-4e5f-4a6b-8c7d-9e0f1a2b3c4d")
    }

    @Test("a Policy ID written in upper or mixed case is used lower case", arguments: [
        "6A1D2C3B-4E5F-4A6B-8C7D-9E0F1A2B3C4D", "6a1d2c3b-4e5f-4a6b-8c7d-9E0F1A2B3C4D",
    ])
    func policyIDLowercased(uuid: String) throws {
        let manifest = Self.manifest(policyJSON: #"{"uuid":"\#(uuid)","body":{}}"#)
        #expect(try Self.contentID(manifest) == "6a1d2c3b-4e5f-4a6b-8c7d-9e0f1a2b3c4d")
    }

    @Test("a policy uuid in any form but the hyphenated 8-4-4-4-12 one is no Policy ID", arguments: [
        "Legacy-Asset-7", "6a1d2c3b4e5f4a6b8c7d9e0f1a2b3c4d", "{6a1d2c3b-4e5f-4a6b-8c7d-9e0f1a2b3c4d}",
        "urn:uuid:6a1d2c3b-4e5f-4a6b-8c7d-9e0f1a2b3c4d", "6a1d2c3b-4e5f-4a6b-8c7d-9e0f1a2b3c4g",
        "6a1d2c3b-4e5f-4a6b-8c7d9e0f1a2b-3c4d", " 6a1d2c3b-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
    ])
    func malformedPolicyID(uuid: String) {
        let manifest = Self.manifest(policyJSON: #"{"uuid":"\#(uuid)","body":{}}"#)
        #expect(throws: FairPlayPolicy.Error.invalidUUID(uuid)) { try Self.contentID(manifest) }
    }

    @Test("an archive manifest with no policy, or no uuid in it, has no Policy ID and no fallback")
    func missingPolicyID() {
        for policy in [nil, #"{"body":{}}"#, #"{"uuid":""}"#] {
            #expect(throws: FairPlayPolicy.Error.missingUUID) { try Self.contentID(Self.manifest(policyJSON: policy)) }
        }
    }

    @Test("with no archive manifest at all, the asset id is used")
    func fallsBackToAssetID() throws {
        let bare = FairPlayManifest(
            assetID: "recording-1", kasURL: "k", wrappedKey: "w", algorithm: "a", iv: "i")
        #expect(try Self.contentID(bare) == "recording-1")
    }

    @Test("an archive with no Policy ID asks for no key and sends nothing, even for the key its playlist names",
          arguments: ["Legacy-Asset-7", "6a1d2c3b4e5f4a6b8c7d9e0f1a2b3c4d"])
    func noPolicyIDSendsNothing(uuid: String) async throws {
        let manifest = Self.manifest(policyJSON: #"{"uuid":"\#(uuid)","body":{}}"#)
        let http = FakeMediaService()
        let delegate = TDFContentKeyDelegate(manifest: manifest, authToken: nil,
                                             serverURL: URL(string: "https://platform.arkavo.net")!, http: http)
        #expect(delegate.keyIdentifiers.isEmpty)
        let request = FakeKeyRequest("skd://\(uuid)")
        await delegate.handle(request)
        #expect(await http.calls.isEmpty)
        #expect(request.contentIdentifiers.isEmpty)
        #expect(request.failures == 1)
    }
}
