import Foundation

struct PairingSummary: Codable, Equatable, Sendable {
    let udid: String
    let hostId: String
    let systemBuid: String
    let hasEscrowBag: Bool

    enum CodingKeys: String, CodingKey {
        case udid
        case hostId = "host_id"
        case systemBuid = "system_buid"
        case hasEscrowBag = "has_escrow_bag"
    }
}

struct VaultSealResponse: Codable, Equatable, Sendable {
    let version: Int
    let envelope: String
}

struct VaultOpenResponse: Codable, Equatable, Sendable {
    let plaintextJson: String

    enum CodingKeys: String, CodingKey {
        case plaintextJson = "plaintext_json"
    }
}

struct LoopbackProbeInfo: Codable, Equatable, Sendable {
    let udid: String
    let host: String
    let port: UInt16
    let deviceName: String
    let productVersion: String
    let sessionVerified: Bool

    enum CodingKeys: String, CodingKey {
        case udid
        case host
        case port
        case deviceName = "device_name"
        case productVersion = "product_version"
        case sessionVerified = "session_verified"
    }
}

struct RefreshConfig: Codable, Equatable, Sendable {
    let loopbackHost: String
    let lockdownPort: UInt16
    let pairingPath: String
    let vaultKeyB64: String
    let vaultAad: String
    let sealedAccountEnvelope: String
    let storageDir: String
    let ipaPaths: [String]
    let selfAppBundlePath: String?
    let anisetteUrl: String?

    enum CodingKeys: String, CodingKey {
        case loopbackHost = "loopback_host"
        case lockdownPort = "lockdown_port"
        case pairingPath = "pairing_path"
        case vaultKeyB64 = "vault_key_b64"
        case vaultAad = "vault_aad"
        case sealedAccountEnvelope = "sealed_account_envelope"
        case storageDir = "storage_dir"
        case ipaPaths = "ipa_paths"
        case selfAppBundlePath = "self_app_bundle_path"
        case anisetteUrl = "anisette_url"
    }

    init(
        loopbackHost: String,
        lockdownPort: UInt16,
        pairingPath: String,
        vaultKeyB64: String,
        vaultAad: String,
        sealedAccountEnvelope: String,
        storageDir: String,
        ipaPaths: [String],
        selfAppBundlePath: String? = nil,
        anisetteUrl: String?
    ) {
        self.loopbackHost = loopbackHost
        self.lockdownPort = lockdownPort
        self.pairingPath = pairingPath
        self.vaultKeyB64 = vaultKeyB64
        self.vaultAad = vaultAad
        self.sealedAccountEnvelope = sealedAccountEnvelope
        self.storageDir = storageDir
        self.ipaPaths = ipaPaths
        self.selfAppBundlePath = selfAppBundlePath
        self.anisetteUrl = anisetteUrl
    }
}

struct RefreshedItem: Codable, Equatable, Sendable, Identifiable {
    var id: String { ipaPath + "::" + bundleId + "::" + status }
    let ipaPath: String
    let bundleId: String
    let status: String
    let detail: String
    let refreshedAtUnix: Int64

    enum CodingKeys: String, CodingKey {
        case ipaPath = "ipa_path"
        case bundleId = "bundle_id"
        case status
        case detail
        case refreshedAtUnix = "refreshed_at_unix"
    }

    init(ipaPath: String, bundleId: String = "", status: String, detail: String, refreshedAtUnix: Int64 = 0) {
        self.ipaPath = ipaPath
        self.bundleId = bundleId
        self.status = status
        self.detail = detail
        self.refreshedAtUnix = refreshedAtUnix
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.ipaPath = try c.decode(String.self, forKey: .ipaPath)
        self.bundleId = try c.decodeIfPresent(String.self, forKey: .bundleId) ?? ""
        self.status = try c.decode(String.self, forKey: .status)
        self.detail = try c.decode(String.self, forKey: .detail)
        self.refreshedAtUnix = try c.decodeIfPresent(Int64.self, forKey: .refreshedAtUnix) ?? 0
    }
}

struct InstalledDeviceApp: Codable, Equatable, Sendable, Identifiable {
    var id: String { bundleId }
    let bundleId: String
    let name: String
    let version: String
    let build: String
    let signerIdentity: String

    var isSideloaded: Bool {
        let lower = signerIdentity.lowercased()
        return lower.contains("apple development") || lower.contains("iphone developer")
    }

    enum CodingKeys: String, CodingKey {
        case bundleId = "bundle_id"
        case name
        case version
        case build
        case signerIdentity = "signer_identity"
    }

    init(bundleId: String, name: String, version: String, build: String, signerIdentity: String = "") {
        self.bundleId = bundleId
        self.name = name
        self.version = version
        self.build = build
        self.signerIdentity = signerIdentity
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.bundleId = try c.decode(String.self, forKey: .bundleId)
        self.name = try c.decode(String.self, forKey: .name)
        self.version = try c.decode(String.self, forKey: .version)
        self.build = try c.decode(String.self, forKey: .build)
        self.signerIdentity = try c.decodeIfPresent(String.self, forKey: .signerIdentity) ?? ""
    }
}

struct AuthTrustedNumber: Codable, Equatable, Sendable, Identifiable {
    let id: UInt32
    let number: String
    let lastTwoDigits: String

    enum CodingKeys: String, CodingKey {
        case id
        case number
        case lastTwoDigits = "last_two_digits"
    }
}

struct AuthTeamInfo: Codable, Equatable, Sendable, Identifiable {
    let id: String
    let name: String
}

struct AuthStepResponse: Codable, Equatable, Sendable {
    let state: String
    let handle: UInt64?
    let sms: Bool?
    let retry: Bool?
    let numbers: [AuthTrustedNumber]
    let email: String?
    let token: String?
    let duration: UInt64?
    let expiry: UInt64?
    let adsid: String?
    let teams: [AuthTeamInfo]

    enum CodingKeys: String, CodingKey {
        case state
        case handle
        case sms
        case retry
        case numbers
        case email
        case token
        case duration
        case expiry
        case adsid
        case teams
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.state = try c.decode(String.self, forKey: .state)
        self.handle = try c.decodeIfPresent(UInt64.self, forKey: .handle)
        self.sms = try c.decodeIfPresent(Bool.self, forKey: .sms)
        self.retry = try c.decodeIfPresent(Bool.self, forKey: .retry)
        self.numbers = try c.decodeIfPresent([AuthTrustedNumber].self, forKey: .numbers) ?? []
        self.email = try c.decodeIfPresent(String.self, forKey: .email)
        self.token = try c.decodeIfPresent(String.self, forKey: .token)
        self.duration = try c.decodeIfPresent(UInt64.self, forKey: .duration)
        self.expiry = try c.decodeIfPresent(UInt64.self, forKey: .expiry)
        self.adsid = try c.decodeIfPresent(String.self, forKey: .adsid)
        self.teams = try c.decodeIfPresent([AuthTeamInfo].self, forKey: .teams) ?? []
    }
}

private struct AuthStartRequest: Encodable, Sendable {
    let email: String
    let password: String
    let storageDir: String
    let anisetteUrl: String?

    enum CodingKeys: String, CodingKey {
        case email
        case password
        case storageDir = "storage_dir"
        case anisetteUrl = "anisette_url"
    }
}

private struct AuthRespondRequest: Encodable, Sendable {
    let handle: UInt64
    let action: String
    let code: String?
    let numberId: UInt32?

    enum CodingKeys: String, CodingKey {
        case handle
        case action
        case code
        case numberId = "number_id"
    }
}

struct RefreshOutcome: Codable, Equatable, Sendable {
    let udid: String
    let installedBefore: Int
    let refreshed: [RefreshedItem]
    let failed: [RefreshedItem]

    enum CodingKeys: String, CodingKey {
        case udid
        case installedBefore = "installed_before"
        case refreshed
        case failed
    }
}

enum CoreBridgeError: LocalizedError, Sendable {
    case nativeError(String)
    case invalidUtf8

    var errorDescription: String? {
        switch self {
        case let .nativeError(msg): return msg
        case .invalidUtf8: return "Core returned malformed UTF-8 output."
        }
    }
}

enum CoreBridge {
    private static func decodeResult<T: Decodable>(_ res: SignflowFfiResult, as type: T.Type) throws -> T {
        defer { signflow_free_result(res) }
        guard res.ok == 1, let jsonPtr = res.json_utf8 else {
            let errMsg = res.error_utf8.map { String(cString: $0) } ?? "Unknown native core error"
            throw CoreBridgeError.nativeError(errMsg)
        }
        guard let data = String(cString: jsonPtr).data(using: .utf8) else {
            throw CoreBridgeError.invalidUtf8
        }
        return try JSONDecoder().decode(T.self, from: data)
    }

    static func validatePairing(path: String) async throws -> PairingSummary {
        try await Task.detached(priority: .userInitiated) {
            let res = path.withCString { cPath in
                signflow_validate_pairing_json(cPath)
            }
            return try decodeResult(res, as: PairingSummary.self)
        }.value
    }

    static func vaultSeal(keyB64: String, aad: String, plaintextJson: String) async throws -> VaultSealResponse {
        try await Task.detached(priority: .userInitiated) {
            let res = keyB64.withCString { cKey in
                aad.withCString { cAad in
                    plaintextJson.withCString { cPlain in
                        signflow_vault_seal(cKey, cAad, cPlain)
                    }
                }
            }
            return try decodeResult(res, as: VaultSealResponse.self)
        }.value
    }

    static func vaultOpen(keyB64: String, aad: String, envelope: String) async throws -> VaultOpenResponse {
        try await Task.detached(priority: .userInitiated) {
            let res = keyB64.withCString { cKey in
                aad.withCString { cAad in
                    envelope.withCString { cEnv in
                        signflow_vault_open(cKey, cAad, cEnv)
                    }
                }
            }
            return try decodeResult(res, as: VaultOpenResponse.self)
        }.value
    }

    static func probeLoopback(host: String, port: UInt16, pairingPath: String) async throws -> LoopbackProbeInfo {
        try await Task.detached(priority: .userInitiated) {
            let res = host.withCString { cHost in
                pairingPath.withCString { cPath in
                    signflow_probe_loopback(cHost, port, cPath)
                }
            }
            return try decodeResult(res, as: LoopbackProbeInfo.self)
        }.value
    }

    static func refreshApps(config: RefreshConfig) async throws -> RefreshOutcome {
        let data = try JSONEncoder().encode(config)
        guard let configJson = String(data: data, encoding: .utf8) else {
            throw CoreBridgeError.invalidUtf8
        }
        return try await Task.detached(priority: .userInitiated) {
            let res = configJson.withCString { cConfig in
                signflow_refresh_apps(cConfig)
            }
            return try decodeResult(res, as: RefreshOutcome.self)
        }.value
    }

    static func listInstalledApps(host: String, port: UInt16, pairingPath: String) async throws -> [InstalledDeviceApp] {
        try await Task.detached(priority: .userInitiated) {
            let res = host.withCString { cHost in
                pairingPath.withCString { cPath in
                    signflow_list_installed_apps(cHost, port, cPath)
                }
            }
            return try decodeResult(res, as: [InstalledDeviceApp].self)
        }.value
    }

    static func authStart(email: String, password: String, storageDir: String, anisetteUrl: String?) async throws -> AuthStepResponse {
        let cleanAnisette = anisetteUrl?.trimmingCharacters(in: .whitespacesAndNewlines)
        let payload = AuthStartRequest(
            email: email.trimmingCharacters(in: .whitespacesAndNewlines),
            password: password,
            storageDir: storageDir,
            anisetteUrl: (cleanAnisette?.isEmpty == false) ? cleanAnisette : nil
        )
        let data = try JSONEncoder().encode(payload)
        guard let jsonStr = String(data: data, encoding: .utf8) else {
            throw CoreBridgeError.invalidUtf8
        }
        return try await Task.detached(priority: .userInitiated) {
            let res = jsonStr.withCString { cJson in
                signflow_auth_start(cJson)
            }
            return try decodeResult(res, as: AuthStepResponse.self)
        }.value
    }

    static func authRespond(handle: UInt64, action: String, code: String? = nil, numberId: UInt32? = nil) async throws -> AuthStepResponse {
        let payload = AuthRespondRequest(handle: handle, action: action, code: code, numberId: numberId)
        let data = try JSONEncoder().encode(payload)
        guard let jsonStr = String(data: data, encoding: .utf8) else {
            throw CoreBridgeError.invalidUtf8
        }
        return try await Task.detached(priority: .userInitiated) {
            let res = jsonStr.withCString { cJson in
                signflow_auth_respond(cJson)
            }
            return try decodeResult(res, as: AuthStepResponse.self)
        }.value
    }

    @discardableResult
    static func authCancel(handle: UInt64) async -> Bool {
        await Task.detached(priority: .utility) {
            signflow_auth_cancel(handle) == 1
        }.value
    }
}
