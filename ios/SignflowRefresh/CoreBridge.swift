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
        case anisetteUrl = "anisette_url"
    }
}

struct RefreshedItem: Codable, Equatable, Sendable, Identifiable {
    var id: String { ipaPath + "::" + status }
    let ipaPath: String
    let status: String
    let detail: String

    enum CodingKeys: String, CodingKey {
        case ipaPath = "ipa_path"
        case status
        case detail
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
}
