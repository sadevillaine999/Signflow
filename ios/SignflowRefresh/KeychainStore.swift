import Foundation
import Security

struct StoredSessionInput: Codable, Sendable {
    let email: String
    let token: String
    let duration: UInt64
    let expiry: UInt64
    let adsid: String
    let teamId: String?
    let anisetteUrl: String?

    enum CodingKeys: String, CodingKey {
        case email
        case token
        case duration
        case expiry
        case adsid
        case teamId = "team_id"
        case anisetteUrl = "anisette_url"
    }
}

enum KeychainStoreError: LocalizedError, Sendable {
    case keychainStatus(OSStatus)
    case randomGenerationFailed
    case missingVault

    var errorDescription: String? {
        switch self {
        case let .keychainStatus(code): return "Keychain error (\(code))."
        case .randomGenerationFailed: return "Failed to generate vault key."
        case .missingVault: return "Account session is not configured yet."
        }
    }
}

enum KeychainStore {
    private static let service = "app.signflow.refresh.vault"
    private static let account = "signflow.vault.master.key"
    static let vaultAAD = "signflow.ios.account.v1"

    private static var vaultFileURL: URL {
        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        return docs.appendingPathComponent("signflow.vault.b64", isDirectory: false)
    }

    static var pairingFileURL: URL {
        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        return docs.appendingPathComponent("pairing.mobiledevicepairing", isDirectory: false)
    }

    static var isideloadStorageURL: URL {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        let url = appSupport.appendingPathComponent("SignflowRefresh/isideload", isDirectory: true)
        try? FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    static func getOrCreateMasterKeyBase64() throws -> String {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecSuccess, let data = item as? Data, data.count == 32 {
            return data.base64EncodedString()
        }
        if status != errSecItemNotFound && status != errSecSuccess {
            throw KeychainStoreError.keychainStatus(status)
        }

        var keyBytes = Data(count: 32)
        let rc = keyBytes.withUnsafeMutableBytes { buf -> OSStatus in
            guard let ptr = buf.baseAddress else { return errSecParam }
            return SecRandomCopyBytes(kSecRandomDefault, 32, ptr)
        }
        guard rc == errSecSuccess else {
            throw KeychainStoreError.randomGenerationFailed
        }

        let addQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            kSecValueData as String: keyBytes,
        ]
        let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
        guard addStatus == errSecSuccess else {
            throw KeychainStoreError.keychainStatus(addStatus)
        }
        return keyBytes.base64EncodedString()
    }

    static func saveSession(_ session: StoredSessionInput) async throws {
        let keyB64 = try getOrCreateMasterKeyBase64()
        let encoded = try JSONEncoder().encode(session)
        guard let plainJson = String(data: encoded, encoding: .utf8) else {
            throw CoreBridgeError.invalidUtf8
        }
        let sealed = try await CoreBridge.vaultSeal(keyB64: keyB64, aad: vaultAAD, plaintextJson: plainJson)
        guard let outData = sealed.envelope.data(using: .utf8) else {
            throw CoreBridgeError.invalidUtf8
        }
        try outData.write(to: vaultFileURL, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
    }

    static func loadSealedEnvelope() throws -> (keyB64: String, envelope: String) {
        let url = vaultFileURL
        guard FileManager.default.fileExists(atPath: url.path) else {
            throw KeychainStoreError.missingVault
        }
        let keyB64 = try getOrCreateMasterKeyBase64()
        let data = try Data(contentsOf: url)
        guard let env = String(data: data, encoding: .utf8), !env.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw KeychainStoreError.missingVault
        }
        return (keyB64, env.trimmingCharacters(in: .whitespacesAndNewlines))
    }

    static func loadSession() async throws -> StoredSessionInput {
        let (keyB64, envelope) = try loadSealedEnvelope()
        let opened = try await CoreBridge.vaultOpen(keyB64: keyB64, aad: vaultAAD, envelope: envelope)
        guard let data = opened.plaintextJson.data(using: .utf8) else {
            throw CoreBridgeError.invalidUtf8
        }
        return try JSONDecoder().decode(StoredSessionInput.self, from: data)
    }

    static func hasSavedSession() -> Bool {
        FileManager.default.fileExists(atPath: vaultFileURL.path)
    }

    static func hasPairingFile() -> Bool {
        FileManager.default.fileExists(atPath: pairingFileURL.path)
    }

    @discardableResult
    static func importPairing(from sourceURL: URL) async throws -> PairingSummary {
        let accessed = sourceURL.startAccessingSecurityScopedResource()
        defer {
            if accessed {
                sourceURL.stopAccessingSecurityScopedResource()
            }
        }
        let values = try sourceURL.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
        guard values.isRegularFile != false else {
            throw CoreBridgeError.nativeError("Выберите корректный файл .mobiledevicepairing.")
        }
        let rawData = try Data(contentsOf: sourceURL)
        guard !rawData.isEmpty, rawData.count <= 2 * 1024 * 1024 else {
            throw CoreBridgeError.nativeError("Файл pairing пустой или слишком большой.")
        }
        let docs = pairingFileURL.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: docs, withIntermediateDirectories: true)
        let tmpURL = docs.appendingPathComponent(".pairing.\(UUID().uuidString).tmp", isDirectory: false)
        defer { try? FileManager.default.removeItem(at: tmpURL) }

        try rawData.write(to: tmpURL, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        let summary = try await CoreBridge.validatePairing(path: tmpURL.path)

        if FileManager.default.fileExists(atPath: pairingFileURL.path) {
            let _ = try FileManager.default.replaceItemAt(pairingFileURL, withItemAt: tmpURL)
        } else {
            try FileManager.default.moveItem(at: tmpURL, to: pairingFileURL)
        }
        return summary
    }

    static func clearSession() {
        try? FileManager.default.removeItem(at: vaultFileURL)
    }
}
