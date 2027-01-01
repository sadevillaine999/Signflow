import Foundation

struct AppRefreshRecord: Codable, Equatable, Sendable {
    let ipaFileName: String
    let appName: String
    let bundleId: String
    let version: String
    let lastRefreshedAt: TimeInterval
    let expiresAt: TimeInterval
}

struct RefreshHistoryEntry: Codable, Equatable, Sendable, Identifiable {
    let id: String
    let timestamp: TimeInterval
    let appName: String
    let ipaFileName: String
    let success: Bool
    let message: String
}

struct AccountProfileMeta: Codable, Equatable, Sendable {
    var email: String
    var teamId: String
    var teamName: String
}

struct PersistedAppState: Codable, Equatable, Sendable {
    var autoRefreshEnabled: Bool = false
    var autoRefreshSelf: Bool = true
    var expiryRemindersEnabled: Bool = true
    var anisetteUrl: String = ""
    var account: AccountProfileMeta?
    var recordsByFile: [String: AppRefreshRecord] = [:]
    var history: [RefreshHistoryEntry] = []

    enum CodingKeys: String, CodingKey {
        case autoRefreshEnabled
        case autoRefreshSelf
        case expiryRemindersEnabled
        case anisetteUrl
        case account
        case recordsByFile
        case history
    }

    init() {}

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.autoRefreshEnabled = try c.decodeIfPresent(Bool.self, forKey: .autoRefreshEnabled) ?? false
        self.autoRefreshSelf = try c.decodeIfPresent(Bool.self, forKey: .autoRefreshSelf) ?? true
        self.expiryRemindersEnabled = try c.decodeIfPresent(Bool.self, forKey: .expiryRemindersEnabled) ?? true
        self.anisetteUrl = try c.decodeIfPresent(String.self, forKey: .anisetteUrl) ?? ""
        self.account = try c.decodeIfPresent(AccountProfileMeta.self, forKey: .account)
        self.recordsByFile = try c.decodeIfPresent([String: AppRefreshRecord].self, forKey: .recordsByFile) ?? [:]
        self.history = try c.decodeIfPresent([RefreshHistoryEntry].self, forKey: .history) ?? []
    }
}

enum LocalStore {
    private static let maxHistoryCount = 50
    private static let sevenDaysSeconds: TimeInterval = 7 * 24 * 60 * 60

    static var supportDirectory: URL {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        return appSupport.appendingPathComponent("SignflowRefresh", isDirectory: true)
    }

    private static var stateFileURL: URL {
        supportDirectory.appendingPathComponent("state.json", isDirectory: false)
    }

    static func load() -> PersistedAppState {
        guard let data = try? Data(contentsOf: stateFileURL),
              let state = try? JSONDecoder().decode(PersistedAppState.self, from: data) else {
            return PersistedAppState()
        }
        return state
    }

    static func save(_ state: PersistedAppState) {
        try? FileManager.default.createDirectory(at: supportDirectory, withIntermediateDirectories: true)
        guard let data = try? JSONEncoder().encode(state) else { return }
        try? data.write(to: stateFileURL, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
    }

    static func applyOutcome(_ outcome: RefreshOutcome, ipas: [IpaMetadata], to state: inout PersistedAppState) {
        let metaByPath = Dictionary(uniqueKeysWithValues: ipas.map { ($0.filePath, $0) })
        let now = Date().timeIntervalSince1970

        for item in outcome.refreshed {
            let meta = metaByPath[item.ipaPath]
            let url = URL(fileURLWithPath: item.ipaPath)
            let isSelfBundle = url.pathExtension.lowercased() == "app"
            let fileName = meta?.fileName ?? url.lastPathComponent
            let appName = meta?.name ?? (isSelfBundle ? "Signflow" : url.deletingPathExtension().lastPathComponent)
            let ts = item.refreshedAtUnix > 0 ? TimeInterval(item.refreshedAtUnix) : now
            if meta != nil {
                let record = AppRefreshRecord(
                    ipaFileName: fileName,
                    appName: appName,
                    bundleId: !item.bundleId.isEmpty ? item.bundleId : (meta?.bundleId ?? ""),
                    version: meta?.version ?? "",
                    lastRefreshedAt: ts,
                    expiresAt: ts + sevenDaysSeconds
                )
                state.recordsByFile[fileName] = record
            }
            state.history.insert(
                RefreshHistoryEntry(
                    id: UUID().uuidString,
                    timestamp: ts,
                    appName: appName,
                    ipaFileName: fileName,
                    success: true,
                    message: item.detail
                ),
                at: 0
            )
        }

        for item in outcome.failed {
            let meta = metaByPath[item.ipaPath]
            let url = URL(fileURLWithPath: item.ipaPath)
            let isSelfBundle = url.pathExtension.lowercased() == "app"
            let fileName = meta?.fileName ?? url.lastPathComponent
            let appName = meta?.name ?? (isSelfBundle ? "Signflow" : url.deletingPathExtension().lastPathComponent)
            let ts = item.refreshedAtUnix > 0 ? TimeInterval(item.refreshedAtUnix) : now
            state.history.insert(
                RefreshHistoryEntry(
                    id: UUID().uuidString,
                    timestamp: ts,
                    appName: appName,
                    ipaFileName: fileName,
                    success: false,
                    message: item.detail
                ),
                at: 0
            )
        }

        if state.history.count > maxHistoryCount {
            state.history = Array(state.history.prefix(maxHistoryCount))
        }
        save(state)
    }

    static func expiryBadge(for record: AppRefreshRecord?, now: TimeInterval = Date().timeIntervalSince1970) -> (text: String, isWarning: Bool) {
        guard let record else {
            return ("Ожидает подписи", false)
        }
        return expiryBadge(forDate: Date(timeIntervalSince1970: record.expiresAt), now: Date(timeIntervalSince1970: now))
    }

    static func expiryBadge(forDate date: Date?, now: Date = Date()) -> (text: String, isWarning: Bool) {
        guard let date else {
            return ("Готово к продлению", false)
        }
        let remaining = date.timeIntervalSince(now)
        if remaining <= 0 {
            return ("Истекла", true)
        }
        let hours = Int(remaining / 3600)
        if hours < 24 {
            return ("Осталось \(max(1, hours)) ч.", true)
        }
        let days = Int(ceil(remaining / 86_400))
        return ("\(days) дн.", days <= 1)
    }
}
