import SwiftUI
import UniformTypeIdentifiers

enum FeedbackTone: Equatable, Sendable {
    case neutral
    case ok
    case error

    var color: Color {
        switch self {
        case .neutral: return SignflowPalette.feedbackNeutral
        case .ok: return SignflowPalette.feedbackOk
        case .error: return SignflowPalette.feedbackError
        }
    }
}

enum ActiveSheet: Int, Identifiable {
    case account
    case settings
    case history

    var id: Int { rawValue }
}

@MainActor
final class RefreshCoordinator: ObservableObject {
    static let shared = RefreshCoordinator()

    @Published private(set) var persistedState: PersistedAppState
    @Published private(set) var ipaItems: [IpaMetadata] = []
    @Published private(set) var installedApps: [InstalledDeviceApp] = []
    @Published private(set) var selfProfile: SelfProvisioningInfo
    @Published private(set) var pairingSummary: PairingSummary?
    @Published private(set) var probeInfo: LoopbackProbeInfo?
    @Published private(set) var hasVaultSession: Bool
    @Published private(set) var isRefreshing: Bool = false
    @Published private(set) var isProbing: Bool = false
    @Published private(set) var feedbackMessage: String = "Signflow готов к обновлению подписей в одно касание."
    @Published private(set) var feedbackTone: FeedbackTone = .neutral
    @Published var activeSheet: ActiveSheet?

    private init() {
        let loaded = LocalStore.load()
        self.persistedState = loaded
        self.hasVaultSession = KeychainStore.hasSavedSession()
        self.ipaItems = IpaInspector.scanDocuments()
        self.selfProfile = ProvisioningReader.readSelfProfile()
    }

    var accountEmail: String? {
        persistedState.account?.email
    }

    var activeTeamName: String? {
        persistedState.account?.teamName
    }

    var autoRefreshEnabled: Bool {
        persistedState.autoRefreshEnabled
    }

    var autoRefreshSelf: Bool {
        persistedState.autoRefreshSelf
    }

    var expiryRemindersEnabled: Bool {
        persistedState.expiryRemindersEnabled
    }

    var anisetteUrl: String {
        persistedState.anisetteUrl
    }

    var statusMessage: String {
        feedbackMessage
    }

    var errorMessage: String? {
        feedbackTone == .error ? feedbackMessage : nil
    }

    var isReadyForOneTap: Bool {
        hasVaultSession && pairingSummary != nil && (persistedState.autoRefreshSelf || !ipaItems.isEmpty)
    }

    var unmanagedSideloadedApps: [InstalledDeviceApp] {
        let teamId = persistedState.account?.teamId ?? selfProfile.teamId
        return installedApps.filter { app in
            guard app.isSideloaded else { return false }
            if ProvisioningReader.isSelfBundleId(app.bundleId) {
                return false
            }
            return !ipaItems.contains { ipa in
                ProvisioningReader.matchesBundleId(
                    ipaBundleId: ipa.bundleId,
                    installedBundleId: app.bundleId,
                    teamId: teamId
                )
            }
        }
    }

    func reloadAll() {
        persistedState = LocalStore.load()
        hasVaultSession = KeychainStore.hasSavedSession()
        ipaItems = IpaInspector.scanDocuments()
        selfProfile = ProvisioningReader.readSelfProfile()
        syncNotifications()
        Task { await refreshPairingSummary() }
    }

    func refreshPairingSummary() async {
        guard KeychainStore.hasPairingFile() else {
            pairingSummary = nil
            return
        }
        pairingSummary = try? await CoreBridge.validatePairing(path: KeychainStore.pairingFileURL.path)
    }

    func setFeedback(_ message: String, tone: FeedbackTone = .neutral) {
        feedbackMessage = message
        feedbackTone = tone
    }

    private func syncNotifications() {
        NotificationScheduler.syncExpiryReminders(
            enabled: persistedState.expiryRemindersEnabled,
            selfExpiry: selfProfile.expirationDate,
            selfName: selfProfile.appName,
            records: Array(persistedState.recordsByFile.values)
        )
    }

    func saveAuthenticatedAccount(
        email: String,
        token: String,
        duration: UInt64,
        expiry: UInt64,
        adsid: String,
        team: AuthTeamInfo?
    ) async throws {
        let anisette = persistedState.anisetteUrl.trimmingCharacters(in: .whitespacesAndNewlines)
        let input = StoredSessionInput(
            email: email,
            token: token,
            duration: duration,
            expiry: expiry,
            adsid: adsid,
            teamId: team?.id,
            anisetteUrl: anisette.isEmpty ? nil : anisette
        )
        try await KeychainStore.saveSession(input)
        hasVaultSession = true
        persistedState.account = AccountProfileMeta(
            email: email,
            teamId: team?.id ?? "",
            teamName: team?.name ?? ""
        )
        LocalStore.save(persistedState)
        setFeedback("Вход выполнен: \(email)", tone: .ok)
    }

    func saveManualSession(_ session: StoredSessionInput) async throws {
        try await KeychainStore.saveSession(session)
        hasVaultSession = true
        persistedState.account = AccountProfileMeta(
            email: session.email,
            teamId: session.teamId ?? "",
            teamName: session.teamId ?? ""
        )
        LocalStore.save(persistedState)
        setFeedback("Сессия сохранена в Keychain.", tone: .ok)
    }

    func signOutAccount() {
        KeychainStore.clearSession()
        hasVaultSession = false
        persistedState.account = nil
        LocalStore.save(persistedState)
        setFeedback("Выход из аккаунта выполнен.", tone: .neutral)
    }

    func updateAutoRefresh(_ enabled: Bool) {
        persistedState.autoRefreshEnabled = enabled
        LocalStore.save(persistedState)
        BackgroundScheduler.syncSchedule(enabled: enabled)
        setFeedback(
            enabled ? "Фоновое автообновление включено." : "Фоновое автообновление отключено.",
            tone: .neutral
        )
    }

    func updateAutoRefreshSelf(_ enabled: Bool) {
        persistedState.autoRefreshSelf = enabled
        LocalStore.save(persistedState)
        setFeedback(
            enabled ? "Самообновление Signflow включено." : "Самообновление Signflow отключено.",
            tone: .neutral
        )
    }

    func updateExpiryReminders(_ enabled: Bool) {
        persistedState.expiryRemindersEnabled = enabled
        LocalStore.save(persistedState)
        if enabled {
            Task {
                let granted = await NotificationScheduler.requestAuthorization()
                syncNotifications()
                setFeedback(
                    granted
                        ? "Уведомления за 24 ч и 3 ч до истечения включены."
                        : "Разрешите уведомления в Настройках iOS, чтобы получать напоминания.",
                    tone: granted ? .ok : .neutral
                )
            }
        } else {
            syncNotifications()
            setFeedback("Напоминания о сроке отключены.", tone: .neutral)
        }
    }

    func updateAnisetteUrl(_ raw: String) async throws {
        let clean = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if !clean.isEmpty {
            guard clean.lowercased().hasPrefix("https://"),
                  let parsed = URL(string: clean),
                  let host = parsed.host,
                  !host.isEmpty else {
                throw CoreBridgeError.nativeError("Укажите корректный HTTPS URL для сервера Anisette.")
            }
        }
        persistedState.anisetteUrl = clean
        LocalStore.save(persistedState)

        if KeychainStore.hasSavedSession(), let existing = try? await KeychainStore.loadSession() {
            let updated = StoredSessionInput(
                email: existing.email,
                token: existing.token,
                duration: existing.duration,
                expiry: existing.expiry,
                adsid: existing.adsid,
                teamId: existing.teamId,
                anisetteUrl: clean.isEmpty ? nil : clean
            )
            try await KeychainStore.saveSession(updated)
        }
    }

    func clearHistory() {
        persistedState.history.removeAll()
        LocalStore.save(persistedState)
    }

    @discardableResult
    func importPairingURL(_ url: URL) async throws -> PairingSummary {
        let summary = try await KeychainStore.importPairing(from: url)
        pairingSummary = summary
        setFeedback("Pairing готов (UDID: \(summary.udid)).", tone: .ok)
        return summary
    }

    func importFiles(_ urls: [URL]) async {
        var addedIpas = 0
        var importedPairings = 0
        var lastError: String?

        for url in urls {
            let ext = url.pathExtension.lowercased()
            do {
                if ext == "mobiledevicepairing" || url.lastPathComponent.lowercased().contains("pairing") {
                    let _ = try await KeychainStore.importPairing(from: url)
                    importedPairings += 1
                } else {
                    let _ = try IpaInspector.importIpa(from: url)
                    addedIpas += 1
                }
            } catch {
                lastError = error.localizedDescription
            }
        }

        ipaItems = IpaInspector.scanDocuments()
        await refreshPairingSummary()

        if let lastError, addedIpas == 0 && importedPairings == 0 {
            setFeedback(lastError, tone: .error)
        } else if addedIpas > 0 && importedPairings > 0 {
            setFeedback("Добавлено IPA: \(addedIpas), файл сопряжения обновлён.", tone: .ok)
        } else if importedPairings > 0 {
            setFeedback("Файл сопряжения (.mobiledevicepairing) импортирован.", tone: .ok)
        } else if addedIpas > 0 {
            setFeedback("Добавлено IPA: \(addedIpas).", tone: .ok)
        }
    }

    func deleteIpa(_ ipa: IpaMetadata) {
        try? FileManager.default.removeItem(atPath: ipa.filePath)
        persistedState.recordsByFile.removeValue(forKey: ipa.fileName)
        LocalStore.save(persistedState)
        ipaItems = IpaInspector.scanDocuments()
        syncNotifications()
        setFeedback("Удалено: \(ipa.fileName)", tone: .neutral)
    }

    func probeDevice() async {
        guard KeychainStore.hasPairingFile() else {
            setFeedback("Сначала добавьте файл .mobiledevicepairing в Настройках.", tone: .error)
            return
        }
        guard !isProbing else { return }
        isProbing = true
        defer { isProbing = false }

        do {
            let info = try await TunnelController.ensureLoopbackReady(pairingPath: KeychainStore.pairingFileURL.path)
            probeInfo = info
            if let apps = try? await CoreBridge.listInstalledApps(
                host: info.host,
                port: info.port,
                pairingPath: KeychainStore.pairingFileURL.path
            ) {
                installedApps = apps
            }
            setFeedback("Устройство готово: \(info.deviceName) (iOS \(info.productVersion))", tone: .ok)
        } catch {
            probeInfo = nil
            setFeedback(error.localizedDescription, tone: .error)
        }
    }

    @discardableResult
    func runOneTapRefresh(background: Bool = false) async -> Bool {
        guard !isRefreshing else { return false }
        persistedState = LocalStore.load()
        hasVaultSession = KeychainStore.hasSavedSession()
        ipaItems = IpaInspector.scanDocuments()
        selfProfile = ProvisioningReader.readSelfProfile()

        guard hasVaultSession else {
            setFeedback("Войдите в Apple ID для подписи приложений.", tone: .error)
            if !background { activeSheet = .account }
            return false
        }
        guard KeychainStore.hasPairingFile() else {
            setFeedback("Добавьте файл .mobiledevicepairing в Настройках.", tone: .error)
            if !background { activeSheet = .settings }
            return false
        }

        let otherIpas = ipaItems.filter { !ProvisioningReader.isSelfBundleId($0.bundleId) }
        let manualSelfIpa = ipaItems.first { ProvisioningReader.isSelfBundleId($0.bundleId) }
        let shouldRefreshSelf = persistedState.autoRefreshSelf || manualSelfIpa != nil

        guard !otherIpas.isEmpty || shouldRefreshSelf else {
            setFeedback("Добавьте IPA или включите самообновление Signflow в Настройках.", tone: .neutral)
            return false
        }

        isRefreshing = true
        setFeedback("Подготовка локального туннеля и подпись...", tone: .neutral)
        defer { isRefreshing = false }

        do {
            let sealed = try KeychainStore.loadSealedEnvelope()
            let probe = try await TunnelController.ensureLoopbackReady(pairingPath: KeychainStore.pairingFileURL.path)
            probeInfo = probe

            var refreshedCount = 0
            var failedItems: [RefreshedItem] = []

            if !otherIpas.isEmpty {
                setFeedback("Обновляю сторонние приложения (\(otherIpas.count))...", tone: .neutral)
                let batchOutcome = try await runCoreRefresh(
                    sealed: sealed,
                    ipaPaths: otherIpas.map(\.filePath),
                    selfAppBundlePath: nil
                )
                refreshedCount += batchOutcome.refreshed.count
                failedItems.append(contentsOf: batchOutcome.failed)
                LocalStore.applyOutcome(batchOutcome, ipas: ipaItems, to: &persistedState)
                syncNotifications()
            }

            if shouldRefreshSelf {
                setFeedback("Обновляю подпись самого Signflow...", tone: .neutral)
                let selfOutcome: RefreshOutcome
                if let manual = manualSelfIpa {
                    selfOutcome = try await runCoreRefresh(
                        sealed: sealed,
                        ipaPaths: [manual.filePath],
                        selfAppBundlePath: nil
                    )
                } else {
                    selfOutcome = try await runCoreRefresh(
                        sealed: sealed,
                        ipaPaths: [],
                        selfAppBundlePath: Bundle.main.bundleURL.path
                    )
                }
                refreshedCount += selfOutcome.refreshed.count
                failedItems.append(contentsOf: selfOutcome.failed)
                LocalStore.applyOutcome(selfOutcome, ipas: ipaItems, to: &persistedState)
                selfProfile = ProvisioningReader.readSelfProfile()
                syncNotifications()
            }

            await refreshInstalledAppsBestEffort()
            return applySummaryFeedback(refreshedCount: refreshedCount, failedItems: failedItems)
        } catch {
            setFeedback(error.localizedDescription, tone: .error)
            return false
        }
    }

    @discardableResult
    func refreshSingleIpa(_ ipa: IpaMetadata) async -> Bool {
        await runSingleBatch(ipaPaths: [ipa.filePath], selfAppBundlePath: nil)
    }

    @discardableResult
    func refreshSelfOnly() async -> Bool {
        await runSingleBatch(ipaPaths: [], selfAppBundlePath: Bundle.main.bundleURL.path)
    }

    private func runSingleBatch(ipaPaths: [String], selfAppBundlePath: String?) async -> Bool {
        guard !isRefreshing else { return false }
        persistedState = LocalStore.load()
        hasVaultSession = KeychainStore.hasSavedSession()

        guard hasVaultSession else {
            setFeedback("Войдите в Apple ID для подписи приложений.", tone: .error)
            activeSheet = .account
            return false
        }
        guard KeychainStore.hasPairingFile() else {
            setFeedback("Добавьте файл .mobiledevicepairing в Настройках.", tone: .error)
            activeSheet = .settings
            return false
        }

        isRefreshing = true
        setFeedback("Подготовка локального туннеля и подпись...", tone: .neutral)
        defer { isRefreshing = false }

        do {
            let sealed = try KeychainStore.loadSealedEnvelope()
            let probe = try await TunnelController.ensureLoopbackReady(pairingPath: KeychainStore.pairingFileURL.path)
            probeInfo = probe

            let outcome = try await runCoreRefresh(
                sealed: sealed,
                ipaPaths: ipaPaths,
                selfAppBundlePath: selfAppBundlePath
            )
            LocalStore.applyOutcome(outcome, ipas: ipaItems, to: &persistedState)
            selfProfile = ProvisioningReader.readSelfProfile()
            syncNotifications()
            await refreshInstalledAppsBestEffort()
            return applySummaryFeedback(refreshedCount: outcome.refreshed.count, failedItems: outcome.failed)
        } catch {
            setFeedback(error.localizedDescription, tone: .error)
            return false
        }
    }

    private func runCoreRefresh(
        sealed: (keyB64: String, envelope: String),
        ipaPaths: [String],
        selfAppBundlePath: String?
    ) async throws -> RefreshOutcome {
        let anisetteClean = persistedState.anisetteUrl.trimmingCharacters(in: .whitespacesAndNewlines)
        let config = RefreshConfig(
            loopbackHost: TunnelController.loopbackHost,
            lockdownPort: TunnelController.lockdowndPort,
            pairingPath: KeychainStore.pairingFileURL.path,
            vaultKeyB64: sealed.keyB64,
            vaultAad: KeychainStore.vaultAAD,
            sealedAccountEnvelope: sealed.envelope,
            storageDir: KeychainStore.isideloadStorageURL.path,
            ipaPaths: ipaPaths,
            selfAppBundlePath: selfAppBundlePath,
            anisetteUrl: anisetteClean.isEmpty ? nil : anisetteClean
        )
        return try await CoreBridge.refreshApps(config: config)
    }

    private func refreshInstalledAppsBestEffort() async {
        if let apps = try? await CoreBridge.listInstalledApps(
            host: TunnelController.loopbackHost,
            port: TunnelController.lockdowndPort,
            pairingPath: KeychainStore.pairingFileURL.path
        ) {
            installedApps = apps
        }
    }

    private func applySummaryFeedback(refreshedCount: Int, failedItems: [RefreshedItem]) -> Bool {
        if failedItems.isEmpty {
            setFeedback("Обновлено приложений: \(refreshedCount)", tone: .ok)
            return true
        } else if refreshedCount > 0 {
            setFeedback("Обновлено: \(refreshedCount), ошибок: \(failedItems.count)", tone: .error)
            return false
        } else {
            let firstErr = failedItems.first?.detail ?? "Не удалось обновить подпись."
            setFeedback(firstErr, tone: .error)
            return false
        }
    }
}

struct ContentView: View {
    @EnvironmentObject private var coordinator: RefreshCoordinator

    @State private var showFileImporter: Bool = false
    @State private var pendingDeleteIpa: IpaMetadata?

    var body: some View {
        ZStack {
            HorizonBackgroundView(isReady: coordinator.probeInfo != nil || coordinator.isReadyForOneTap)

            VStack(spacing: 0) {
                topBar
                    .padding(.horizontal, 18)
                    .padding(.top, 10)
                    .padding(.bottom, 8)

                ScrollView(showsIndicators: false) {
                    VStack(spacing: 16) {
                        heroControlBlock
                            .padding(.top, 18)

                        if !coordinator.hasVaultSession || coordinator.pairingSummary == nil {
                            setupChecklistCard
                        }

                        selfAppCard

                        ipaSection

                        if !coordinator.unmanagedSideloadedApps.isEmpty {
                            unmanagedAppsCard
                        }
                    }
                    .padding(.horizontal, 18)
                    .padding(.bottom, 30)
                }
            }
        }
        .preferredColorScheme(.dark)
        .onAppear {
            coordinator.reloadAll()
        }
        .sheet(item: $coordinator.activeSheet) { sheet in
            switch sheet {
            case .account:
                AccountSheetView(coordinator: coordinator)
            case .settings:
                SettingsSheetView(coordinator: coordinator)
            case .history:
                HistorySheetView(coordinator: coordinator)
            }
        }
        .fileImporter(
            isPresented: $showFileImporter,
            allowedContentTypes: [.data, .archive],
            allowsMultipleSelection: true
        ) { result in
            switch result {
            case let .success(urls):
                Task { await coordinator.importFiles(urls) }
            case let .failure(err):
                coordinator.setFeedback(err.localizedDescription, tone: .error)
            }
        }
        .alert(
            "Удалить IPA?",
            isPresented: Binding(
                get: { pendingDeleteIpa != nil },
                set: { if !$0 { pendingDeleteIpa = nil } }
            ),
            presenting: pendingDeleteIpa
        ) { item in
            Button("Удалить", role: .destructive) {
                coordinator.deleteIpa(item)
                pendingDeleteIpa = nil
            }
            Button("Отмена", role: .cancel) {
                pendingDeleteIpa = nil
            }
        } message: { item in
            Text("Файл «\(item.fileName)» будет удалён из локального хранилища Signflow.")
        }
    }

    private var topBar: some View {
        HStack(spacing: 8) {
            SignflowWordmark(size: 27)
                .layoutPriority(1)

            Spacer(minLength: 8)

            Button {
                coordinator.activeSheet = .account
            } label: {
                Text(accountButtonTitle)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .frame(maxWidth: 118)
            }
            .buttonStyle(NavPillStyle())

            Button {
                coordinator.activeSheet = .settings
            } label: {
                Image(systemName: "slider.horizontal.3")
                    .font(.system(size: 14, weight: .medium))
            }
            .buttonStyle(NavPillStyle(compact: true))
            .accessibilityLabel("Настройки")

            Button {
                coordinator.activeSheet = .history
            } label: {
                Image(systemName: "clock.arrow.circlepath")
                    .font(.system(size: 14, weight: .medium))
            }
            .buttonStyle(NavPillStyle(compact: true))
            .accessibilityLabel("История")
        }
    }

    private var accountButtonTitle: String {
        if let email = coordinator.accountEmail, coordinator.hasVaultSession {
            if let at = email.firstIndex(of: "@") {
                return String(email[..<at])
            }
            return email
        }
        return "Войти"
    }

    private var heroControlBlock: some View {
        VStack(spacing: 12) {
            HStack(spacing: 8) {
                deviceStatusChip
                autoRefreshChip
            }

            Button {
                Task { await coordinator.runOneTapRefresh(background: false) }
            } label: {
                HStack(spacing: 10) {
                    if coordinator.isRefreshing {
                        ProgressView()
                            .tint(SignflowPalette.lightHeading)
                    }
                    Text(coordinator.isRefreshing ? "Обновление подписей..." : "Обновить подписи")
                }
                .frame(maxWidth: .infinity)
            }
            .buttonStyle(FlowButtonStyle(tone: .primary, roundness: 14, minHeight: 50))
            .disabled(coordinator.isRefreshing)

            Button {
                showFileImporter = true
            } label: {
                HStack(spacing: 6) {
                    Image(systemName: "plus")
                    Text("Добавить IPA")
                }
                .frame(maxWidth: .infinity)
            }
            .buttonStyle(FlowButtonStyle(tone: .quiet, roundness: 12, minHeight: 42))

            Text(coordinator.feedbackMessage)
                .font(.system(size: 13, weight: .medium))
                .foregroundColor(coordinator.feedbackTone.color)
                .multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.top, 2)
        }
    }

    private var deviceStatusChip: some View {
        let ready = coordinator.probeInfo != nil || coordinator.pairingSummary != nil
        return Button {
            Task { await coordinator.probeDevice() }
        } label: {
            HStack(spacing: 6) {
                if coordinator.isProbing {
                    ProgressView()
                        .scaleEffect(0.75)
                        .tint(SignflowPalette.chipReadyText)
                } else {
                    Image(systemName: coordinator.probeInfo != nil ? "iphone.radiowaves.left.and.right" : "iphone")
                        .font(.system(size: 12, weight: .medium))
                }
                Text(deviceChipText)
                    .font(.system(size: 13, weight: .medium))
                    .lineLimit(1)
            }
            .foregroundColor(ready ? SignflowPalette.chipReadyText : SignflowPalette.chipText)
            .padding(.horizontal, 13)
            .frame(height: 34)
            .background(
                ZStack {
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .fill(ready ? SignflowPalette.chipReadyFill.opacity(0.90) : SignflowPalette.chipFill.opacity(0.86))
                    ConstellationBackground(active: ready, softness: ready ? 0.90 : 0.45)
                        .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                }
            )
            .overlay(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .stroke(ready ? SignflowPalette.chipReadyBorder : SignflowPalette.chipBorder, lineWidth: 1)
            )
        }
        .buttonStyle(.plain)
        .disabled(coordinator.isProbing)
    }

    private var deviceChipText: String {
        if let probe = coordinator.probeInfo {
            return "\(probe.deviceName) · iOS \(probe.productVersion)"
        }
        if coordinator.pairingSummary == nil {
            return "Нет pairing"
        }
        if TunnelController.mode == .embeddedPacketTunnel {
            return "iPhone · Туннель"
        }
        return "iPhone · 10.7.0.1"
    }

    private var autoRefreshChip: some View {
        let on = coordinator.autoRefreshEnabled
        return Button {
            coordinator.updateAutoRefresh(!on)
        } label: {
            HStack(spacing: 5) {
                Image(systemName: on ? "arrow.triangle.2.circlepath.circle.fill" : "arrow.triangle.2.circlepath")
                    .font(.system(size: 12, weight: .medium))
                Text(on ? "Авто: вкл" : "Авто")
                    .font(.system(size: 13, weight: .medium))
            }
            .foregroundColor(on ? SignflowPalette.chipReadyText : SignflowPalette.chipText)
            .padding(.horizontal, 12)
            .frame(height: 34)
            .background(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .fill(on ? SignflowPalette.chipReadyFill.opacity(0.92) : SignflowPalette.chipFill.opacity(0.82))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .stroke(on ? SignflowPalette.chipReadyBorder : SignflowPalette.chipBorder, lineWidth: 1)
            )
        }
        .buttonStyle(.plain)
    }

    private var setupChecklistCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Первичная настройка")
                .font(.system(size: 13, weight: .semibold))
                .foregroundColor(SignflowPalette.glassCardText)

            setupRow(
                done: coordinator.hasVaultSession,
                title: "Apple ID",
                detail: coordinator.accountEmail ?? "Войдите для выпуска сертификата"
            ) {
                coordinator.activeSheet = .account
            }

            setupRow(
                done: coordinator.pairingSummary != nil,
                title: "Файл .mobiledevicepairing",
                detail: coordinator.pairingSummary?.udid ?? "Импортируйте один раз или поставьте через ПК Signflow"
            ) {
                coordinator.activeSheet = .settings
            }
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .fill(SignflowPalette.glassCardFill.opacity(0.88))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .stroke(SignflowPalette.glassCardBorder, lineWidth: 1)
        )
    }

    private func setupRow(done: Bool, title: String, detail: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 10) {
                Image(systemName: done ? "checkmark.circle.fill" : "circle")
                    .font(.system(size: 16))
                    .foregroundColor(done ? SignflowPalette.feedbackOk : SignflowPalette.glassCardSubtext)

                VStack(alignment: .leading, spacing: 1) {
                    Text(title)
                        .font(.system(size: 14, weight: .semibold))
                        .foregroundColor(SignflowPalette.glassCardText)
                    Text(detail)
                        .font(.system(size: 12))
                        .foregroundColor(SignflowPalette.glassCardSubtext)
                        .lineLimit(1)
                }

                Spacer()

                Image(systemName: "chevron.right")
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundColor(SignflowPalette.glassCardSubtext)
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    private var selfAppCard: some View {
        let profile = coordinator.selfProfile
        let badge = LocalStore.expiryBadge(forDate: profile.expirationDate)

        return HStack(spacing: 12) {
            ZStack {
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(SignflowPalette.chipReadyFill)
                    .frame(width: 38, height: 38)
                Image(systemName: "sparkles")
                    .font(.system(size: 16, weight: .semibold))
                    .foregroundColor(SignflowPalette.wordmark)
            }

            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text("\(profile.appName) (это приложение)")
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundColor(SignflowPalette.glassCardText)
                        .lineLimit(1)
                }

                Text(profile.bundleId)
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundColor(SignflowPalette.glassCardSubtext)
                    .lineLimit(1)

                HStack(spacing: 6) {
                    Text(badge.text)
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundColor(badge.isWarning ? SignflowPalette.feedbackError : SignflowPalette.feedbackOk)
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2)
                        .background(
                            Capsule(style: .continuous)
                                .fill(Color.white.opacity(0.10))
                        )

                    Text(coordinator.autoRefreshSelf ? "Авто" : "Вручную")
                        .font(.system(size: 11, weight: .medium))
                        .foregroundColor(SignflowPalette.glassCardSubtext)
                }
            }

            Spacer(minLength: 4)

            Button {
                Task { await coordinator.refreshSelfOnly() }
            } label: {
                Image(systemName: "arrow.clockwise")
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundColor(SignflowPalette.glassCardText)
                    .frame(width: 34, height: 34)
                    .background(Circle().fill(Color.white.opacity(0.10)))
            }
            .buttonStyle(.plain)
            .disabled(coordinator.isRefreshing)
            .accessibilityLabel("Обновить сам Signflow")
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 12)
        .frame(maxWidth: .infinity)
        .background(
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .fill(SignflowPalette.glassCardFill.opacity(0.92))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .stroke(SignflowPalette.chipReadyBorder.opacity(0.85), lineWidth: 1)
        )
    }

    private var ipaSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            if coordinator.ipaItems.isEmpty {
                emptyIpaCard
            } else {
                ForEach(coordinator.ipaItems) { ipa in
                    ipaCard(ipa)
                }
            }
        }
    }

    private var emptyIpaCard: some View {
        HStack(spacing: 14) {
            IpaParcelIcon(size: 38)
            VStack(alignment: .leading, spacing: 3) {
                Text("Нет дополнительных IPA")
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundColor(SignflowPalette.glassCardText)
                Text("Приложения, установленные через ПК Signflow, попадают сюда автоматически. Либо добавьте .ipa вручную.")
                    .font(.system(size: 12))
                    .foregroundColor(SignflowPalette.glassCardSubtext)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer()
        }
        .padding(14)
        .frame(maxWidth: .infinity)
        .background(
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .fill(SignflowPalette.glassCardFill.opacity(0.84))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .stroke(SignflowPalette.glassCardBorder, lineWidth: 1)
        )
    }

    private var unmanagedAppsCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("На iPhone (нужен .ipa для автообновления)")
                .font(.system(size: 13, weight: .semibold))
                .foregroundColor(SignflowPalette.glassCardText)

            ForEach(coordinator.unmanagedSideloadedApps) { app in
                HStack(spacing: 8) {
                    Image(systemName: "app.dashed")
                        .font(.system(size: 13))
                        .foregroundColor(SignflowPalette.glassCardSubtext)
                    VStack(alignment: .leading, spacing: 1) {
                        Text(app.name)
                            .font(.system(size: 13, weight: .medium))
                            .foregroundColor(SignflowPalette.glassCardText)
                            .lineLimit(1)
                        Text("\(app.bundleId) · \(app.version)")
                            .font(.system(size: 11))
                            .foregroundColor(SignflowPalette.glassCardSubtext)
                            .lineLimit(1)
                    }
                    Spacer()
                }
            }

            Text("Установите их повторно через ПК Signflow или добавьте файл .ipa выше — песочница iOS не позволяет забрать чужой бинарник с устройства.")
                .font(.system(size: 11))
                .foregroundColor(SignflowPalette.glassCardSubtext)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .fill(SignflowPalette.glassCardFill.opacity(0.76))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .stroke(SignflowPalette.glassCardBorder.opacity(0.75), lineWidth: 1)
        )
    }

    private func ipaCard(_ ipa: IpaMetadata) -> some View {
        let record = coordinator.persistedState.recordsByFile[ipa.fileName]
        let badge = LocalStore.expiryBadge(for: record)

        return HStack(spacing: 12) {
            IpaParcelIcon(size: 38)

            VStack(alignment: .leading, spacing: 3) {
                Text(ipa.name)
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundColor(SignflowPalette.glassCardText)
                    .lineLimit(1)

                Text(ipa.fileName)
                    .font(.system(size: 12))
                    .foregroundColor(SignflowPalette.glassCardSubtext)
                    .lineLimit(1)

                HStack(spacing: 6) {
                    Text("\(ipa.version)\(ipa.build.isEmpty ? "" : " (\(ipa.build))")")
                        .font(.system(size: 11))
                        .foregroundColor(SignflowPalette.glassCardSubtext)

                    Text(badge.text)
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundColor(badge.isWarning ? SignflowPalette.feedbackError : SignflowPalette.feedbackOk)
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2)
                        .background(
                            Capsule(style: .continuous)
                                .fill(Color.white.opacity(0.10))
                        )
                }
            }

            Spacer(minLength: 4)

            Button {
                Task { await coordinator.refreshSingleIpa(ipa) }
            } label: {
                Image(systemName: "arrow.clockwise")
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundColor(SignflowPalette.glassCardText)
                    .frame(width: 34, height: 34)
                    .background(Circle().fill(Color.white.opacity(0.10)))
            }
            .buttonStyle(.plain)
            .disabled(coordinator.isRefreshing)
            .accessibilityLabel("Обновить \(ipa.name)")

            Button {
                pendingDeleteIpa = ipa
            } label: {
                Image(systemName: "trash")
                    .font(.system(size: 13, weight: .medium))
                    .foregroundColor(SignflowPalette.glassCardSubtext)
                    .frame(width: 32, height: 32)
            }
            .buttonStyle(.plain)
            .disabled(coordinator.isRefreshing)
            .accessibilityLabel("Удалить \(ipa.name)")
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 12)
        .frame(maxWidth: .infinity)
        .background(
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .fill(SignflowPalette.glassCardFill.opacity(0.88))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .stroke(SignflowPalette.glassCardBorder, lineWidth: 1)
        )
    }
}

private struct NavPillStyle: ButtonStyle {
    var compact: Bool = false

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.system(size: 13, weight: .medium))
            .foregroundColor(FlowTone.nav.fg)
            .frame(minWidth: compact ? 34 : 0, minHeight: 34)
            .padding(.horizontal, compact ? 9 : 13)
            .background(
                Capsule(style: .continuous)
                    .fill(FlowTone.nav.bg.opacity(configuration.isPressed ? 0.78 : 0.90))
            )
            .overlay(
                Capsule(style: .continuous)
                    .stroke(FlowTone.nav.border, lineWidth: 1)
            )
    }
}
