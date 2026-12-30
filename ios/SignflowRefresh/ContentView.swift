import SwiftUI
import UniformTypeIdentifiers

@MainActor
final class RefreshCoordinator: ObservableObject {
    static let shared = RefreshCoordinator()

    @Published var pairingSummary: PairingSummary?
    @Published var loopbackProbe: LoopbackProbeInfo?
    @Published var hasVaultSession: Bool = KeychainStore.hasSavedSession()
    @Published var ipaPaths: [String] = []
    @Published var isBusy: Bool = false
    @Published var statusMessage: String = "Готово к обновлению подписей."
    @Published var errorMessage: String?
    @Published var lastOutcome: RefreshOutcome?

    private init() {
        refreshLocalInventory()
    }

    func refreshLocalInventory() {
        hasVaultSession = KeychainStore.hasSavedSession()
        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        let items = (try? FileManager.default.contentsOfDirectory(at: docs, includingPropertiesForKeys: nil)) ?? []
        ipaPaths = items
            .filter { $0.pathExtension.lowercased() == "ipa" }
            .map(\.path)
            .sorted()

        Task {
            do {
                let summary = try await CoreBridge.validatePairing(path: KeychainStore.pairingFileURL.path)
                self.pairingSummary = summary
            } catch {
                self.pairingSummary = nil
            }
        }
    }

    func runOneTapRefresh() async {
        guard !isBusy else { return }
        isBusy = true
        errorMessage = nil
        statusMessage = "Проверяем pairing и loopback 10.7.0.1…"
        defer { isBusy = false }

        do {
            refreshLocalInventory()
            let pairingPath = KeychainStore.pairingFileURL.path
            let summary = try await CoreBridge.validatePairing(path: pairingPath)
            pairingSummary = summary

            let (keyB64, envelope) = try KeychainStore.loadSealedEnvelope()
            let probe = try await TunnelController.ensureLoopbackReady(pairingPath: pairingPath)
            loopbackProbe = probe

            guard !ipaPaths.isEmpty else {
                errorMessage = "Положите .ipa файлы в папку Documents приложения SignflowRefresh через Signflow на ПК или «Файлы»."
                return
            }

            statusMessage = "Переподписываем и устанавливаем (\(ipaPaths.count))…"
            let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
                .appendingPathComponent("SignflowRefresh", isDirectory: true)
            let config = RefreshConfig(
                loopbackHost: TunnelController.loopbackHost,
                lockdownPort: TunnelController.lockdowndPort,
                pairingPath: pairingPath,
                vaultKeyB64: keyB64,
                vaultAad: KeychainStore.vaultAAD,
                sealedAccountEnvelope: envelope,
                storageDir: appSupport.path,
                ipaPaths: ipaPaths,
                anisetteUrl: nil
            )
            let outcome = try await CoreBridge.refreshApps(config: config)
            lastOutcome = outcome
            if outcome.failed.isEmpty {
                statusMessage = "Обновлено приложений: \(outcome.refreshed.count)."
            } else {
                statusMessage = "Установлено \(outcome.refreshed.count), ошибок: \(outcome.failed.count)."
            }
        } catch {
            errorMessage = error.localizedDescription
            statusMessage = "Не удалось обновить подписи."
        }
    }
}

struct ContentView: View {
    @EnvironmentObject private var coordinator: RefreshCoordinator
    @State private var showSetupSheet = false
    @State private var showFileImporter = false

    var body: some View {
        NavigationStack {
            VStack(spacing: 18) {
                VStack(alignment: .leading, spacing: 10) {
                    Label(
                        coordinator.pairingSummary.map { "Pairing: \($0.udid)" } ?? "Pairing: не загружен",
                        systemImage: coordinator.pairingSummary == nil ? "xmark.circle" : "checkmark.seal.fill"
                    )
                    Label(
                        coordinator.hasVaultSession ? "Сеанс Apple: сохранён в Keychain" : "Сеанс Apple: не настроен",
                        systemImage: coordinator.hasVaultSession ? "key.fill" : "exclamationmark.triangle"
                    )
                    Label(
                        "Режим туннеля: \(TunnelController.mode == .embeddedPacketTunnel ? "Встроенный NEPacketTunnel" : "Внешний Loopback VPN (LocalDevVPN / WireGuard)")",
                        systemImage: "network"
                    )
                    Label(
                        "IPA в Documents: \(coordinator.ipaPaths.count)",
                        systemImage: "doc.zipper"
                    )
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding()
                .background(.thinMaterial, in: RoundedRectangle(cornerRadius: 14))

                Button {
                    Task {
                        await coordinator.runOneTapRefresh()
                    }
                } label: {
                    HStack {
                        if coordinator.isBusy {
                            ProgressView()
                                .tint(.white)
                        }
                        Text(coordinator.isBusy ? "Обновляем…" : "Обновить подписи")
                            .fontWeight(.semibold)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 14)
                }
                .buttonStyle(.borderedProminent)
                .disabled(coordinator.isBusy)

                Text(coordinator.statusMessage)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)

                if let err = coordinator.errorMessage {
                    Text(err)
                        .font(.footnote)
                        .foregroundStyle(.red)
                        .multilineTextAlignment(.center)
                }

                Spacer()

                HStack(spacing: 12) {
                    Button("Импорт Pairing") {
                        showFileImporter = true
                    }
                    .buttonStyle(.bordered)

                    Button("Настройка сеанса") {
                        showSetupSheet = true
                    }
                    .buttonStyle(.bordered)
                }
            }
            .padding()
            .navigationTitle("SignflowRefresh")
            .sheet(isPresented: $showSetupSheet) {
                SessionSetupView()
                    .environmentObject(coordinator)
            }
            .fileImporter(
                isPresented: $showFileImporter,
                allowedContentTypes: [UTType.data]
            ) { result in
                if case let .success(url) = result, url.startAccessingSecurityScopedResource() {
                    defer { url.stopAccessingSecurityScopedResource() }
                    let dst = KeychainStore.pairingFileURL
                    try? FileManager.default.removeItem(at: dst)
                    try? FileManager.default.copyItem(at: url, to: dst)
                    coordinator.refreshLocalInventory()
                }
            }
        }
    }
}

private struct SessionSetupView: View {
    @Environment(\.dismiss) private var dismiss
    @EnvironmentObject private var coordinator: RefreshCoordinator
    @State private var email = ""
    @State private var token = ""
    @State private var adsid = ""
    @State private var teamId = ""
    @State private var saveError: String?

    var body: some View {
        NavigationStack {
            Form {
                Section("Учётная запись") {
                    TextField("Apple ID Email", text: $email)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    SecureField("Xcode Auth Token", text: $token)
                    TextField("ADSID", text: $adsid)
                    TextField("Team ID (необязательно)", text: $teamId)
                }
                if TunnelController.mode == .externalLoopbackVPN {
                    Section("Профиль loopback (LocalDevVPN / WireGuard 10.7.0.1)") {
                        Text(TunnelController.externalLoopbackConfig)
                            .font(.caption.monospaced())
                            .textSelection(.enabled)
                    }
                }
                if let saveError {
                    Text(saveError).foregroundStyle(.red)
                }
            }
            .navigationTitle("Сеанс Signflow")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Закрыть") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Сохранить") {
                        Task {
                            do {
                                try await KeychainStore.saveSession(
                                    StoredSessionInput(
                                        email: email.trimmingCharacters(in: .whitespacesAndNewlines),
                                        token: token.trimmingCharacters(in: .whitespacesAndNewlines),
                                        duration: 86400,
                                        expiry: UInt64(Date().timeIntervalSince1970) + 86400,
                                        adsid: adsid.trimmingCharacters(in: .whitespacesAndNewlines),
                                        teamId: teamId.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                                            ? nil
                                            : teamId.trimmingCharacters(in: .whitespacesAndNewlines),
                                        anisetteUrl: nil
                                    )
                                )
                                coordinator.refreshLocalInventory()
                                dismiss()
                            } catch {
                                saveError = error.localizedDescription
                            }
                        }
                    }
                }
            }
        }
    }
}
