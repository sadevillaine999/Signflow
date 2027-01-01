import SwiftUI
import UIKit
import UniformTypeIdentifiers

struct SettingsSheetView: View {
    @ObservedObject var coordinator: RefreshCoordinator
    @Environment(\.dismiss) private var dismiss

    @State private var anisetteField: String = ""
    @State private var showPairingPicker: Bool = false
    @State private var copiedConfig: Bool = false
    @State private var savedNote: String?
    @State private var errorMessage: String?

    var body: some View {
        ZStack {
            SignflowPalette.lightBg.ignoresSafeArea()

            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    sheetHeader
                    pairingCard
                    tunnelCard
                    automationCard
                    anisetteCard

                    if let savedNote, !savedNote.isEmpty {
                        Text(savedNote)
                            .font(.system(size: 13, weight: .medium))
                            .foregroundColor(Color(rgb: 0x1D6F52))
                            .padding(.horizontal, 4)
                    }
                    if let errorMessage, !errorMessage.isEmpty {
                        Text(errorMessage)
                            .font(.system(size: 13))
                            .foregroundColor(Color(rgb: 0xB84A39))
                            .padding(.horizontal, 4)
                    }
                }
                .padding(.horizontal, 18)
                .padding(.top, 16)
                .padding(.bottom, 28)
            }
        }
        .preferredColorScheme(.light)
        .onAppear {
            anisetteField = coordinator.anisetteUrl
        }
        .fileImporter(
            isPresented: $showPairingPicker,
            allowedContentTypes: [.data],
            allowsMultipleSelection: false
        ) { result in
            switch result {
            case let .success(urls):
                guard let first = urls.first else { return }
                Task { await importPairing(first) }
            case let .failure(err):
                errorMessage = err.localizedDescription
            }
        }
    }

    private var sheetHeader: some View {
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text("Настройки")
                    .font(.system(size: 24, weight: .semibold))
                    .foregroundColor(SignflowPalette.lightHeading)
                Text("Параметры локального туннеля, pairing и автоматизации")
                    .font(.system(size: 13))
                    .foregroundColor(SignflowPalette.lightMuted)
            }
            Spacer()
            Button("Готово") {
                dismiss()
            }
            .buttonStyle(FlowButtonStyle(tone: .ink, roundness: 10, minHeight: 34))
        }
    }

    private var pairingCard: some View {
        SignflowLightCard {
            VStack(alignment: .leading, spacing: 10) {
                Text("Файл сопряжения (.mobiledevicepairing)")
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundColor(SignflowPalette.lightHeading)

                if let pairing = coordinator.pairingSummary {
                    Text("UDID: \(pairing.udid)")
                        .font(.system(size: 12, design: .monospaced))
                        .foregroundColor(SignflowPalette.lightText)
                    Text("Host ID: \(pairing.hostId) · Escrow: \(pairing.hasEscrowBag ? "да" : "нет")")
                        .font(.system(size: 12))
                        .foregroundColor(SignflowPalette.lightMuted)
                } else {
                    Text("Файл pairing ещё не импортирован. Экспортируйте его один раз с ПК Signflow или через «Файлы».")
                        .font(.system(size: 13))
                        .foregroundColor(SignflowPalette.lightMuted)
                }

                HStack {
                    Spacer()
                    Button(coordinator.pairingSummary == nil ? "Выбрать pairing" : "Заменить pairing") {
                        showPairingPicker = true
                    }
                    .buttonStyle(FlowButtonStyle(tone: .outline, roundness: 10, minHeight: 36))
                }
            }
        }
    }

    private var tunnelCard: some View {
        SignflowLightCard {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    Text("Локальный loopback 10.7.0.1")
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundColor(SignflowPalette.lightHeading)
                    Spacer()
                    Text(TunnelController.mode == .embeddedPacketTunnel ? "Встроенный" : "Внешний VPN")
                        .font(.system(size: 12, weight: .medium))
                        .foregroundColor(SignflowPalette.lightMuted)
                }

                if let probe = coordinator.probeInfo {
                    Text("Подключено: \(probe.deviceName) · iOS \(probe.productVersion) · порт \(probe.port)")
                        .font(.system(size: 13, weight: .medium))
                        .foregroundColor(Color(rgb: 0x1D6F52))
                } else {
                    Text("На обычной бесплатной подписи iOS требуется LocalDevVPN или WireGuard loopback для связи lockdownd на 10.7.0.1:62078.")
                        .font(.system(size: 13))
                        .foregroundColor(SignflowPalette.lightMuted)
                }

                HStack(spacing: 10) {
                    Button(copiedConfig ? "Скопировано" : "Конфиг WireGuard") {
                        UIPasteboard.general.string = TunnelController.externalLoopbackConfig
                        copiedConfig = true
                        savedNote = "Конфигурация WireGuard loopback скопирована в буфер обмена."
                    }
                    .buttonStyle(FlowButtonStyle(tone: .outline, roundness: 10, minHeight: 36))

                    Spacer()

                    Button {
                        Task { await coordinator.probeDevice() }
                    } label: {
                        HStack(spacing: 6) {
                            if coordinator.isProbing {
                                ProgressView()
                            }
                            Text(coordinator.isProbing ? "Проверка..." : "Проверить связь")
                        }
                    }
                    .buttonStyle(FlowButtonStyle(tone: .ink, roundness: 10, minHeight: 36))
                    .disabled(coordinator.isProbing || coordinator.pairingSummary == nil)
                }
            }
        }
    }

    private var automationCard: some View {
        SignflowLightCard {
            VStack(alignment: .leading, spacing: 12) {
                Toggle(
                    isOn: Binding(
                        get: { coordinator.autoRefreshEnabled },
                        set: { coordinator.updateAutoRefresh($0) }
                    )
                ) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Фоновое автообновление")
                            .font(.system(size: 15, weight: .semibold))
                            .foregroundColor(SignflowPalette.lightHeading)
                        Text("BGAppRefreshTask + BGProcessingTask (на зарядке и по Wi-Fi каждые ~12 ч).")
                            .font(.system(size: 12))
                            .foregroundColor(SignflowPalette.lightMuted)
                    }
                }

                Divider()

                Toggle(
                    isOn: Binding(
                        get: { coordinator.autoRefreshSelf },
                        set: { coordinator.updateAutoRefreshSelf($0) }
                    )
                ) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Автообновлять сам Signflow")
                            .font(.system(size: 15, weight: .semibold))
                            .foregroundColor(SignflowPalette.lightHeading)
                        Text("Переподписывает сам Signflow последним в очереди без добавления своего .ipa.")
                            .font(.system(size: 12))
                            .foregroundColor(SignflowPalette.lightMuted)
                    }
                }

                Divider()

                Toggle(
                    isOn: Binding(
                        get: { coordinator.expiryRemindersEnabled },
                        set: { coordinator.updateExpiryReminders($0) }
                    )
                ) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Напоминания за 24 ч и 3 ч")
                            .font(.system(size: 15, weight: .semibold))
                            .foregroundColor(SignflowPalette.lightHeading)
                        Text("Локальное уведомление, если сертификат скоро истечёт.")
                            .font(.system(size: 12))
                            .foregroundColor(SignflowPalette.lightMuted)
                    }
                }

                VStack(alignment: .leading, spacing: 4) {
                    Text("Надёжный автозапуск в «Командах» (Shortcuts):")
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundColor(SignflowPalette.lightHeading)
                    Text("1. Откройте «Команды» → «Автоматизация» → «+».\n2. Выберите «Время суток» (например, 03:00) или «Зарядное устройство» → «Немедленный запуск».\n3. Добавьте действие Signflow «Обновить подписи» (или «Открыть URL» `signflow-refresh://refresh`).")
                        .font(.system(size: 12))
                        .foregroundColor(SignflowPalette.lightMuted)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(
                    RoundedRectangle(cornerRadius: 11, style: .continuous)
                        .fill(SignflowPalette.lightHelp)
                )
            }
        }
    }

    private var anisetteCard: some View {
        SignflowLightCard {
            VStack(alignment: .leading, spacing: 10) {
                Text("Сервер Anisette (HTTPS)")
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundColor(SignflowPalette.lightHeading)
                TextField("Оставьте пустым для сервера по умолчанию", text: $anisetteField)
                    .keyboardType(.URL)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .signflowLightField()

                HStack {
                    Spacer()
                    Button("Сохранить URL") {
                        Task { await saveAnisette() }
                    }
                    .buttonStyle(FlowButtonStyle(tone: .outline, roundness: 10, minHeight: 36))
                }
            }
        }
    }

    private func importPairing(_ url: URL) async {
        errorMessage = nil
        savedNote = nil
        do {
            let summary = try await coordinator.importPairingURL(url)
            savedNote = "Сопряжение импортировано для UDID \(summary.udid)."
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func saveAnisette() async {
        errorMessage = nil
        savedNote = nil
        do {
            try await coordinator.updateAnisetteUrl(anisetteField)
            savedNote = "Сервер Anisette сохранён."
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}
