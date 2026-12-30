import SwiftUI

struct HistorySheetView: View {
    @ObservedObject var coordinator: RefreshCoordinator
    @Environment(\.dismiss) private var dismiss

    private static let formatter: DateFormatter = {
        let f = DateFormatter()
        f.dateStyle = .short
        f.timeStyle = .short
        return f
    }()

    var body: some View {
        ZStack {
            SignflowPalette.lightBg.ignoresSafeArea()

            VStack(spacing: 0) {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("История")
                            .font(.system(size: 24, weight: .semibold))
                            .foregroundColor(SignflowPalette.lightHeading)
                        Text("Журнал обновлений подписи на этом iPhone")
                            .font(.system(size: 13))
                            .foregroundColor(SignflowPalette.lightMuted)
                    }
                    Spacer()
                    if !coordinator.persistedState.history.isEmpty {
                        Button("Очистить") {
                            coordinator.clearHistory()
                        }
                        .buttonStyle(FlowButtonStyle(tone: .outline, roundness: 10, minHeight: 34))
                    }
                    Button("Закрыть") {
                        dismiss()
                    }
                    .buttonStyle(FlowButtonStyle(tone: .ink, roundness: 10, minHeight: 34))
                }
                .padding(.horizontal, 18)
                .padding(.top, 16)
                .padding(.bottom, 12)

                if coordinator.persistedState.history.isEmpty {
                    Spacer()
                    VStack(spacing: 8) {
                        Text("Журнал пуст")
                            .font(.system(size: 17, weight: .semibold))
                            .foregroundColor(SignflowPalette.lightHeading)
                        Text("Здесь появятся результаты каждого продления сертификатов и установки IPA.")
                            .font(.system(size: 13))
                            .foregroundColor(SignflowPalette.lightMuted)
                            .multilineTextAlignment(.center)
                            .padding(.horizontal, 36)
                    }
                    Spacer()
                } else {
                    ScrollView {
                        LazyVStack(spacing: 10) {
                            ForEach(coordinator.persistedState.history) { entry in
                                historyRow(entry)
                            }
                        }
                        .padding(.horizontal, 18)
                        .padding(.bottom, 24)
                    }
                }
            }
        }
        .preferredColorScheme(.light)
    }

    private func historyRow(_ entry: RefreshHistoryEntry) -> some View {
        SignflowLightCard {
            VStack(alignment: .leading, spacing: 6) {
                HStack(alignment: .center, spacing: 8) {
                    Text(entry.appName)
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundColor(SignflowPalette.lightHeading)
                        .lineLimit(1)

                    Spacer()

                    Text(entry.success ? "Обновлено" : "Ошибка")
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundColor(entry.success ? Color(rgb: 0x1D6F52) : Color(rgb: 0xB84A39))
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background(
                            Capsule(style: .continuous)
                                .fill(entry.success ? Color(rgb: 0xE6F7F0) : Color(rgb: 0xFCECE9))
                        )
                }

                Text(entry.ipaFileName)
                    .font(.system(size: 12))
                    .foregroundColor(SignflowPalette.lightMuted)

                if !entry.message.isEmpty {
                    Text(entry.message)
                        .font(.system(size: 13))
                        .foregroundColor(SignflowPalette.lightText)
                        .fixedSize(horizontal: false, vertical: true)
                }

                Text(Self.formatter.string(from: Date(timeIntervalSince1970: entry.timestamp)))
                    .font(.system(size: 11))
                    .foregroundColor(SignflowPalette.lightMuted)
            }
        }
    }
}
