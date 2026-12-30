import AppIntents
import Foundation

struct RefreshSignaturesIntent: AppIntent {
    static let title: LocalizedStringResource = "Обновить подписи"
    static let description = IntentDescription("Переподписывает и обновляет sideloaded IPA через локальный loopback 10.7.0.1.")
    static let openAppWhenRun: Bool = false

    @MainActor
    func perform() async throws -> some IntentResult & ProvidesDialog {
        await RefreshCoordinator.shared.runOneTapRefresh()
        if let err = RefreshCoordinator.shared.errorMessage {
            return .result(dialog: IntentDialog(stringLiteral: err))
        }
        return .result(dialog: IntentDialog(stringLiteral: RefreshCoordinator.shared.statusMessage))
    }
}

struct SignflowShortcutsProvider: AppShortcutsProvider {
    static var appShortcuts: [AppShortcut] {
        AppShortcut(
            intent: RefreshSignaturesIntent(),
            phrases: [
                "Обновить подписи в \(.applicationName)",
                "Refresh apps in \(.applicationName)",
            ],
            shortTitle: "Обновить подписи",
            systemImageName: "arrow.triangle.2.circlepath"
        )
    }
}
