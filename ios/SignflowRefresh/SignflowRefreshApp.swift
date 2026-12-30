import SwiftUI

@main
struct SignflowRefreshApp: App {
    @Environment(\.scenePhase) private var scenePhase
    @StateObject private var coordinator = RefreshCoordinator.shared

    init() {
        BackgroundScheduler.register()
    }

    var body: some Scene {
        WindowGroup {
            ContentView()
                .environmentObject(coordinator)
                .onOpenURL { url in
                    Task {
                        if url.scheme?.lowercased() == "signflow-refresh",
                           url.host?.lowercased() == "refresh" {
                            await coordinator.runOneTapRefresh(background: false)
                        } else if url.isFileURL {
                            await coordinator.importFiles([url])
                        }
                    }
                }
                .onChange(of: scenePhase) { phase in
                    if phase == .background {
                        BackgroundScheduler.syncSchedule(enabled: coordinator.autoRefreshEnabled)
                    } else if phase == .active {
                        coordinator.reloadAll()
                    }
                }
        }
    }
}
