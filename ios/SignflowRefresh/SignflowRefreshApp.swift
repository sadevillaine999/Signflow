import SwiftUI

@main
struct SignflowRefreshApp: App {
    @StateObject private var coordinator = RefreshCoordinator.shared

    var body: some Scene {
        WindowGroup {
            ContentView()
                .environmentObject(coordinator)
                .onOpenURL { url in
                    if url.scheme?.lowercased() == "signflow-refresh",
                       url.host?.lowercased() == "refresh" {
                        Task {
                            await coordinator.runOneTapRefresh()
                        }
                    }
                }
        }
    }
}
