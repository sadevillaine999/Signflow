import BackgroundTasks
import Foundation

enum BackgroundScheduler {
    private static let registerLock = NSLock()
    private static var registered = false

    static var permittedIdentifiers: [String] {
        (Bundle.main.object(forInfoDictionaryKey: "BGTaskSchedulerPermittedIdentifiers") as? [String]) ?? []
    }

    static var refreshTaskIdentifier: String {
        if let found = permittedIdentifiers.first(where: { $0.hasSuffix(".auto") }) {
            return found
        }
        let bid = Bundle.main.bundleIdentifier ?? "app.signflow.refresh"
        return "\(bid).auto"
    }

    static var processingTaskIdentifier: String {
        if let found = permittedIdentifiers.first(where: { $0.hasSuffix(".processing") }) {
            return found
        }
        let bid = Bundle.main.bundleIdentifier ?? "app.signflow.refresh"
        return "\(bid).processing"
    }

    static func register() {
        registerLock.lock()
        let shouldRegister = !registered
        if shouldRegister {
            registered = true
        }
        registerLock.unlock()
        guard shouldRegister else { return }

        BGTaskScheduler.shared.register(forTaskWithIdentifier: refreshTaskIdentifier, using: nil) { task in
            guard let refreshTask = task as? BGAppRefreshTask else {
                task.setTaskCompleted(success: false)
                return
            }
            handleTask(refreshTask)
        }

        BGTaskScheduler.shared.register(forTaskWithIdentifier: processingTaskIdentifier, using: nil) { task in
            guard let procTask = task as? BGProcessingTask else {
                task.setTaskCompleted(success: false)
                return
            }
            handleTask(procTask)
        }
    }

    static func syncSchedule(enabled: Bool) {
        let refreshId = refreshTaskIdentifier
        let processingId = processingTaskIdentifier
        BGTaskScheduler.shared.cancel(taskRequestWithIdentifier: refreshId)
        BGTaskScheduler.shared.cancel(taskRequestWithIdentifier: processingId)
        guard enabled else { return }

        let nextDate = Date(timeIntervalSinceNow: 12 * 60 * 60)

        let refreshReq = BGAppRefreshTaskRequest(identifier: refreshId)
        refreshReq.earliestBeginDate = nextDate
        try? BGTaskScheduler.shared.submit(refreshReq)

        let procReq = BGProcessingTaskRequest(identifier: processingId)
        procReq.earliestBeginDate = nextDate
        procReq.requiresNetworkConnectivity = true
        procReq.requiresExternalPower = true
        try? BGTaskScheduler.shared.submit(procReq)
    }

    private static func handleTask(_ task: BGTask) {
        let state = LocalStore.load()
        syncSchedule(enabled: state.autoRefreshEnabled)

        let worker = Task { @MainActor in
            let ok = await RefreshCoordinator.shared.runOneTapRefresh(background: true)
            task.setTaskCompleted(success: ok)
        }
        task.expirationHandler = {
            worker.cancel()
        }
    }
}
