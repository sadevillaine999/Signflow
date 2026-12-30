import BackgroundTasks
import Foundation

enum BackgroundScheduler {
    static let taskIdentifier = "app.signflow.refresh.auto"
    private static let registerLock = NSLock()
    private static var registered = false

    static func register() {
        registerLock.lock()
        let shouldRegister = !registered
        if shouldRegister {
            registered = true
        }
        registerLock.unlock()
        guard shouldRegister else { return }

        BGTaskScheduler.shared.register(forTaskWithIdentifier: taskIdentifier, using: nil) { task in
            guard let refreshTask = task as? BGAppRefreshTask else {
                task.setTaskCompleted(success: false)
                return
            }
            handle(refreshTask)
        }
    }

    static func syncSchedule(enabled: Bool) {
        BGTaskScheduler.shared.cancel(taskRequestWithIdentifier: taskIdentifier)
        guard enabled else { return }
        let request = BGAppRefreshTaskRequest(identifier: taskIdentifier)
        request.earliestBeginDate = Date(timeIntervalSinceNow: 12 * 60 * 60)
        try? BGTaskScheduler.shared.submit(request)
    }

    private static func handle(_ task: BGAppRefreshTask) {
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
