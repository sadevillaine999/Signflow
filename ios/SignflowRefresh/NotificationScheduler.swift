import Foundation
import UserNotifications

enum NotificationScheduler {
    private static let id24h = "signflow.expiry.24h"
    private static let id3h = "signflow.expiry.3h"
    private static let allIds = [id24h, id3h]

    @discardableResult
    static func requestAuthorization() async -> Bool {
        (try? await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound, .badge])) ?? false
    }

    static func syncExpiryReminders(
        enabled: Bool,
        selfExpiry: Date?,
        selfName: String,
        records: [AppRefreshRecord],
        now: Date = Date()
    ) {
        let center = UNUserNotificationCenter.current()
        center.removePendingNotificationRequests(withIdentifiers: allIds)
        guard enabled else { return }

        var candidates: [(name: String, date: Date)] = []
        if let selfExpiry {
            candidates.append((selfName, selfExpiry))
        }
        for rec in records where rec.expiresAt > 0 {
            candidates.append((rec.appName, Date(timeIntervalSince1970: rec.expiresAt)))
        }
        guard let earliest = candidates.min(by: { $0.date < $1.date }) else {
            return
        }

        scheduleReminder(
            center: center,
            identifier: id24h,
            fireDate: earliest.date.addingTimeInterval(-24 * 3600),
            now: now,
            title: "Скоро истечёт подпись Signflow",
            body: "До окончания сертификата «\(earliest.name)» осталось меньше 24 часов. Откройте Signflow или включите автообновление."
        )
        scheduleReminder(
            center: center,
            identifier: id3h,
            fireDate: earliest.date.addingTimeInterval(-3 * 3600),
            now: now,
            title: "Срочно: подпись истекает через 3 часа",
            body: "Нажмите «Обновить подписи» в Signflow, чтобы «\(earliest.name)» не перестал открываться."
        )
    }

    private static func scheduleReminder(
        center: UNUserNotificationCenter,
        identifier: String,
        fireDate: Date,
        now: Date,
        title: String,
        body: String
    ) {
        let delay = fireDate.timeIntervalSince(now)
        guard delay > 60 else { return }

        let content = UNMutableNotificationContent()
        content.title = title
        content.body = body
        content.sound = .default

        let trigger = UNTimeIntervalNotificationTrigger(timeInterval: delay, repeats: false)
        let request = UNNotificationRequest(identifier: identifier, content: content, trigger: trigger)
        center.add(request, withCompletionHandler: nil)
    }
}
