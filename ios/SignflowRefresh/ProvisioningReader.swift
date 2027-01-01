import Foundation

struct SelfProvisioningInfo: Equatable, Sendable {
    let appName: String
    let bundleId: String
    let teamId: String?
    let creationDate: Date?
    let expirationDate: Date?
}

enum ProvisioningReader {
    private static let maxProfileBytes = 2 * 1024 * 1024

    static func readSelfProfile() -> SelfProvisioningInfo {
        let info = Bundle.main.infoDictionary ?? [:]
        let appName = ["CFBundleDisplayName", "CFBundleName", "CFBundleExecutable"]
            .compactMap { (info[$0] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) }
            .first(where: { !$0.isEmpty }) ?? "Signflow"
        let bundleId = (Bundle.main.bundleIdentifier?.trimmingCharacters(in: .whitespacesAndNewlines))
            .flatMap { $0.isEmpty ? nil : $0 } ?? "app.signflow.refresh"

        guard let url = Bundle.main.url(forResource: "embedded", withExtension: "mobileprovision"),
              let data = try? Data(contentsOf: url),
              data.count <= maxProfileBytes,
              let plistObj = extractPlist(from: data) else {
            return SelfProvisioningInfo(
                appName: appName,
                bundleId: bundleId,
                teamId: nil,
                creationDate: nil,
                expirationDate: nil
            )
        }

        let teamIds = plistObj["TeamIdentifier"] as? [String]
        let teamId = teamIds?.first?.trimmingCharacters(in: .whitespacesAndNewlines)
        let creationDate = plistObj["CreationDate"] as? Date
        let expirationDate = plistObj["ExpirationDate"] as? Date

        return SelfProvisioningInfo(
            appName: appName,
            bundleId: bundleId,
            teamId: (teamId?.isEmpty == false) ? teamId : nil,
            creationDate: creationDate,
            expirationDate: expirationDate
        )
    }

    static func baseBundleId(_ bundleId: String, teamId: String?) -> String {
        let clean = bundleId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let teamId = teamId?.trimmingCharacters(in: .whitespacesAndNewlines),
              !teamId.isEmpty else {
            return clean
        }
        let suffix = ".\(teamId)"
        if clean.count > suffix.count && clean.lowercased().hasSuffix(suffix.lowercased()) {
            return String(clean.dropLast(suffix.count))
        }
        return clean
    }

    static func isSelfBundleId(_ candidate: String) -> Bool {
        let low = candidate.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !low.isEmpty else { return false }
        if let current = Bundle.main.bundleIdentifier?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
           !current.isEmpty,
           low == current {
            return true
        }
        return low == "app.signflow.refresh"
            || low == "app.signflow.refresh.full"
            || (low.hasPrefix("app.signflow.refresh.") && !low.hasSuffix(".tunnel"))
    }

    static func matchesBundleId(ipaBundleId: String, installedBundleId: String, teamId: String?) -> Bool {
        let lhs = ipaBundleId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let rhs = installedBundleId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !lhs.isEmpty, !rhs.isEmpty else { return false }
        if lhs == rhs {
            return true
        }
        if baseBundleId(rhs, teamId: teamId).lowercased() == lhs {
            return true
        }
        if rhs.hasPrefix(lhs + ".") {
            let tail = String(rhs.dropFirst(lhs.count + 1))
            return !tail.isEmpty && !tail.contains(".")
        }
        return false
    }

    private static func extractPlist(from cmsData: Data) -> [String: Any]? {
        let startMarker = Data("<plist".utf8)
        let endMarker = Data("</plist>".utf8)
        guard let startRange = cmsData.range(of: startMarker),
              let endRange = cmsData.range(
                of: endMarker,
                options: .backwards,
                in: startRange.lowerBound..<cmsData.endIndex
              ) else {
            return nil
        }
        let xmlData = cmsData.subdata(in: startRange.lowerBound..<endRange.upperBound)
        return (try? PropertyListSerialization.propertyList(from: xmlData, options: [], format: nil)) as? [String: Any]
    }
}
