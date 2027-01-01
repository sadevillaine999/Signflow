import Foundation
#if SIGNFLOW_EMBEDDED_TUNNEL
import NetworkExtension
#endif

enum TunnelMode: String, Sendable {
    case embeddedPacketTunnel
    case externalLoopbackVPN
}

enum TunnelControllerError: LocalizedError, Sendable {
    case loopbackUnavailable(String)
    case tunnelStartTimeout

    var errorDescription: String? {
        switch self {
        case let .loopbackUnavailable(detail):
            return "Loopback tunnel 10.7.0.1 is unavailable: \(detail)"
        case .tunnelStartTimeout:
            return "Embedded loopback tunnel did not connect in time."
        }
    }
}

enum TunnelController {
    static let loopbackHost = "10.7.0.1"
    static let lockdowndPort: UInt16 = 62078
    static var tunnelBundleID: String {
        let base = Bundle.main.bundleIdentifier?.trimmingCharacters(in: .whitespacesAndNewlines)
        if let base, !base.isEmpty {
            return "\(base).tunnel"
        }
        return "app.signflow.refresh.full.tunnel"
    }

    static var mode: TunnelMode {
        #if SIGNFLOW_EMBEDDED_TUNNEL
        return .embeddedPacketTunnel
        #else
        return .externalLoopbackVPN
        #endif
    }

    static var externalLoopbackConfig: String {
        """
        [Interface]
        PrivateKey = AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
        Address = 10.7.0.2/24
        MTU = 1500

        [Peer]
        PublicKey = //////////////////////////////////////////8=
        AllowedIPs = 10.7.0.1/32
        """
    }

    static func ensureLoopbackReady(pairingPath: String) async throws -> LoopbackProbeInfo {
        #if SIGNFLOW_EMBEDDED_TUNNEL
        try await ensureEmbeddedTunnelConnected()
        #endif
        do {
            return try await CoreBridge.probeLoopback(
                host: loopbackHost,
                port: lockdowndPort,
                pairingPath: pairingPath
            )
        } catch {
            throw TunnelControllerError.loopbackUnavailable(error.localizedDescription)
        }
    }

    #if SIGNFLOW_EMBEDDED_TUNNEL
    private static func ensureEmbeddedTunnelConnected() async throws {
        let managers = try await NETunnelProviderManager.loadAllFromPreferences()
        let manager: NETunnelProviderManager
        if let existing = managers.first(where: {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == tunnelBundleID
        }) {
            manager = existing
        } else {
            let created = NETunnelProviderManager()
            let proto = NETunnelProviderProtocol()
            proto.providerBundleIdentifier = tunnelBundleID
            proto.serverAddress = "10.7.0.1"
            created.protocolConfiguration = proto
            created.localizedDescription = "Signflow Local Loopback"
            created.isEnabled = true
            try await created.saveToPreferences()
            try await created.loadFromPreferences()
            manager = created
        }

        if !manager.isEnabled {
            manager.isEnabled = true
            try await manager.saveToPreferences()
            try await manager.loadFromPreferences()
        }

        if manager.connection.status != .connected {
            try manager.connection.startVPNTunnel()
            for _ in 0..<20 {
                if manager.connection.status == .connected {
                    return
                }
                try await Task.sleep(nanoseconds: 250_000_000)
            }
            if manager.connection.status != .connected {
                throw TunnelControllerError.tunnelStartTimeout
            }
        }
    }
    #endif
}
