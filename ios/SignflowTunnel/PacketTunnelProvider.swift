import Foundation
import NetworkExtension

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private static let clientAddress: [UInt8] = [10, 7, 0, 2]
    private static let loopbackAddress: [UInt8] = [10, 7, 0, 1]
    private var running = false

    override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "10.7.0.1")
        let ipv4 = NEIPv4Settings(
            addresses: ["10.7.0.2"],
            subnetMasks: ["255.255.255.0"]
        )
        // Strictly route ONLY 10.7.0.1/32 into this loopback tunnel. Never intercept default all-traffic routes.
        ipv4.includedRoutes = [
            NEIPv4Route(destinationAddress: "10.7.0.1", subnetMask: "255.255.255.255")
        ]
        settings.ipv4Settings = ipv4
        settings.mtu = 1500

        setTunnelNetworkSettings(settings) { [weak self] error in
            if let error {
                completionHandler(error)
                return
            }
            guard let self else {
                completionHandler(nil)
                return
            }
            self.running = true
            self.pumpLoopbackPackets()
            completionHandler(nil)
        }
    }

    override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        running = false
        completionHandler()
    }

    private func pumpLoopbackPackets() {
        packetFlow.readPackets { [weak self] packets, protocols in
            guard let self, self.running else { return }
            var reflectedPackets: [Data] = []
            var reflectedProtocols: [NSNumber] = []
            reflectedPackets.reserveCapacity(packets.count)
            reflectedProtocols.reserveCapacity(packets.count)

            for (packet, proto) in zip(packets, protocols) {
                if proto.int32Value == AF_INET, let reflected = Self.reflectIPv4TcpLoopback(packet) {
                    reflectedPackets.append(reflected)
                    reflectedProtocols.append(proto)
                }
            }

            if !reflectedPackets.isEmpty {
                self.packetFlow.writePackets(reflectedPackets, withProtocols: reflectedProtocols)
            }
            self.pumpLoopbackPackets()
        }
    }

    /// Reflects IPv4 TCP packets between 10.7.0.2 and 10.7.0.1 with recomputed RFC 791 & RFC 793 checksums.
    static func reflectIPv4TcpLoopback(_ raw: Data) -> Data? {
        guard raw.count >= 40 else { return nil }
        let bytes = [UInt8](raw)
        let version = bytes[0] >> 4
        let ihl = Int(bytes[0] & 0x0F) * 4
        guard version == 4, ihl >= 20, bytes.count >= ihl + 20 else { return nil }

        let totalLen = (Int(bytes[2]) << 8) | Int(bytes[3])
        guard totalLen == bytes.count else { return nil }
        guard bytes[9] == 6 else { return nil } // TCP only

        let src = Array(bytes[12..<16])
        let dst = Array(bytes[16..<20])
        let isOutbound = (src == clientAddress && dst == loopbackAddress)
        let isReturn = (src == loopbackAddress && dst == clientAddress)
        guard isOutbound || isReturn else { return nil }

        var out = bytes
        // Swap source and destination IPv4 addresses.
        out.replaceSubrange(12..<16, with: dst)
        out.replaceSubrange(16..<20, with: src)

        // Zero and recompute IPv4 header checksum (bytes 10..12).
        out[10] = 0
        out[11] = 0
        let ipSum = checksum16(out[0..<ihl])
        out[10] = UInt8((ipSum >> 8) & 0xFF)
        out[11] = UInt8(ipSum & 0xFF)

        // Recompute TCP checksum with pseudo-header (TCP checksum field at ihl + 16..ihl + 18).
        let tcpLen = totalLen - ihl
        out[ihl + 16] = 0
        out[ihl + 17] = 0
        var pseudo = [UInt8]()
        pseudo.reserveCapacity(12 + tcpLen)
        pseudo.append(contentsOf: out[12..<16])
        pseudo.append(contentsOf: out[16..<20])
        pseudo.append(0)
        pseudo.append(6)
        pseudo.append(UInt8((tcpLen >> 8) & 0xFF))
        pseudo.append(UInt8(tcpLen & 0xFF))
        pseudo.append(contentsOf: out[ihl..<totalLen])
        let tcpSum = checksum16(pseudo[0..<pseudo.count])
        out[ihl + 16] = UInt8((tcpSum >> 8) & 0xFF)
        out[ihl + 17] = UInt8(tcpSum & 0xFF)

        return Data(out)
    }

    private static func checksum16<S: RandomAccessCollection>(_ slice: S) -> UInt16 where S.Element == UInt8, S.Index == Int {
        var sum: UInt32 = 0
        var idx = slice.startIndex
        while idx + 1 < slice.endIndex {
            let word = (UInt32(slice[idx]) << 8) | UInt32(slice[idx + 1])
            sum += word
            idx += 2
        }
        if idx < slice.endIndex {
            sum += UInt32(slice[idx]) << 8
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16)
        }
        return ~UInt16(sum & 0xFFFF)
    }
}
