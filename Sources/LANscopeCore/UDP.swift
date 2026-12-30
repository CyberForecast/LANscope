import Foundation
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

public enum UDP {
    public struct Packet: Sendable {
        public var ip: IPv4, port: UInt16, data: [UInt8]
        public init(_ ip: IPv4, _ port: UInt16, _ data: [UInt8]) { self.ip = ip; self.port = port; self.data = data }
    }

    /// Envía muchos paquetes con un socket y recoge las respuestas. Todo es unicast, así que
    /// no necesita el permiso especial de multicast de Apple. Bloqueante.
    /// `onReply` devuelve `true` cuando ya no hace falta seguir escuchando.
    @discardableResult
    public static func exchange(
        _ packets: [Packet], listenMs: Double, token: CancelToken = .init(),
        onReply: (IPv4, UInt16, [UInt8]) -> Bool
    ) -> Int32 {
        let fd = socket(AF_INET, Sys.dgram, 0)
        guard fd >= 0 else { return errno }
        defer { close(fd) }
        Sys.setNonBlocking(fd)
        var size: Int32 = 512 * 1024
        setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, socklen_t(MemoryLayout<Int32>.size))
        var lastError: Int32 = 0
        for (i, p) in packets.enumerated() {
            if token.isCancelled { return lastError }
            let err = Sys.send(fd, p.data, to: p.ip, port: p.port)
            if err != 0 { lastError = err }
            while let r = Sys.receive(fd) { if onReply(r.from, r.port, r.data) { return 0 } }
            if i % 4 == 3 { usleep(1500) }
        }
        let deadline = Sys.nowMs() + listenMs
        while !token.isCancelled {
            let left = deadline - Sys.nowMs()
            guard left > 0 else { break }
            guard Sys.waitReadable(fd, ms: min(left, 200)) else { continue }
            while let r = Sys.receive(fd) { if onReply(r.from, r.port, r.data) { return 0 } }
        }
        return lastError
    }

    /// Paquete mágico de Wake-on-LAN.
    public static func magicPacket(_ mac: String) -> [UInt8]? {
        guard let m = MAC.normalize(mac) else { return nil }
        let bytes = m.split(separator: ":").compactMap { UInt8($0, radix: 16) }
        return [UInt8](repeating: 0xff, count: 6) + (0..<16).flatMap { _ in bytes }
    }

    public struct WakeResult: Sendable { public var broadcastOK: Bool; public var unicastOK: Bool }

    /// Prueba por difusión (iOS suele rechazarla sin permiso especial) y directo a la última IP conocida.
    public static func wake(_ mac: String, broadcast: IPv4?, lastIP: IPv4?) -> WakeResult? {
        guard let packet = magicPacket(mac) else { return nil }
        let fd = socket(AF_INET, Sys.dgram, 0)
        guard fd >= 0 else { return .init(broadcastOK: false, unicastOK: false) }
        defer { close(fd) }
        var on: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &on, socklen_t(MemoryLayout<Int32>.size))
        var result = WakeResult(broadcastOK: false, unicastOK: false)
        for _ in 0..<3 {
            for port: UInt16 in [9, 7] {
                if let b = broadcast, Sys.send(fd, packet, to: b, port: port) == 0 { result.broadcastOK = true }
                if let ip = lastIP, Sys.send(fd, packet, to: ip, port: port) == 0 { result.unicastOK = true }
            }
            usleep(60_000)
        }
        return result
    }
}

public enum MAC {
    /// Devuelve "AA:BB:CC:DD:EE:FF" a partir de cualquier formato habitual.
    public static func normalize(_ text: String) -> String? {
        let t = text.trimmingCharacters(in: .whitespaces).uppercased()
        var hex = ""
        if t.contains(":") || t.contains("-") {
            let parts = t.split(whereSeparator: { $0 == ":" || $0 == "-" })
            guard parts.count == 6, parts.allSatisfy({ (1...2).contains($0.count) }) else { return nil }
            hex = parts.map { $0.count == 1 ? "0\($0)" : String($0) }.joined()
        } else {
            hex = t.replacingOccurrences(of: ".", with: "")
        }
        guard hex.count == 12, hex.allSatisfy({ $0.isASCII && $0.isHexDigit }) else { return nil }
        guard hex != "000000000000", hex != "FFFFFFFFFFFF", hex != "020000000000" else { return nil }
        return format(hex)
    }

    static func format(_ hex: String) -> String {
        stride(from: 0, to: 12, by: 2).map {
            let a = hex.index(hex.startIndex, offsetBy: $0)
            return String(hex[a..<hex.index(a, offsetBy: 2)])
        }.joined(separator: ":")
    }

    static func from(_ bytes: [UInt8]) -> String? {
        guard bytes.count == 6 else { return nil }
        return normalize(bytes.map { String(format: "%02X", $0) }.joined())
    }

    /// Los móviles modernos usan MAC aleatoria en cada wifi: el bit "local" va a 1.
    public static func isRandomized(_ mac: String) -> Bool {
        guard let first = UInt8(mac.prefix(2), radix: 16) else { return false }
        return first & 0x02 != 0
    }

    /// Muchas direcciones IPv6 llevan la MAC dentro (formato EUI-64, con "ff:fe" en el centro).
    public static func fromIPv6(_ address: String) -> String? {
        let text = address.split(separator: "%").first.map(String.init) ?? address
        var raw = in6_addr()
        guard inet_pton(AF_INET6, text, &raw) == 1 else { return nil }
        let b = withUnsafeBytes(of: &raw) { Array($0) }
        guard b[11] == 0xff, b[12] == 0xfe, b[8] & 0x02 != 0 else { return nil }
        return from([b[8] ^ 0x02, b[9], b[10], b[13], b[14], b[15]])
    }
}

/// Fabricantes registrados en el IEEE.
public struct VendorDB: Sendable {
    private var table: [String: String] = [:]
    public init() {}
    public var count: Int { table.count }

    /// Una línea por prefijo: "AABBCC<tab>Fabricante" (6, 7 o 9 dígitos hexadecimales).
    public init(text: String) {
        table.reserveCapacity(60_000)
        for line in text.split(separator: "\n") {
            guard let tab = line.firstIndex(of: "\t") else { continue }
            table[String(line[..<tab])] = String(line[line.index(after: tab)...])
        }
    }

    public func vendor(_ mac: String) -> String? {
        let hex = mac.uppercased().filter(\.isHexDigit)
        for n in [9, 7, 6] where hex.count >= n {
            if let v = table[String(hex.prefix(n))] { return v }
        }
        return nil
    }
}
