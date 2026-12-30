import Foundation

/// Dirección IPv4 guardada en orden de host.
public struct IPv4: Hashable, Comparable, Sendable, CustomStringConvertible {
    public var raw: UInt32

    public init(raw: UInt32) { self.raw = raw }

    public init?(_ text: String) {
        let parts = text.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return nil }
        var value: UInt32 = 0
        for part in parts {
            guard !part.isEmpty, part.count <= 3, part.allSatisfy({ $0.isASCII && $0.isNumber }),
                  let byte = UInt8(part) else { return nil }
            value = value << 8 | UInt32(byte)
        }
        raw = value
    }

    public var octets: [UInt8] {
        [UInt8(raw >> 24 & 0xff), UInt8(raw >> 16 & 0xff), UInt8(raw >> 8 & 0xff), UInt8(raw & 0xff)]
    }

    public var description: String { octets.map(String.init).joined(separator: ".") }

    public static func < (a: IPv4, b: IPv4) -> Bool { a.raw < b.raw }

    /// Nombre que se usa para la resolución inversa (4.3.2.1.in-addr.arpa).
    public var reverseName: String {
        octets.reversed().map(String.init).joined(separator: ".") + ".in-addr.arpa"
    }

    /// Redes privadas, enlace local y CGNAT.
    public var isPrivate: Bool {
        let o = octets
        return o[0] == 10 || o[0] == 127
            || (o[0] == 172 && (16...31).contains(o[1]))
            || (o[0] == 192 && o[1] == 168)
            || (o[0] == 169 && o[1] == 254)
            || (o[0] == 100 && (64...127).contains(o[1]))
    }
}

extension IPv4: Codable {
    public init(from decoder: Decoder) throws {
        let text = try decoder.singleValueContainer().decode(String.self)
        guard let ip = IPv4(text) else {
            throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "IP no válida: \(text)"))
        }
        self = ip
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        try c.encode(description)
    }
}

public struct Subnet: Hashable, Sendable, CustomStringConvertible {
    public let network: IPv4
    public let prefix: Int

    public init(ip: IPv4, prefix: Int) {
        let p = min(max(prefix, 0), 32)
        self.prefix = p
        network = IPv4(raw: ip.raw & Subnet.maskBits(p))
    }

    public init(ip: IPv4, mask: IPv4) {
        self.init(ip: ip, prefix: mask.raw.nonzeroBitCount)
    }

    /// Acepta "192.168.1.0/24", "192.168.1.5" o "10.0.0.0 255.255.0.0".
    public init?(_ text: String) {
        let clean = text.trimmingCharacters(in: .whitespaces)
        if let slash = clean.firstIndex(of: "/") {
            let tail = String(clean[clean.index(after: slash)...])
            guard let ip = IPv4(String(clean[..<slash])) else { return nil }
            if let p = Int(tail), (0...32).contains(p) { self.init(ip: ip, prefix: p); return }
            guard let m = IPv4(tail), Subnet.isValidMask(m) else { return nil }
            self.init(ip: ip, mask: m)
        } else {
            let parts = clean.split(separator: " ")
            if parts.count == 2, let ip = IPv4(String(parts[0])), let m = IPv4(String(parts[1])), Subnet.isValidMask(m) {
                self.init(ip: ip, mask: m)
            } else if let ip = IPv4(clean) {
                self.init(ip: ip, prefix: 24)
            } else { return nil }
        }
    }

    static func maskBits(_ p: Int) -> UInt32 { p == 0 ? 0 : UInt32.max << UInt32(32 - p) }
    static func isValidMask(_ m: IPv4) -> Bool { maskBits(m.raw.nonzeroBitCount) == m.raw }

    public var mask: IPv4 { IPv4(raw: Subnet.maskBits(prefix)) }
    public var wildcard: IPv4 { IPv4(raw: ~mask.raw) }
    public var broadcast: IPv4 { IPv4(raw: network.raw | wildcard.raw) }
    public var addressCount: UInt64 { 1 << UInt64(32 - prefix) }
    public var usableCount: UInt64 { prefix >= 31 ? addressCount : addressCount - 2 }
    public var firstHost: IPv4 { prefix >= 31 ? network : IPv4(raw: network.raw + 1) }
    public var lastHost: IPv4 { prefix >= 31 ? broadcast : IPv4(raw: broadcast.raw - 1) }
    public var description: String { "\(network)/\(prefix)" }

    public func contains(_ ip: IPv4) -> Bool { ip.raw & mask.raw == network.raw }

    public var hosts: [IPv4] {
        (firstHost.raw...lastHost.raw).map(IPv4.init(raw:))
    }

    /// Una red enorme (/16, por ejemplo) no se puede barrer entera desde un iPhone:
    /// se limita a un trozo de tamaño `maxPrefix` alrededor de la IP propia.
    public func limited(around ip: IPv4, maxPrefix: Int = 22) -> Subnet {
        prefix < maxPrefix ? Subnet(ip: ip, prefix: 24) : self
    }
}
