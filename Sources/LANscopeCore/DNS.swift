import Foundation

public enum DNSType: UInt16, CaseIterable, Identifiable, Sendable {
    case a = 1, ns = 2, cname = 5, soa = 6, ptr = 12, mx = 15, txt = 16, aaaa = 28, srv = 33, caa = 257
    public var id: UInt16 { rawValue }
    public var label: String { String(describing: self).uppercased() }
}

public struct DNSRecord: Hashable, Sendable, Identifiable {
    public var id: String { "\(name)|\(type)|\(value)" }
    public var name: String
    public var type: UInt16
    public var ttl: UInt32
    public var value: String
    public var strings: [String] = []
    public var port: UInt16 = 0
    public var typeLabel: String { DNSType(rawValue: type)?.label ?? "TYPE\(type)" }
}

public struct DNSMessage: Sendable {
    public var id: UInt16
    public var rcode: Int
    public var records: [DNSRecord]

    public static func query(id: UInt16, questions: [(String, UInt16)]) -> [UInt8] {
        var m: [UInt8] = [UInt8(id >> 8), UInt8(id & 0xff), 0x01, 0x00, 0, UInt8(questions.count), 0, 0, 0, 0, 0, 0]
        for (name, type) in questions {
            for label in name.split(separator: ".") {
                let b = Array(label.utf8.prefix(63))
                m.append(UInt8(b.count))
                m += b
            }
            m += [0, UInt8(type >> 8), UInt8(type & 0xff), 0, 1]
        }
        return m
    }

    public init?(_ d: [UInt8]) {
        guard d.count >= 12, d[2] & 0x80 != 0 else { return nil }
        func u16(_ i: Int) -> Int { Int(d[i]) << 8 | Int(d[i + 1]) }
        id = UInt16(u16(0))
        rcode = Int(d[3] & 0x0f)
        records = []
        var i = 12
        for _ in 0..<u16(4) {
            guard let (_, n) = DNSMessage.name(d, i), n + 4 <= d.count else { return nil }
            i = n + 4
        }
        let total = u16(6) + u16(8) + u16(10)
        for _ in 0..<total {
            guard let (name, n) = DNSMessage.name(d, i), n + 10 <= d.count else { break }
            let type = UInt16(u16(n))
            let ttl = UInt32(u16(n + 4)) << 16 | UInt32(u16(n + 6))
            let len = u16(n + 8)
            let s = n + 10
            guard s + len <= d.count else { break }
            i = s + len
            var rec = DNSRecord(name: name, type: type, ttl: ttl, value: "")
            switch DNSType(rawValue: type) {
            case .a? where len == 4:
                rec.value = d[s..<s + 4].map(String.init).joined(separator: ".")
            case .aaaa? where len == 16:
                rec.value = DNSMessage.ipv6(Array(d[s..<s + 16]))
            case .ns?, .cname?, .ptr?:
                rec.value = DNSMessage.name(d, s)?.0 ?? ""
            case .mx? where len > 2:
                rec.value = "\(u16(s)) \(DNSMessage.name(d, s + 2)?.0 ?? "")"
            case .srv? where len > 6:
                rec.port = UInt16(u16(s + 4))
                rec.value = "\(DNSMessage.name(d, s + 6)?.0 ?? ""):\(rec.port)"
            case .soa?:
                guard let (m, a) = DNSMessage.name(d, s), let (r, b) = DNSMessage.name(d, a), b + 4 <= d.count else { continue }
                rec.value = "\(m) \(r) (serie \(UInt32(u16(b)) << 16 | UInt32(u16(b + 2))))"
            case .txt?:
                var p = s
                while p < s + len {
                    let n = Int(d[p])
                    guard p + 1 + n <= s + len else { break }
                    rec.strings.append(String(decoding: d[p + 1..<p + 1 + n], as: UTF8.self))
                    p += 1 + n
                }
                rec.value = rec.strings.joined()
            case .caa? where len > 2:
                let n = Int(d[s + 1])
                guard 2 + n <= len else { continue }
                rec.value = String(decoding: d[s + 2..<s + 2 + n], as: UTF8.self) + " " + String(decoding: d[s + 2 + n..<s + len], as: UTF8.self)
            default:
                rec.value = "\(len) bytes"
            }
            records.append(rec)
        }
    }

    static func ipv6(_ b: [UInt8]) -> String {
        let g = stride(from: 0, to: 16, by: 2).map { Int(b[$0]) << 8 | Int(b[$0 + 1]) }
        var best = (start: -1, len: 1), i = 0
        while i < 8 {
            var j = i
            while j < 8, g[j] == 0 { j += 1 }
            if j - i > best.len { best = (i, j - i) }
            i = max(j, i + 1)
        }
        func hex(_ s: ArraySlice<Int>) -> String { s.map { String($0, radix: 16) }.joined(separator: ":") }
        if best.start < 0 { return hex(g[...]) }
        return hex(g[..<best.start]) + "::" + hex(g[(best.start + best.len)...])
    }

    /// Lee un nombre comprimido. Devuelve el nombre y la posición siguiente.
    static func name(_ d: [UInt8], _ start: Int) -> (String, Int)? {
        var labels: [String] = [], i = start, next = -1, jumps = 0
        while true {
            guard i < d.count else { return nil }
            let n = Int(d[i])
            if n == 0 { if next < 0 { next = i + 1 }; break }
            if n & 0xc0 == 0xc0 {
                guard i + 1 < d.count, jumps < 30 else { return nil }
                if next < 0 { next = i + 2 }
                i = (n & 0x3f) << 8 | Int(d[i + 1])
                jumps += 1
                continue
            }
            guard n < 64, i + 1 + n <= d.count else { return nil }
            labels.append(String(decoding: d[i + 1..<i + 1 + n], as: UTF8.self))
            i += 1 + n
        }
        return (labels.joined(separator: "."), next)
    }
}

public struct DNSAnswer: Sendable {
    public var records: [DNSRecord]
    public var ms: Double
    public var error: String?
}

public enum DNSClient {
    public static let publicServers: [(name: String, ip: String)] = [
        ("Cloudflare", "1.1.1.1"), ("Google", "8.8.8.8"), ("Quad9", "9.9.9.9"),
        ("OpenDNS", "208.67.222.222"), ("AdGuard", "94.140.14.14"),
    ]

    /// Consulta directa a un servidor concreto. Bloqueante.
    public static func query(_ name: String, _ type: UInt16, server: IPv4, port: UInt16 = 53, timeoutMs: Double = 2000, token: CancelToken = .init()) -> DNSAnswer {
        let id = UInt16.random(in: 1...UInt16.max)
        let q = DNSMessage.query(id: id, questions: [(name, type)])
        let start = Sys.nowMs()
        for _ in 0..<2 where !token.isCancelled {
            var found: DNSMessage?
            let sent = Sys.nowMs()
            var ms = 0.0
            UDP.exchange([.init(server, port, q)], listenMs: timeoutMs / 2, token: token) { from, _, data in
                guard from == server, let m = DNSMessage(data), m.id == id else { return false }
                found = m
                ms = Sys.nowMs() - sent
                return true
            }
            if let m = found {
                let error: String?
                switch m.rcode {
                case 0: error = m.records.isEmpty ? "El nombre existe, pero no tiene registros de ese tipo" : nil
                case 2: error = "Fallo del servidor DNS (SERVFAIL)"
                case 3: error = "El dominio no existe (NXDOMAIN)"
                case 5: error = "El servidor ha rechazado la consulta (REFUSED)"
                default: error = "Error DNS \(m.rcode)"
                }
                return .init(records: m.rcode == 0 ? m.records : [], ms: ms, error: error)
            }
        }
        return .init(records: [], ms: Sys.nowMs() - start, error: "El servidor \(server) no responde")
    }

    /// Red y operador de una IP pública, por DNS, con el servicio de Team Cymru.
    public static func asn(_ ip: IPv4, server: IPv4) -> (asn: String, prefix: String, country: String, name: String)? {
        guard !ip.isPrivate else { return nil }
        let rev = ip.octets.reversed().map(String.init).joined(separator: ".")
        guard let row = text("\(rev).origin.asn.cymru.com", server) else { return nil }
        let f = row.split(separator: "|", omittingEmptySubsequences: false).map { $0.trimmingCharacters(in: .whitespaces) }
        guard f.count >= 3, let number = f[0].split(separator: " ").first else { return nil }
        let who: String = text("AS\(number).asn.cymru.com", server) ?? ""
        let name: String = who.split(separator: "|").last.map { $0.trimmingCharacters(in: .whitespaces) } ?? ""
        return ("AS\(number)", f[1], f[2], name)
    }

    private static func text(_ name: String, _ server: IPv4) -> String? {
        for r in query(name, DNSType.txt.rawValue, server: server).records where r.type == 16 { return r.value }
        return nil
    }

    public static func reverse(_ ip: IPv4, server: IPv4, timeoutMs: Double = 1200) -> String? {
        query(ip.reverseName, DNSType.ptr.rawValue, server: server, timeoutMs: timeoutMs).records.first { $0.type == 12 }?.value
    }
}
