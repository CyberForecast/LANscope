import Foundation

public enum Whois {
    static func ask(_ server: String, _ query: String, token: CancelToken) -> String? {
        guard let ip = Resolver.ipv4(server).first,
              let d = TCP.exchange(ip, 43, request: Array((query + "\r\n").utf8), timeoutMs: 8000, maxBytes: 128 * 1024, token: token), !d.isEmpty else { return nil }
        // Hay servidores que todavía responden en Latin-1.
        return String(bytes: d, encoding: .utf8) ?? String(bytes: d, encoding: .isoLatin1)
    }

    static func field(_ names: [String], in text: String) -> String? {
        for line in text.components(separatedBy: .newlines) {
            let l = line.trimmingCharacters(in: .whitespaces)
            for n in names where l.lowercased().hasPrefix(n + ":") {
                let v = l.dropFirst(n.count + 1).trimmingCharacters(in: .whitespaces)
                if !v.isEmpty { return v.replacingOccurrences(of: "whois://", with: "") }
            }
        }
        return nil
    }

    /// Pregunta a IANA quién lleva el dominio o la IP y sigue hasta el registro que corresponda. Bloqueante.
    public static func lookup(_ text: String, token: CancelToken = .init()) -> String {
        let q = Resolver.hostOnly(text).lowercased()
        guard !q.isEmpty else { return "Escribe un dominio o una IP." }
        guard let root = ask("whois.iana.org", q, token: token) else { return "No se pudo contactar con el servidor WHOIS." }
        guard let server = field(["refer", "whois"], in: root) else { return root }
        guard let first = ask(server, q, token: token) else { return "El servidor \(server) no responde.\n\n" + root }
        var out = "— \(server) —\n" + first
        if let next = field(["registrar whois server"], in: first), next.lowercased() != server.lowercased(), !next.contains("/"),
           let second = ask(next, q, token: token) { out += "\n— \(next) —\n" + second }
        return out
    }
}

/// Lectura básica de un certificado X.509 (formato DER).
public struct CertificateInfo: Hashable, Sendable {
    public var subject = "", issuer = ""
    public var organization: String?
    public var notBefore: Date?, notAfter: Date?
    public var names: [String] = []

    public var daysLeft: Int? { notAfter.map { Int(floor($0.timeIntervalSinceNow / 86400)) } }

    public init?(der: [UInt8]) {
        var top = SNMP.Reader(der)
        guard let (t0, cert) = top.next(), t0 == 0x30 else { return nil }
        var c = SNMP.Reader(cert)
        guard let (t1, tbs) = c.next(), t1 == 0x30 else { return nil }
        var r = SNMP.Reader(tbs)
        guard var field = r.next() else { return nil }
        if field.0 == 0xa0 { guard let n = r.next() else { return nil }; field = n } // versión
        guard r.next() != nil, let iss = r.next(), let val = r.next(), let sub = r.next() else { return nil }
        let i = CertificateInfo.name(iss.1), s = CertificateInfo.name(sub.1)
        issuer = [i.org, i.cn].compactMap { $0 }.joined(separator: " · ")
        subject = s.cn ?? s.org ?? ""
        organization = s.org
        var v = SNMP.Reader(val.1)
        if let a = v.next(), let b = v.next() {
            notBefore = CertificateInfo.date(a)
            notAfter = CertificateInfo.date(b)
        }
        while let f = r.next() {
            guard f.0 == 0xa3 else { continue }
            var e = SNMP.Reader(f.1)
            guard let seq = e.next() else { break }
            var list = SNMP.Reader(seq.1)
            while let ext = list.next() {
                var x = SNMP.Reader(ext.1)
                guard let oid = x.next(), oid.1 == [0x55, 0x1d, 0x11] else { continue }
                var value = x.next()
                if value?.0 == 1 { value = x.next() }
                guard let value else { continue }
                var o = SNMP.Reader(value.1)
                guard let san = o.next() else { continue }
                var n = SNMP.Reader(san.1)
                while let g = n.next() {
                    if g.0 == 0x82 { names.append(String(decoding: g.1, as: UTF8.self)) }
                    if g.0 == 0x87, g.1.count == 4 { names.append(g.1.map(String.init).joined(separator: ".")) }
                }
            }
        }
    }

    static func name(_ d: [UInt8]) -> (cn: String?, org: String?) {
        var cn: String?, org: String?
        var sets = SNMP.Reader(d)
        while let set = sets.next() {
            var s = SNMP.Reader(set.1)
            while let attr = s.next() {
                var a = SNMP.Reader(attr.1)
                guard let oid = a.next(), let v = a.next() else { continue }
                if oid.1 == [0x55, 4, 3] { cn = String(decoding: v.1, as: UTF8.self) }
                if oid.1 == [0x55, 4, 10] { org = String(decoding: v.1, as: UTF8.self) }
            }
        }
        return (cn, org)
    }

    static func date(_ f: (UInt8, [UInt8])) -> Date? {
        var s = String(decoding: f.1, as: UTF8.self)
        if f.0 == 0x17, let y = Int(s.prefix(2)) { s = (y < 50 ? "20" : "19") + s }
        let df = DateFormatter()
        df.locale = Locale(identifier: "en_US_POSIX")
        df.timeZone = TimeZone(identifier: "UTC")
        df.dateFormat = "yyyyMMddHHmmss'Z'"
        return df.date(from: s)
    }
}

/// Comprobaciones que no son web. La web usa URLSession y está en la app.
public enum Checks {
    public static func run(_ t: MonitorTarget, dnsServer: IPv4, token: CancelToken = .init()) -> MonitorCheck {
        func up(_ ms: Double, _ detail: String) -> MonitorCheck {
            .init(status: ms > t.slowMs ? .slow : .up, ms: ms, detail: detail)
        }
        let host = Resolver.hostOnly(t.address)
        if t.kind == .dns {
            let r = DNSClient.query(host, DNSType.a.rawValue, server: dnsServer, token: token)
            if let e = r.error { return .init(status: .down, ms: nil, detail: e) }
            return up(r.ms, r.records.filter { $0.type == 1 }.map(\.value).joined(separator: ", "))
        }
        guard let ip = Resolver.ipv4(host).first else { return .init(status: .down, ms: nil, detail: "No se encuentra \(host)") }
        switch t.kind {
        case .ping:
            var last = PingReply(seq: 0, ms: nil, ttl: nil)
            // Tres intentos: un paquete perdido suelto no significa que el equipo esté caído.
            for i in 0..<3 where !token.isCancelled {
                last = ICMP.once(ip, seq: i)
                if let ms = last.ms { return up(ms, "Responde al ping (\(ip))") }
            }
            return .init(status: .down, ms: nil, detail: last.error ?? "No responde al ping (\(ip))")
        default:
            let r = TCP.probe(ip, t.port, timeoutMs: 4000, token: token)
            switch r.state {
            case .open: return up(r.ms, "Puerto \(t.port) abierto (\(PortCatalog.name(t.port)))")
            case .closed: return .init(status: .down, ms: nil, detail: "El equipo responde, pero el puerto \(t.port) está cerrado")
            case .filtered: return .init(status: .down, ms: nil, detail: "El puerto \(t.port) no responde")
            }
        }
    }
}
