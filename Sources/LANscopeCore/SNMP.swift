import Foundation

/// Cliente SNMP v2c mínimo. Sirve para leer del router su tabla ARP, que es la única
/// forma general de conocer las MAC desde un iPhone.
public enum SNMP {
    enum Value: Equatable { case bytes([UInt8]), int(Int), oid([Int]), end, other }

    static func length(_ n: Int) -> [UInt8] {
        n < 128 ? [UInt8(n)] : n < 256 ? [0x81, UInt8(n)] : [0x82, UInt8(n >> 8), UInt8(n & 0xff)]
    }
    static func tlv(_ tag: UInt8, _ body: [UInt8]) -> [UInt8] { [tag] + length(body.count) + body }
    static func integer(_ n: Int) -> [UInt8] {
        var out: [UInt8] = [], v = n
        repeat { out.insert(UInt8(v & 0xff), at: 0); v >>= 8 } while v > 0
        if out[0] & 0x80 != 0 { out.insert(0, at: 0) }
        return tlv(2, out)
    }
    static func oid(_ o: [Int]) -> [UInt8] {
        var out: [UInt8] = [UInt8(o[0] * 40 + o[1])]
        for part in o.dropFirst(2) {
            var chunk = [UInt8(part & 0x7f)], v = part >> 7
            while v > 0 { chunk.insert(UInt8(v & 0x7f) | 0x80, at: 0); v >>= 7 }
            out += chunk
        }
        return tlv(6, out)
    }

    static func request(community: String, id: Int, oid o: [Int], next: Bool) -> [UInt8] {
        let varbinds = tlv(0x30, tlv(0x30, oid(o) + [5, 0]))
        let pdu = tlv(next ? 0xa1 : 0xa0, integer(id) + integer(0) + integer(0) + varbinds)
        return tlv(0x30, integer(1) + tlv(4, Array(community.utf8)) + pdu)
    }

    struct Reader {
        let d: [UInt8]; var i = 0; let end: Int
        init(_ d: [UInt8]) { self.d = d; end = d.count }
        mutating func next() -> (UInt8, [UInt8])? {
            guard i + 2 <= end else { return nil }
            let tag = d[i]; var n = Int(d[i + 1]); i += 2
            if n & 0x80 != 0 {
                let c = n & 0x7f; n = 0
                guard c <= 3, i + c <= end else { return nil }
                for _ in 0..<c { n = n << 8 | Int(d[i]); i += 1 }
            }
            guard i + n <= end else { return nil }
            defer { i += n }
            return (tag, Array(d[i..<i + n]))
        }
    }

    static func int(_ b: [UInt8]) -> Int { b.prefix(8).reduce(0) { $0 << 8 | Int($1) } }

    static func parse(_ data: [UInt8]) -> (id: Int, oid: [Int], value: Value)? {
        var top = Reader(data)
        guard let (_, message) = top.next() else { return nil }
        var m = Reader(message)
        guard m.next() != nil, m.next() != nil, let (tag, pdu) = m.next(), tag == 0xa2 else { return nil }
        var p = Reader(pdu)
        guard let id = p.next(), let status = p.next(), p.next() != nil, let list = p.next() else { return nil }
        guard int(status.1) == 0 else { return nil }
        var l = Reader(list.1)
        guard let first = l.next() else { return nil }
        var v = Reader(first.1)
        guard let name = v.next(), let value = v.next() else { return nil }
        let out: Value
        switch value.0 {
        case 2, 0x41, 0x42, 0x43: out = .int(int(value.1))
        case 4: out = .bytes(value.1)
        case 6: out = .oid(decodeOID(value.1))
        case 0x80, 0x81, 0x82: out = .end
        default: out = .other
        }
        return (int(id.1), decodeOID(name.1), out)
    }

    static func decodeOID(_ b: [UInt8]) -> [Int] {
        guard let f = b.first else { return [] }
        var out = [Int(f) / 40, Int(f) % 40], v = 0
        for byte in b.dropFirst() {
            v = (v & 0xffffff) << 7 | Int(byte & 0x7f)
            if byte & 0x80 == 0 { out.append(v); v = 0 }
        }
        return out
    }

    static func ask(_ ip: IPv4, community: String, oid: [Int], next: Bool, port: UInt16, timeoutMs: Double, token: CancelToken) -> ([Int], Value)? {
        let id = Int.random(in: 1...30000)
        var out: ([Int], Value)?
        UDP.exchange([.init(ip, port, request(community: community, id: id, oid: oid, next: next))], listenMs: timeoutMs, token: token) { from, _, data in
            guard from == ip, let r = parse(data), r.id == id else { return false }
            out = (r.oid, r.value)
            return true
        }
        return out
    }

    /// Nombre y descripción que da el propio equipo.
    public static func system(_ ip: IPv4, community: String = "public", port: UInt16 = 161, token: CancelToken = .init()) -> (name: String?, descr: String?)? {
        guard let d = ask(ip, community: community, oid: [1, 3, 6, 1, 2, 1, 1, 1, 0], next: false, port: port, timeoutMs: 1200, token: token) else { return nil }
        let n = ask(ip, community: community, oid: [1, 3, 6, 1, 2, 1, 1, 5, 0], next: false, port: port, timeoutMs: 1200, token: token)
        func text(_ v: Value?) -> String? {
            guard case .bytes(let b)? = v, !b.isEmpty else { return nil }
            return String(decoding: b, as: UTF8.self)
        }
        return (text(n?.1), text(d.1))
    }

    /// Tabla ARP del equipo consultado (normalmente el router): IP → MAC.
    public static func arpTable(_ ip: IPv4, community: String = "public", port: UInt16 = 161, token: CancelToken = .init()) -> [IPv4: String] {
        let root = [1, 3, 6, 1, 2, 1, 4, 22, 1, 2]
        var current = root
        var out: [IPv4: String] = [:]
        for _ in 0..<1500 where !token.isCancelled {
            guard let (oid, value) = ask(ip, community: community, oid: current, next: true, port: port, timeoutMs: 1200, token: token),
                  oid.starts(with: root), oid.count >= root.count + 5, oid != current else { break }
            if case .bytes(let b) = value, let mac = MAC.from(b), let host = IPv4(oid.suffix(4).map(String.init).joined(separator: ".")) {
                out[host] = mac
            }
            current = oid
        }
        return out
    }
}
