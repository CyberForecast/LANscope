import Foundation
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

struct ICMPMessage {
    var from: IPv4
    var type: UInt8
    var code: UInt8
    var id: UInt16
    var seq: UInt16
    var ttl: Int?
}

final class ICMPSocket {
    let fd: Int32

    init?() {
        fd = socket(AF_INET, Sys.icmpType, Sys.icmpProto)
        guard fd >= 0 else { return nil }
        Sys.setNonBlocking(fd)
        var size: Int32 = 256 * 1024
        setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, socklen_t(MemoryLayout<Int32>.size))
    }

    deinit { close(fd) }

    func setTTL(_ ttl: Int) {
        var value = Int32(ttl)
        setsockopt(fd, Int32(IPPROTO_IP), IP_TTL, &value, socklen_t(MemoryLayout<Int32>.size))
    }

    func sendEcho(to ip: IPv4, id: UInt16, seq: UInt16, payload: Int = 32) -> Int32 {
        Sys.send(fd, ICMPSocket.echoRequest(id: id, seq: seq, payload: payload), to: ip, port: 0)
    }

    static func echoRequest(id: UInt16, seq: UInt16, payload: Int) -> [UInt8] {
        var p: [UInt8] = [8, 0, 0, 0, UInt8(id >> 8), UInt8(id & 0xff), UInt8(seq >> 8), UInt8(seq & 0xff)]
        for i in 0..<max(0, payload) { p.append(UInt8(0x61 + i % 23)) }
        let sum = checksum(p)
        p[2] = UInt8(sum >> 8)
        p[3] = UInt8(sum & 0xff)
        return p
    }

    static func checksum(_ bytes: [UInt8]) -> UInt16 {
        var sum: UInt32 = 0
        var i = 0
        while i + 1 < bytes.count { sum += UInt32(bytes[i]) << 8 | UInt32(bytes[i + 1]); i += 2 }
        if i < bytes.count { sum += UInt32(bytes[i]) << 8 }
        while sum >> 16 != 0 { sum = sum & 0xffff + sum >> 16 }
        return ~UInt16(truncatingIfNeeded: sum)
    }

    /// Lee un mensaje si lo hay antes de que pasen `ms`.
    func receive(ms: Double) -> ICMPMessage? {
        guard Sys.waitReadable(fd, ms: ms), let r = Sys.receive(fd) else { return nil }
        return ICMPSocket.parse(r.data, from: r.from)
    }

    static func parse(_ data: [UInt8], from: IPv4) -> ICMPMessage? {
        var offset = 0
        var ttl: Int?
        // iOS entrega el paquete con la cabecera IP delante; un ICMP nunca empieza por 0x4X.
        if data.count >= 20, data[0] >> 4 == 4 {
            offset = Int(data[0] & 0x0f) * 4
            ttl = Int(data[8])
        }
        guard data.count >= offset + 8 else { return nil }
        let type = data[offset]
        let code = data[offset + 1]
        var idAt = offset + 4
        if type == 3 || type == 11 {
            // Errores: dentro viaja la cabecera del paquete que enviamos nosotros.
            let inner = offset + 8
            guard data.count > inner, data[inner] >> 4 == 4 else { return nil }
            let innerICMP = inner + Int(data[inner] & 0x0f) * 4
            guard data.count >= innerICMP + 8, data[innerICMP] == 8 else { return nil }
            idAt = innerICMP + 4
        }
        return ICMPMessage(
            from: from, type: type, code: code,
            id: UInt16(data[idAt]) << 8 | UInt16(data[idAt + 1]),
            seq: UInt16(data[idAt + 2]) << 8 | UInt16(data[idAt + 3]),
            ttl: ttl
        )
    }
}

public struct PingReply: Identifiable, Hashable, Sendable {
    public var id: Int { seq }
    public let seq: Int
    /// `nil` si no hubo respuesta.
    public let ms: Double?
    public let ttl: Int?
    public let error: String?
    public init(seq: Int, ms: Double?, ttl: Int?, error: String? = nil) {
        self.seq = seq; self.ms = ms; self.ttl = ttl; self.error = error
    }
}

public struct PingStats: Sendable, Equatable {
    public var sent = 0, received = 0
    public var min = 0.0, avg = 0.0, max = 0.0, jitter = 0.0
    public var loss: Double { sent == 0 ? 0 : Double(sent - received) / Double(sent) * 100 }

    public init(_ replies: [PingReply]) {
        sent = replies.count
        let times = replies.compactMap(\.ms)
        received = times.count
        guard !times.isEmpty else { return }
        min = times.min()!
        max = times.max()!
        avg = times.reduce(0, +) / Double(times.count)
        if times.count > 1 {
            jitter = zip(times, times.dropFirst()).map { abs($0 - $1) }.reduce(0, +) / Double(times.count - 1)
        }
    }
}

public struct TraceHop: Identifiable, Hashable, Sendable {
    public var id: Int { ttl }
    public let ttl: Int
    public var ip: IPv4?
    public var times: [Double?]
    public var reached: Bool
    public var name: String?
    public var asn: String?
    public var best: Double? { times.compactMap { $0 }.min() }
}

public enum ICMP {
    static func describe(_ err: Int32) -> String {
        switch err {
        case EHOSTUNREACH: return "Sin ruta al equipo (¿permiso de red local denegado?)"
        case ENETUNREACH, ENETDOWN: return "Sin conexión de red"
        case EPERM, EACCES: return "iOS no permite este envío"
        default: return String(cString: strerror(err))
        }
    }

    /// Un ping. Bloqueante.
    public static func once(_ ip: IPv4, seq: Int = 0, timeoutMs: Double = 1500, payload: Int = 32) -> PingReply {
        guard let s = ICMPSocket() else { return .init(seq: seq, ms: nil, ttl: nil, error: "No se pudo abrir el socket ICMP") }
        let id = UInt16.random(in: 1...UInt16.max)
        let wire = UInt16(truncatingIfNeeded: seq)
        let start = Sys.nowMs()
        let err = s.sendEcho(to: ip, id: id, seq: wire, payload: payload)
        guard err == 0 else { return .init(seq: seq, ms: nil, ttl: nil, error: describe(err)) }
        while true {
            let left = timeoutMs - (Sys.nowMs() - start)
            guard left > 0 else { return .init(seq: seq, ms: nil, ttl: nil) }
            guard let m = s.receive(ms: left), m.id == id, m.seq == wire else { continue }
            if m.type == 0 { return .init(seq: seq, ms: Sys.nowMs() - start, ttl: m.ttl) }
            if m.type == 3 { return .init(seq: seq, ms: nil, ttl: nil, error: "Destino inalcanzable (\(m.from))") }
            if m.type == 11 { return .init(seq: seq, ms: nil, ttl: nil, error: "TTL agotado en \(m.from)") }
        }
    }

    public struct SweepResult: Sendable {
        public var replies: [IPv4: (ms: Double, ttl: Int?)] = [:]
        public var sendErrors = 0
        public var sent = 0
        public var lastError: String?
    }

    /// Ping a muchos equipos a la vez con un único socket. Bloqueante.
    public static func sweep(
        _ hosts: [IPv4], rounds: Int = 2, waitMs: Double = 900, token: CancelToken = .init(),
        progress: (Double) -> Void = { _ in },
        onReply: (IPv4, Double, Int?) -> Void = { _, _, _ in }
    ) -> SweepResult {
        var result = SweepResult()
        guard let s = ICMPSocket() else { result.lastError = "No se pudo abrir el socket ICMP"; return result }
        let id = UInt16.random(in: 1...UInt16.max)
        let wanted = Set(hosts)
        var sentAt: [UInt16: [IPv4: Double]] = [:]

        func drain(until deadline: Double) {
            repeat {
                guard let m = s.receive(ms: max(0, deadline - Sys.nowMs())) else {
                    if Sys.nowMs() >= deadline { return }
                    continue
                }
                guard m.type == 0, m.id == id, wanted.contains(m.from), result.replies[m.from] == nil,
                      let t = sentAt[m.seq]?[m.from] else { continue }
                let ms = Sys.nowMs() - t
                result.replies[m.from] = (ms, m.ttl)
                onReply(m.from, ms, m.ttl)
            } while !token.isCancelled
        }

        for round in 0..<max(1, rounds) {
            let seq = UInt16(round + 1)
            let pending = hosts.filter { result.replies[$0] == nil }
            for (i, host) in pending.enumerated() {
                if token.isCancelled { return result }
                sentAt[seq, default: [:]][host] = Sys.nowMs()
                result.sent += 1
                let err = s.sendEcho(to: host, id: id, seq: seq)
                if err != 0 { result.sendErrors += 1; result.lastError = describe(err) }
                drain(until: Sys.nowMs() + 2)
                if i % 8 == 0 {
                    progress((Double(round) + Double(i) / Double(max(1, pending.count))) / Double(rounds))
                }
            }
            drain(until: Sys.nowMs() + waitMs)
        }
        progress(1)
        return result
    }

    /// Traceroute por ICMP: sube el TTL salto a salto. Bloqueante.
    public static func traceroute(
        _ ip: IPv4, maxHops: Int = 30, probes: Int = 3, timeoutMs: Double = 1000,
        token: CancelToken = .init(), onHop: (TraceHop) -> Void
    ) -> String? {
        guard let s = ICMPSocket() else { return "No se pudo abrir el socket ICMP" }
        let id = UInt16.random(in: 1...UInt16.max)
        var seq: UInt16 = 0
        var silent = 0
        for ttl in 1...maxHops {
            var hop = TraceHop(ttl: ttl, ip: nil, times: [], reached: false)
            s.setTTL(ttl)
            for _ in 0..<probes {
                if token.isCancelled { return nil }
                seq &+= 1
                let start = Sys.nowMs()
                let err = s.sendEcho(to: ip, id: id, seq: seq)
                if err != 0 { return describe(err) }
                var time: Double?
                while Sys.nowMs() - start < timeoutMs {
                    guard let m = s.receive(ms: timeoutMs - (Sys.nowMs() - start)), m.id == id, m.seq == seq else { continue }
                    guard m.type == 0 || m.type == 11 || m.type == 3 else { continue }
                    time = Sys.nowMs() - start
                    hop.ip = m.from
                    if m.type != 11 { hop.reached = true }
                    break
                }
                hop.times.append(time)
            }
            onHop(hop)
            if hop.reached { return nil }
            silent = hop.ip == nil ? silent + 1 : 0
            if silent >= 8 { return "Ocho saltos seguidos sin respuesta: el destino o un cortafuegos descarta el ICMP." }
        }
        return nil
    }
}
