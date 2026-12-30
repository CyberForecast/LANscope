import Foundation
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

/// Diferencias entre iOS y Linux, juntas en un solo sitio.
enum Sys {
    #if canImport(Darwin)
    static let stream = SOCK_STREAM
    static let dgram = SOCK_DGRAM
    /// iOS permite ICMP sin privilegios solo con sockets de datagrama.
    static let icmpType = SOCK_DGRAM
    static let icmpProto = IPPROTO_ICMP
    #else
    static let stream = Int32(SOCK_STREAM.rawValue)
    static let dgram = Int32(SOCK_DGRAM.rawValue)
    static let icmpType = Int32(SOCK_RAW.rawValue)
    static let icmpProto = Int32(IPPROTO_ICMP)
    #endif

    static func nowMs() -> Double { Double(DispatchTime.now().uptimeNanoseconds) / 1_000_000 }

    static func setNonBlocking(_ fd: Int32) {
        _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK)
    }

    static func noSigPipe(_ fd: Int32) {
        #if canImport(Darwin)
        var on: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
        #endif
    }

    static var sendFlags: Int32 {
        #if canImport(Darwin)
        return 0
        #else
        return Int32(MSG_NOSIGNAL)
        #endif
    }

    static func withAddress<T>(_ ip: IPv4, _ port: UInt16, _ body: (UnsafePointer<sockaddr>, socklen_t) -> T) -> T {
        var a = sockaddr_in()
        #if canImport(Darwin)
        a.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        #endif
        a.sin_family = sa_family_t(AF_INET)
        a.sin_port = port.bigEndian
        a.sin_addr.s_addr = ip.raw.bigEndian
        return withUnsafePointer(to: &a) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { body($0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
    }

    /// Devuelve 0 si se envió, o el errno.
    static func send(_ fd: Int32, _ bytes: [UInt8], to ip: IPv4, port: UInt16) -> Int32 {
        let n = withAddress(ip, port) { sendto(fd, bytes, bytes.count, sendFlags, $0, $1) }
        return n < 0 ? errno : 0
    }

    static func receive(_ fd: Int32) -> (data: [UInt8], from: IPv4, port: UInt16)? {
        var buffer = [UInt8](repeating: 0, count: 9000)
        var a = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        let n = withUnsafeMutablePointer(to: &a) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { recvfrom(fd, &buffer, buffer.count, 0, $0, &len) }
        }
        guard n > 0 else { return nil }
        return (Array(buffer[0..<n]), IPv4(raw: UInt32(bigEndian: a.sin_addr.s_addr)), UInt16(bigEndian: a.sin_port))
    }

    /// Espera a que haya datos. `true` si se puede leer.
    static func waitReadable(_ fd: Int32, ms: Double) -> Bool {
        var p = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        return poll(&p, 1, Int32(max(0, ms.rounded(.up)))) > 0 && p.revents & Int16(POLLIN) != 0
    }

    static func waitWritable(_ fd: Int32, ms: Double) -> Bool {
        var p = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
        return poll(&p, 1, Int32(max(0, ms.rounded(.up)))) > 0
    }

    static func socketError(_ fd: Int32) -> Int32 {
        var err: Int32 = 0
        var len = socklen_t(MemoryLayout<Int32>.size)
        getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len)
        return err
    }
}

/// Marca de cancelación compartida con los hilos que hacen el trabajo de red.
public final class CancelToken: @unchecked Sendable {
    private let lock = NSLock()
    private var flag = false
    public init() {}
    public var isCancelled: Bool { lock.lock(); defer { lock.unlock() }; return flag }
    public func cancel() { lock.lock(); flag = true; lock.unlock() }
}

/// Ejecuta código bloqueante fuera del hilo principal y respeta la cancelación de la tarea.
public func offload<T>(_ body: @escaping (CancelToken) -> T) async -> T {
    let token = CancelToken()
    return await withTaskCancellationHandler {
        await withCheckedContinuation { (c: CheckedContinuation<T, Never>) in
            DispatchQueue.global(qos: .userInitiated).async { c.resume(returning: body(token)) }
        }
    } onCancel: { token.cancel() }
}

public enum Resolver {
    /// Convierte un nombre (o una IP escrita) en direcciones IPv4 usando el DNS del sistema.
    public static func ipv4(_ host: String) -> [IPv4] {
        let clean = host.trimmingCharacters(in: .whitespacesAndNewlines)
        if let ip = IPv4(clean) { return [ip] }
        guard !clean.isEmpty else { return [] }
        var hints = addrinfo()
        hints.ai_family = AF_INET
        hints.ai_socktype = Sys.stream
        var result: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(clean, nil, &hints, &result) == 0 else { return [] }
        defer { freeaddrinfo(result) }
        var out: [IPv4] = []
        var node = result
        while let n = node {
            if n.pointee.ai_family == AF_INET, let sa = n.pointee.ai_addr {
                let ip = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) {
                    IPv4(raw: UInt32(bigEndian: $0.pointee.sin_addr.s_addr))
                }
                if !out.contains(ip) { out.append(ip) }
            }
            node = n.pointee.ai_next
        }
        return out
    }

    /// Quita "https://", rutas y puertos de lo que escriba el usuario.
    public static func hostOnly(_ text: String) -> String {
        var t = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if let r = t.range(of: "://") { t = String(t[r.upperBound...]) }
        if let i = t.firstIndex(where: { $0 == "/" || $0 == "?" || $0 == "#" }) { t = String(t[..<i]) }
        if let at = t.lastIndex(of: "@") { t = String(t[t.index(after: at)...]) }
        if t.filter({ $0 == ":" }).count == 1, let i = t.firstIndex(of: ":") { t = String(t[..<i]) }
        return t
    }
}

public struct InterfaceInfo: Identifiable, Hashable, Sendable {
    public var id: String { name + address }
    public let name: String
    public let address: String
    public let mask: String?
    public let isIPv6: Bool

    public static func all() -> [InterfaceInfo] {
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0 else { return [] }
        defer { freeifaddrs(head) }
        var out: [InterfaceInfo] = []
        var node = head
        while let n = node {
            defer { node = n.pointee.ifa_next }
            guard let sa = n.pointee.ifa_addr else { continue }
            let up = n.pointee.ifa_flags & UInt32(IFF_UP) != 0
            guard up else { continue }
            let name = String(cString: n.pointee.ifa_name)
            let family = Int32(sa.pointee.sa_family)
            if family == AF_INET {
                let ip = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { UInt32(bigEndian: $0.pointee.sin_addr.s_addr) }
                var mask: String?
                if let m = n.pointee.ifa_netmask {
                    mask = m.withMemoryRebound(to: sockaddr_in.self, capacity: 1) {
                        IPv4(raw: UInt32(bigEndian: $0.pointee.sin_addr.s_addr)).description
                    }
                }
                out.append(.init(name: name, address: IPv4(raw: ip).description, mask: mask, isIPv6: false))
            } else if family == AF_INET6 {
                var host = [CChar](repeating: 0, count: 1025)
                if getnameinfo(sa, socklen_t(MemoryLayout<sockaddr_in6>.size), &host, 1025, nil, 0, NI_NUMERICHOST) == 0 {
                    out.append(.init(name: name, address: String(cString: host), mask: nil, isIPv6: true))
                }
            }
        }
        return out
    }
}
