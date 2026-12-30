import Foundation
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

public enum PortState: String, Codable, Sendable {
    case open, closed, filtered
    public var label: String {
        switch self {
        case .open: return "Abierto"
        case .closed: return "Cerrado"
        case .filtered: return "Sin respuesta"
        }
    }
}

public struct ProbeResult: Hashable, Sendable {
    public let ip: IPv4
    public let port: UInt16
    public let state: PortState
    public let ms: Double
}

public enum TCP {
    /// iOS limita cada app a unos 256 descriptores abiertos; se deja margen para el resto.
    public static let maxConcurrency = 120

    /// Escáner TCP por conexión completa: muchas conexiones a la vez en un solo hilo. Bloqueante.
    public static func scan(
        _ targets: [(IPv4, UInt16)], concurrency: Int = 90, timeoutMs: Double = 700,
        token: CancelToken = .init(), onResult: (ProbeResult) -> Void
    ) {
        struct Pending { var ip: IPv4; var port: UInt16; var start: Double }
        var fds: [pollfd] = []
        var info: [Pending] = []
        var next = 0
        let limit = min(max(1, concurrency), maxConcurrency)

        func finish(_ i: Int, _ state: PortState) {
            let p = info[i]
            close(fds[i].fd)
            fds.swapAt(i, fds.count - 1); fds.removeLast()
            info.swapAt(i, info.count - 1); info.removeLast()
            onResult(.init(ip: p.ip, port: p.port, state: state, ms: Sys.nowMs() - p.start))
        }

        while next < targets.count || !fds.isEmpty {
            if token.isCancelled { fds.forEach { close($0.fd) }; return }
            while fds.count < limit, next < targets.count {
                let fd = socket(AF_INET, Sys.stream, 0)
                if fd < 0 {
                    // Sin descriptores libres: esperar a que terminen los que hay en curso.
                    if fds.isEmpty { usleep(50_000) }
                    break
                }
                let (ip, port) = targets[next]
                next += 1
                Sys.setNonBlocking(fd)
                Sys.noSigPipe(fd)
                let start = Sys.nowMs()
                let r = Sys.withAddress(ip, port) { connect(fd, $0, $1) }
                if r == 0 {
                    close(fd)
                    onResult(.init(ip: ip, port: port, state: .open, ms: Sys.nowMs() - start))
                } else if errno == EINPROGRESS {
                    fds.append(pollfd(fd: fd, events: Int16(POLLOUT), revents: 0))
                    info.append(.init(ip: ip, port: port, start: start))
                } else {
                    let state: PortState = errno == ECONNREFUSED ? .closed : .filtered
                    close(fd)
                    onResult(.init(ip: ip, port: port, state: state, ms: Sys.nowMs() - start))
                }
            }
            guard !fds.isEmpty else { continue }
            _ = poll(&fds, nfds_t(fds.count), 20)
            let now = Sys.nowMs()
            var i = fds.count - 1
            while i >= 0 {
                if fds[i].revents != 0 {
                    switch Sys.socketError(fds[i].fd) {
                    case 0: finish(i, fds[i].revents & Int16(POLLOUT) != 0 ? .open : .filtered)
                    case ECONNREFUSED, ECONNRESET: finish(i, .closed)
                    default: finish(i, .filtered)
                    }
                } else if now - info[i].start > timeoutMs {
                    finish(i, .filtered)
                }
                i -= 1
            }
        }
    }

    public static func probe(_ ip: IPv4, _ port: UInt16, timeoutMs: Double = 2500, token: CancelToken = .init()) -> ProbeResult {
        var out = ProbeResult(ip: ip, port: port, state: .filtered, ms: timeoutMs)
        scan([(ip, port)], concurrency: 1, timeoutMs: timeoutMs, token: token) { out = $0 }
        return out
    }

    /// Conecta, envía `request` (si hay) y lee hasta que el otro lado cierre o se agote el tiempo.
    public static func exchange(
        _ ip: IPv4, _ port: UInt16, request: [UInt8] = [], timeoutMs: Double = 3000,
        maxBytes: Int = 64 * 1024, firstChunkOnly: Bool = false, token: CancelToken = .init()
    ) -> [UInt8]? {
        let fd = socket(AF_INET, Sys.stream, 0)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        Sys.setNonBlocking(fd)
        Sys.noSigPipe(fd)
        let deadline = Sys.nowMs() + timeoutMs
        let r = Sys.withAddress(ip, port) { connect(fd, $0, $1) }
        if r != 0 {
            guard errno == EINPROGRESS, Sys.waitWritable(fd, ms: timeoutMs), Sys.socketError(fd) == 0 else { return nil }
        }
        var sent = 0
        while sent < request.count {
            guard !token.isCancelled, Sys.nowMs() < deadline else { return nil }
            let n = request[sent...].withUnsafeBytes { send(fd, $0.baseAddress, $0.count, Sys.sendFlags) }
            if n > 0 { sent += n } else if errno == EAGAIN { _ = Sys.waitWritable(fd, ms: 100) } else { return nil }
        }
        var out: [UInt8] = []
        var buffer = [UInt8](repeating: 0, count: 8192)
        while out.count < maxBytes, !token.isCancelled {
            let left = deadline - Sys.nowMs()
            guard left > 0 else { break }
            guard Sys.waitReadable(fd, ms: min(left, 200)) else { continue }
            let n = recv(fd, &buffer, buffer.count, 0)
            if n <= 0 { break }
            out.append(contentsOf: buffer[0..<n])
            if firstChunkOnly { break }
        }
        return out
    }

    /// Saludo que muestran muchos servicios al conectar (SSH, FTP, SMTP…).
    public static func banner(_ ip: IPv4, _ port: UInt16, timeoutMs: Double = 1200, token: CancelToken = .init()) -> String? {
        guard let data = exchange(ip, port, timeoutMs: timeoutMs, maxBytes: 512, firstChunkOnly: true, token: token), !data.isEmpty else { return nil }
        let text = String(decoding: data, as: UTF8.self)
            .components(separatedBy: .newlines).first?
            .filter { $0.isASCII && ($0.isLetter || $0.isNumber || $0.isPunctuation || $0.isSymbol || $0 == " ") }
            .trimmingCharacters(in: .whitespaces) ?? ""
        return text.count >= 3 ? String(text.prefix(120)) : nil
    }
}

/// HTTP mínimo sobre socket, para leer la web de un router o la ficha UPnP de un televisor.
public struct RawHTTP: Sendable {
    public var status: Int
    public var headers: [String: String]
    public var body: String

    public var title: String? {
        guard let a = body.range(of: "<title", options: .caseInsensitive),
              let b = body.range(of: ">", range: a.upperBound..<body.endIndex),
              let c = body.range(of: "</title", options: .caseInsensitive, range: b.upperBound..<body.endIndex) else { return nil }
        let t = Text.unescapeXML(String(body[b.upperBound..<c.lowerBound]))
            .components(separatedBy: .whitespacesAndNewlines).filter { !$0.isEmpty }.joined(separator: " ")
        return t.isEmpty ? nil : String(t.prefix(80))
    }

    public static func get(_ ip: IPv4, port: UInt16, path: String = "/", timeoutMs: Double = 2000, token: CancelToken = .init()) -> RawHTTP? {
        let request = "GET \(path) HTTP/1.1\r\nHost: \(ip)\(port == 80 ? "" : ":\(port)")\r\nUser-Agent: LANscope/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n"
        guard let data = TCP.exchange(ip, port, request: Array(request.utf8), timeoutMs: timeoutMs, token: token) else { return nil }
        return parse(data)
    }

    static func parse(_ data: [UInt8]) -> RawHTTP? {
        let separator: [UInt8] = [13, 10, 13, 10]
        var split = data.count
        if data.count >= 4 {
            for i in 0...(data.count - 4) where Array(data[i..<i + 4]) == separator { split = i; break }
        }
        let lines = String(decoding: data[0..<split], as: UTF8.self).components(separatedBy: "\r\n")
        guard let first = lines.first, first.hasPrefix("HTTP/") else { return nil }
        let parts = first.split(separator: " ")
        guard parts.count >= 2, let status = Int(parts[1]) else { return nil }
        var headers: [String: String] = [:]
        for line in lines.dropFirst() {
            guard let i = line.firstIndex(of: ":") else { continue }
            headers[line[..<i].lowercased()] = line[line.index(after: i)...].trimmingCharacters(in: .whitespaces)
        }
        var body = split + 4 <= data.count ? Array(data[(split + 4)...]) : []
        if headers["transfer-encoding"]?.lowercased().contains("chunked") == true { body = dechunk(body) }
        return RawHTTP(status: status, headers: headers, body: String(decoding: body, as: UTF8.self))
    }

    static func dechunk(_ data: [UInt8]) -> [UInt8] {
        var out: [UInt8] = []
        var i = 0
        while i < data.count {
            guard let end = data[i...].firstIndex(of: 10) else { break }
            let line = String(decoding: data[i..<end], as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
            guard let size = Int(line.split(separator: ";").first.map(String.init) ?? "", radix: 16), size > 0 else { break }
            let start = end + 1
            let stop = min(data.count, start + min(size, data.count))
            guard start <= stop else { break }
            out.append(contentsOf: data[start..<stop])
            i = stop + 2
        }
        return out
    }
}

enum Text {
    static func unescapeXML(_ s: String) -> String {
        s.replacingOccurrences(of: "&lt;", with: "<").replacingOccurrences(of: "&gt;", with: ">")
            .replacingOccurrences(of: "&quot;", with: "\"").replacingOccurrences(of: "&apos;", with: "'")
            .replacingOccurrences(of: "&#39;", with: "'").replacingOccurrences(of: "&nbsp;", with: " ")
            .replacingOccurrences(of: "&amp;", with: "&")
    }

    /// Contenido de la primera etiqueta <tag>…</tag>.
    static func tag(_ tag: String, in xml: String) -> String? {
        guard let a = xml.range(of: "<\(tag)>", options: .caseInsensitive),
              let b = xml.range(of: "</\(tag)>", options: .caseInsensitive, range: a.upperBound..<xml.endIndex) else { return nil }
        let t = unescapeXML(String(xml[a.upperBound..<b.lowerBound])).trimmingCharacters(in: .whitespacesAndNewlines)
        return t.isEmpty ? nil : t
    }
}
