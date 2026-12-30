import Foundation
import LANscopeCore

/// Cuenta bytes de varias transferencias simultáneas y las va encadenando.
private final class TransferCounter: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    private let lock = NSLock()
    private var total: Int64 = 0
    private var failures = 0
    private var active = true
    private let makeTask: (URLSession) -> URLSessionTask

    init(makeTask: @escaping (URLSession) -> URLSessionTask) { self.makeTask = makeTask }

    var bytes: Int64 { lock.lock(); defer { lock.unlock() }; return total }
    var failed: Bool { lock.lock(); defer { lock.unlock() }; return failures > 8 }
    func start(_ s: URLSession, parallel: Int) { for _ in 0..<parallel { makeTask(s).resume() } }
    func stop() { lock.lock(); active = false; lock.unlock() }
    private func add(_ n: Int64) { lock.lock(); total += n; lock.unlock() }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse, completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
        let ok = (response as? HTTPURLResponse)?.statusCode == 200
        if !ok { lock.lock(); failures += 1; lock.unlock() }
        completionHandler(ok ? .allow : .cancel)
    }
    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        if dataTask.originalRequest?.httpMethod != "POST" { add(Int64(data.count)) }
    }
    func urlSession(_ session: URLSession, task: URLSessionTask, didSendBodyData bytesSent: Int64, totalBytesSent: Int64, totalBytesExpectedToSend: Int64) { add(bytesSent) }
    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        lock.lock()
        if error != nil { failures += 1 }
        let go = active && failures <= 8
        lock.unlock()
        if go { makeTask(session).resume() }
    }
}

/// Test de velocidad contra los servidores públicos de Cloudflare.
@MainActor
final class SpeedTester: ObservableObject {
    enum Stage { case idle, latency, download, upload, done }
    @Published private(set) var stage = Stage.idle
    @Published private(set) var current = 0.0
    @Published private(set) var samples: [Double] = []
    @Published private(set) var download: Double?
    @Published private(set) var upload: Double?
    @Published private(set) var ping: PingStats?
    @Published private(set) var megabytes = 0.0
    @Published private(set) var error: String?
    private var task: Task<Void, Never>?

    var isRunning: Bool { stage != .idle && stage != .done }

    func start() {
        guard !isRunning else { return }
        download = nil; upload = nil; ping = nil; error = nil; megabytes = 0; samples = []
        task = Task {
            stage = .latency
            var replies: [PingReply] = []
            for i in 0..<10 where !Task.isCancelled {
                let r = await offload { _ in ICMP.once(IPv4("1.1.1.1")!, seq: i, timeoutMs: 1000) }
                replies.append(r)
                ping = PingStats(replies)
            }
            stage = .download
            download = await measure { session in
                session.dataTask(with: URL(string: "https://speed.cloudflare.com/__down?bytes=25000000")!)
            }
            if !Task.isCancelled, download != nil {
                stage = .upload
                let payload = Data(count: 4_000_000)
                upload = await measure { session in
                    var r = URLRequest(url: URL(string: "https://speed.cloudflare.com/__up")!)
                    r.httpMethod = "POST"
                    r.setValue("application/octet-stream", forHTTPHeaderField: "Content-Type")
                    return session.uploadTask(with: r, from: payload)
                }
            }
            current = 0
            stage = Task.isCancelled ? .idle : .done
        }
    }

    func stop() { task?.cancel() }

    private func measure(_ make: @escaping (URLSession) -> URLSessionTask) async -> Double? {
        let counter = TransferCounter(makeTask: make)
        let config = URLSessionConfiguration.ephemeral
        config.httpMaximumConnectionsPerHost = 6
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        let session = URLSession(configuration: config, delegate: counter, delegateQueue: nil)
        defer { counter.stop(); session.invalidateAndCancel() }
        samples = []
        current = 0
        counter.start(session, parallel: 5)
        let start = Date()
        var warm: (time: Date, bytes: Int64)?
        var last = (time: start, bytes: Int64(0))
        while Date().timeIntervalSince(start) < 9 {
            try? await Task.sleep(nanoseconds: 250_000_000)
            if Task.isCancelled { return nil }
            if counter.failed { error = "El servidor de medición no está disponible ahora mismo."; return nil }
            let now = Date(), bytes = counter.bytes
            let speed = Double(bytes - last.bytes) * 8 / 1_000_000 / max(0.05, now.timeIntervalSince(last.time))
            last = (now, bytes)
            current = current == 0 ? speed : current * 0.6 + speed * 0.4
            samples.append(current)
            // Los primeros 2 segundos la conexión todavía está acelerando.
            if warm == nil, now.timeIntervalSince(start) > 2 { warm = (now, bytes) }
        }
        megabytes += Double(counter.bytes) / 1_000_000
        guard let warm, last.bytes > warm.bytes else { error = "No se pudo medir: la conexión no transfirió datos."; return nil }
        return Double(last.bytes - warm.bytes) * 8 / 1_000_000 / last.time.timeIntervalSince(warm.time)
    }
}
