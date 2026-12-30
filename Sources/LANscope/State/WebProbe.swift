import Foundation
import Security
import LANscopeCore

struct WebResult {
    var status = 0
    var ms = 0.0
    var bytes = 0
    var finalURL: URL?
    var redirects: [URL] = []
    var headers: [(name: String, value: String)] = []
    var certificates: [CertificateInfo] = []
    var trusted: Bool?
    var httpVersion: String?
    var tlsVersion: String?
    var remoteAddress: String?
    /// Reparto del tiempo: DNS, conexión, TLS y espera al servidor.
    var phases: [(name: String, ms: Double)] = []
    var body = ""
    var error: String?
}

/// Petición web con certificado, tiempos por fase y redirecciones.
final class WebProbe: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    private let allowInsecure: Bool
    private let lock = NSLock()
    private var result = WebResult()

    private init(allowInsecure: Bool) { self.allowInsecure = allowInsecure }

    private func edit(_ change: (inout WebResult) -> Void) { lock.lock(); change(&result); lock.unlock() }
    private func snapshot() -> WebResult { lock.lock(); defer { lock.unlock() }; return result }

    static func run(_ url: URL, allowInsecure: Bool = false, timeout: Double = 12) async -> WebResult {
        let probe = WebProbe(allowInsecure: allowInsecure)
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = timeout
        config.timeoutIntervalForResource = timeout + 8
        let session = URLSession(configuration: config, delegate: probe, delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData)
        request.setValue("LANscope/1.0", forHTTPHeaderField: "User-Agent")
        let start = Date()
        do {
            let (data, response) = try await session.data(for: request, delegate: probe)
            let ms = Date().timeIntervalSince(start) * 1000
            probe.edit { r in
                r.ms = ms
                r.bytes = data.count
                r.body = String(decoding: data.prefix(400_000), as: UTF8.self)
                r.finalURL = response.url
                if let h = response as? HTTPURLResponse {
                    r.status = h.statusCode
                    r.headers = h.allHeaderFields.map { ("\($0.key)", "\($0.value)") }.sorted { $0.name.lowercased() < $1.name.lowercased() }
                }
            }
        } catch {
            let text = describe(error)
            probe.edit { $0.error = text; $0.ms = Date().timeIntervalSince(start) * 1000 }
        }
        return probe.snapshot()
    }

    static func describe(_ error: Error) -> String {
        guard let e = error as? URLError else { return error.localizedDescription }
        switch e.code {
        case .timedOut: return "Tiempo de espera agotado"
        case .cannotFindHost, .dnsLookupFailed: return "No se encuentra el dominio"
        case .cannotConnectToHost: return "El servidor rechaza la conexión"
        case .notConnectedToInternet: return "Sin conexión a internet"
        case .networkConnectionLost: return "Se cortó la conexión"
        case .serverCertificateUntrusted, .serverCertificateHasUnknownRoot: return "Certificado no fiable"
        case .serverCertificateHasBadDate: return "Certificado caducado"
        case .serverCertificateNotYetValid: return "Certificado aún no válido"
        case .secureConnectionFailed: return "Fallo al establecer la conexión segura"
        case .cancelled: return "Cancelado"
        default: return e.localizedDescription
        }
    }

    // MARK: Delegado

    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let trust = challenge.protectionSpace.serverTrust else {
            completionHandler(.performDefaultHandling, nil)
            return
        }
        let chain = (SecTrustCopyCertificateChain(trust) as? [SecCertificate]) ?? []
        let infos = chain.compactMap { CertificateInfo(der: [UInt8](SecCertificateCopyData($0) as Data)) }
        let ok = SecTrustEvaluateWithError(trust, nil)
        edit { r in
            // Con redirecciones entre dominios interesa el certificado del último.
            r.certificates = infos
            r.trusted = ok
        }
        if allowInsecure { completionHandler(.useCredential, URLCredential(trust: trust)) } else { completionHandler(.performDefaultHandling, nil) }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        if let u = request.url { edit { $0.redirects.append(u) } }
        completionHandler(request)
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didFinishCollecting metrics: URLSessionTaskMetrics) {
        guard let m = metrics.transactionMetrics.last else { return }
        func ms(_ a: Date?, _ b: Date?) -> Double? {
            guard let a, let b else { return nil }
            return b.timeIntervalSince(a) * 1000
        }
        var phases: [(name: String, ms: Double)] = []
        if let v = ms(m.domainLookupStartDate, m.domainLookupEndDate) { phases.append(("DNS", v)) }
        if let v = ms(m.connectStartDate, m.secureConnectionStartDate ?? m.connectEndDate) { phases.append(("Conexión", v)) }
        if let v = ms(m.secureConnectionStartDate, m.secureConnectionEndDate) { phases.append(("TLS", v)) }
        if let v = ms(m.requestStartDate, m.responseStartDate) { phases.append(("Servidor", v)) }
        if let v = ms(m.responseStartDate, m.responseEndDate) { phases.append(("Descarga", v)) }
        let tls: String?
        switch m.negotiatedTLSProtocolVersion {
        case .TLSv13?: tls = "TLS 1.3"
        case .TLSv12?: tls = "TLS 1.2"
        case nil: tls = nil
        default: tls = "TLS antiguo"
        }
        let version = m.networkProtocolName, remote = m.remoteAddress
        edit { $0.phases = phases; $0.httpVersion = version; $0.tlsVersion = tls; $0.remoteAddress = remote }
    }
}
