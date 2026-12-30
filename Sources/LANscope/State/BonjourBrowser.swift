import Foundation
import LANscopeCore

/// Buscador Bonjour del sistema. iOS solo deja buscar los tipos declarados en Info.plist.
/// Se usa siempre desde el hilo principal.
final class BonjourBrowser: NSObject, ObservableObject, NetServiceBrowserDelegate, NetServiceDelegate {
    @Published private(set) var found: [BonjourHost] = []
    @Published private(set) var isRunning = false

    private var browsers: [NetServiceBrowser] = []
    private var services: Set<NetService> = []

    static let types: [String] = (Bundle.main.object(forInfoDictionaryKey: "NSBonjourServices") as? [String]) ?? []

    func start() {
        stop()
        found = []
        isRunning = true
        for type in BonjourBrowser.types {
            let b = NetServiceBrowser()
            b.delegate = self
            b.searchForServices(ofType: type + ".", inDomain: "local.")
            browsers.append(b)
        }
    }

    func stop() {
        browsers.forEach { $0.delegate = nil; $0.stop() }
        services.forEach { $0.delegate = nil; $0.stop() }
        browsers = []
        services = []
        isRunning = false
    }

    func netServiceBrowser(_ browser: NetServiceBrowser, didFind service: NetService, moreComing: Bool) {
        services.insert(service)
        service.delegate = self
        service.resolve(withTimeout: 6)
    }

    func netServiceDidResolveAddress(_ sender: NetService) {
        var v4: [IPv4] = [], v6: [String] = []
        for data in sender.addresses ?? [] {
            switch BonjourBrowser.address(data) {
            case .v4(let ip)?: v4.append(ip)
            case .v6(let text)?: v6.append(text)
            case nil: break
            }
        }
        var txt: [String: String] = [:]
        if let raw = sender.txtRecordData() {
            for (k, v) in NetService.dictionary(fromTXTRecord: raw) { txt[k] = String(decoding: v, as: UTF8.self) }
        }
        let type = sender.type.trimmingCharacters(in: CharacterSet(charactersIn: "."))
        let service = BonjourService(type: type, name: sender.name, port: UInt16(clamping: sender.port), txt: txt)
        let item = BonjourHost(service: service, host: sender.hostName ?? "", ipv4: v4, ipv6: v6)
        if let i = found.firstIndex(where: { $0.service.id == service.id }) { found[i] = item } else { found.append(item) }
    }

    enum Address { case v4(IPv4), v6(String) }

    static func address(_ data: Data) -> Address? {
        data.withUnsafeBytes { raw -> Address? in
            guard raw.count >= 16 else { return nil }
            // sockaddr de Apple: [0] longitud, [1] familia.
            switch Int32(raw[1]) {
            case AF_INET:
                return .v4(IPv4(raw: UInt32(raw[4]) << 24 | UInt32(raw[5]) << 16 | UInt32(raw[6]) << 8 | UInt32(raw[7])))
            case AF_INET6 where raw.count >= 24:
                var bytes = Array(raw[8..<24])
                var text = [CChar](repeating: 0, count: 64)
                guard inet_ntop(AF_INET6, &bytes, &text, 64) != nil else { return nil }
                return .v6(String(cString: text))
            default: return nil
            }
        }
    }
}
