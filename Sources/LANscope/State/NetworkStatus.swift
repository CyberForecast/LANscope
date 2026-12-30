import Foundation
import Network
import LANscopeCore

/// Conexión actual del iPhone: IP, máscara, router y tipo de red.
@MainActor
final class NetworkStatus: ObservableObject {
    @Published private(set) var ip: IPv4?
    @Published private(set) var subnet: Subnet?
    @Published private(set) var gateway: IPv4?
    @Published private(set) var connection = "Comprobando…"
    @Published private(set) var isWiFi = false
    @Published private(set) var hasInternet = false
    @Published private(set) var vpn = false
    @Published private(set) var interfaces: [InterfaceInfo] = []

    private let monitor = NWPathMonitor()

    init() {
        monitor.pathUpdateHandler = { [weak self] path in
            Task { @MainActor in self?.apply(path) }
        }
        monitor.start(queue: .main)
    }

    private func apply(_ path: NWPath) {
        hasInternet = path.status == .satisfied
        isWiFi = path.usesInterfaceType(.wifi) || path.usesInterfaceType(.wiredEthernet)
        vpn = path.usesInterfaceType(.other)
        if path.usesInterfaceType(.wifi) { connection = "Wi-Fi" }
        else if path.usesInterfaceType(.wiredEthernet) { connection = "Cable" }
        else if path.usesInterfaceType(.cellular) { connection = "Datos móviles" }
        else { connection = hasInternet ? "Otra conexión" : "Sin conexión" }
        readInterfaces()
        let gateways: [IPv4] = path.gateways.compactMap {
            guard case .hostPort(let host, _) = $0 else { return nil }
            // Llega como "192.168.1.1%en0".
            return IPv4(String("\(host)".prefix { $0 != "%" }))
        }
        gateway = gateways.first { g in subnet?.contains(g) ?? true }
        if gateway == nil, isWiFi, let subnet { gateway = subnet.firstHost }
    }

    func refresh() { apply(monitor.currentPath) }

    private func readInterfaces() {
        interfaces = InterfaceInfo.all().filter { $0.name != "lo0" }
        // en0 es la wifi del iPhone; en1… aparecen con adaptadores de cable.
        let wifi = interfaces.filter { $0.name.hasPrefix("en") && !$0.isIPv6 && !$0.address.hasPrefix("169.254.") }
            .sorted { $0.name < $1.name }.first
        ip = wifi.flatMap { IPv4($0.address) }
        subnet = ip.flatMap { ip in wifi?.mask.flatMap(IPv4.init).map { Subnet(ip: ip, mask: $0) } }
        if ip == nil { isWiFi = false }
    }
}
