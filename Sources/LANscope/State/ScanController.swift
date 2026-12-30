import Foundation
import UIKit
import LANscopeCore

/// Lanza el escaneo, combina las fuentes y guarda el resultado.
@MainActor
final class ScanController: ObservableObject {
    @Published private(set) var isScanning = false
    @Published private(set) var phase = ""
    @Published private(set) var progress = 0.0
    @Published private(set) var live: [HostFinding] = []
    @Published var message: String?
    /// Aumenta al terminar un escaneo; la interfaz lo usa para la vibración.
    @Published private(set) var finished = 0

    private let bonjour = BonjourBrowser()
    private var task: Task<Void, Never>?

    func start(store: AppStore, network: NetworkStatus) {
        guard !isScanning else { return }
        network.refresh()
        guard let ip = network.ip, let full = network.subnet else {
            message = "Conéctate a una red Wi-Fi para buscar equipos. Con datos móviles no hay red local que revisar."
            return
        }
        let subnet = full.limited(around: ip)
        let settings = store.data.settings
        var options = ScanOptions(subnet: subnet, selfIP: ip, gateway: network.gateway)
        options.rounds = settings.sweepRounds
        options.identify = settings.identifyDevices
        options.scanPorts = settings.scanPorts
        options.snmpCommunity = settings.useSNMP ? settings.snmpCommunity : nil
        let gateway = network.gateway
        let deviceName = UIDevice.current.name

        isScanning = true
        message = nil
        progress = 0
        live = []
        UIApplication.shared.isIdleTimerDisabled = true
        bonjour.start()
        let started = Date()

        task = Task {
            let scanOptions = options
            let outcome = await offload { token in
                LANScanner.run(scanOptions, token: token) { u in
                    DispatchQueue.main.async { [weak self] in
                        guard let self, self.isScanning else { return }
                        self.phase = u.phase
                        self.progress = u.progress
                        self.live = BonjourHost.apply(self.bonjour.found, to: u.hosts, subnet: subnet, selfIP: ip, gateway: gateway)
                    }
                }
            }
            var hosts = BonjourHost.apply(bonjour.found, to: outcome.hosts, subnet: subnet, selfIP: ip, gateway: gateway)
            bonjour.stop()
            isScanning = false
            UIApplication.shared.isIdleTimerDisabled = false
            // Un escaneo a medias marcaría como desconectados equipos que no dio tiempo a mirar.
            guard !outcome.cancelled else { live = []; return }

            if outcome.looksBlocked && hosts.count <= 1 {
                message = "iOS está bloqueando la red local. Abre Ajustes → Privacidad y seguridad → Red local y activa LANscope. Después vuelve a escanear."
                live = []
                return
            }
            if let i = hosts.firstIndex(where: \.isSelf), hosts[i].name == nil { hosts[i].mdnsHost = deviceName }
            let base = "\(subnet)|\(gateway?.description ?? "-")"
            let id = store.data.networkID(base: base, findings: hosts)
            let result = store.data.merge(hosts, networkID: id, cidr: subnet.description, gateway: gateway?.description,
                                          duration: Date().timeIntervalSince(started), vendors: store.vendors)
            store.selectNetwork(id)
            finished += 1
            live = []
            if result.new > 0 {
                message = result.new == 1 ? "Equipo nuevo: \(result.newNames[0])" : "\(result.new) equipos nuevos: \(result.newNames.prefix(4).joined(separator: ", "))"
            } else if full.prefix < subnet.prefix {
                message = "Tu red es muy grande (\(full)). Se ha revisado solo el tramo \(subnet)."
            }
        }
    }

    func stop() { task?.cancel() }
}
