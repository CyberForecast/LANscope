import Foundation
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

/// Buzón donde dejan sus resultados los hilos que piden detalles.
private final class DetailBox: @unchecked Sendable {
    private let lock = NSLock()
    private var items: [HostFinding] = []
    func add(_ h: HostFinding) { lock.lock(); items.append(h); lock.unlock() }
    func take() -> [HostFinding] {
        lock.lock(); defer { lock.unlock() }
        defer { items = [] }
        return items
    }
}

public struct ScanOptions: Sendable {
    public var subnet: Subnet
    public var selfIP: IPv4?
    public var gateway: IPv4?
    public var rounds = 2
    public var identify = true
    public var scanPorts = true
    public var snmpCommunity: String? = "public"
    public init(subnet: Subnet, selfIP: IPv4?, gateway: IPv4?) {
        self.subnet = subnet; self.selfIP = selfIP; self.gateway = gateway
    }
}

public struct ScanUpdate: Sendable {
    public var phase: String
    public var progress: Double
    public var hosts: [HostFinding]
}

public struct ScanOutcome: Sendable {
    public var hosts: [HostFinding]
    /// iOS bloquea los envíos si no se dio el permiso de «Red local».
    public var looksBlocked: Bool
    public var cancelled: Bool
}

/// Escaneo completo de la red. Bloqueante: se lanza con `offload`.
public enum LANScanner {
    public static func run(_ o: ScanOptions, token: CancelToken, update: @escaping (ScanUpdate) -> Void) -> ScanOutcome {
        let hosts = o.subnet.hosts
        let inside = Set(hosts)
        var found: [IPv4: HostFinding] = [:]
        var phase = ""
        var lastUpdate = 0.0

        func touch(_ ip: IPv4, _ method: String, _ edit: (inout HostFinding) -> Void = { _ in }) {
            var h = found[ip] ?? HostFinding(ip: ip)
            h.isGateway = ip == o.gateway
            h.isSelf = ip == o.selfIP
            h.methods.insert(method)
            edit(&h)
            found[ip] = h
        }
        func report(_ progress: Double, force: Bool = false) {
            let now = Sys.nowMs()
            guard force || now - lastUpdate > 120 else { return }
            lastUpdate = now
            update(.init(phase: phase, progress: progress, hosts: found.values.sorted { $0.ip < $1.ip }))
        }
        func done(_ blocked: Bool = false) -> ScanOutcome {
            .init(hosts: found.values.sorted { $0.ip < $1.ip }, looksBlocked: blocked, cancelled: token.isCancelled)
        }

        if let me = o.selfIP, inside.contains(me) { touch(me, "este iPhone") }

        // 1. Ping a todas las direcciones.
        phase = "Buscando equipos"
        report(0, force: true)
        let targets = hosts.filter { $0 != o.selfIP }
        let sweep = ICMP.sweep(targets, rounds: o.rounds, token: token, progress: { report($0 * 0.35) }) { ip, ms, ttl in
            touch(ip, "ping") { $0.latency = ms; $0.ttl = ttl }
        }
        if token.isCancelled { return done() }
        let blocked = sweep.sent > 0 && sweep.sendErrors >= sweep.sent * 9 / 10

        // 2. Preguntas UDP: NetBIOS, mDNS y UPnP. También descubren equipos que no contestan al ping.
        phase = "Preguntando nombres"
        report(0.36, force: true)
        var mdnsTypes: [IPv4: Set<String>] = [:]
        var locations: [IPv4: String] = [:]
        if o.identify {
            var packets: [UDP.Packet] = []
            for ip in targets {
                packets.append(.init(ip, NetBIOS.port, NetBIOS.statusQuery))
                packets.append(.init(ip, UnicastMDNS.port, UnicastMDNS.firstQuery(ip)))
                packets.append(.init(ip, SSDP.port, SSDP.search("upnp:rootdevice", host: ip.description)))
            }
            UDP.exchange(packets, listenMs: 1800, token: token) { ip, port, data in
                guard inside.contains(ip) else { return false }
                if port == NetBIOS.port, let s = NetBIOS.parse(data) {
                    touch(ip, "NetBIOS") { $0.netbios = s }
                } else if port == UnicastMDNS.port, let m = DNSMessage(data) {
                    touch(ip, "Bonjour") { h in
                        for r in m.records where r.type == 12 {
                            if r.name == ip.reverseName { h.mdnsHost = r.value }
                            if r.name == UnicastMDNS.metaQuery { mdnsTypes[ip, default: []].insert(r.value.replacingOccurrences(of: ".local", with: "")) }
                        }
                    }
                } else if let h = SSDP.parse(data) {
                    // Algunos equipos responden desde un puerto distinto al 1900.
                    touch(ip, "UPnP") { $0.upnpServer = h["SERVER"] ?? $0.upnpServer }
                    if let l = h["LOCATION"], locations[ip] == nil { locations[ip] = l }
                }
                report(0.42)
                return false
            }
        }
        if token.isCancelled { return done() }

        // 3. Los que siguen callados: se prueba a conectar. Un rechazo también demuestra que están.
        phase = "Buscando equipos silenciosos"
        report(0.45, force: true)
        let silent = targets.filter { found[$0] == nil }
        let probes = PortCatalog.wakeup.flatMap { p in silent.map { ($0, p) } }
        var count = 0
        TCP.scan(probes, concurrency: 110, timeoutMs: 450, token: token) { r in
            count += 1
            if r.state != .filtered {
                touch(r.ip, "conexión TCP") { $0.latency = min($0.latency ?? .infinity, r.ms) }
            }
            report(0.45 + 0.2 * Double(count) / Double(max(1, probes.count)))
        }
        if token.isCancelled { return done() }

        // 4. Puertos habituales de cada equipo encontrado.
        let alive = found.keys.filter { $0 != o.selfIP }.sorted()
        if o.scanPorts {
            phase = "Revisando servicios"
            report(0.65, force: true)
            // Alternar equipos evita saturar a uno solo con todas las conexiones.
            let list = PortCatalog.quick.flatMap { p in alive.map { ($0, p) } }
            var n = 0
            TCP.scan(list, concurrency: 90, timeoutMs: 700, token: token) { r in
                n += 1
                if r.state == .open { touch(r.ip, "conexión TCP") { $0.services.append(.init(port: r.port)) } }
                report(0.65 + 0.15 * Double(n) / Double(max(1, list.count)))
            }
        }
        if token.isCancelled { return done() }

        // 5. Detalles: ficha UPnP, título de la web, servicios mDNS, nombre en el router y SNMP.
        if o.identify {
            phase = "Identificando equipos"
            report(0.8, force: true)
            var step = 0
            let results = DetailBox()
            let snapshot = found, urls = locations, types = mdnsTypes, gateway = o.gateway
            // Como mucho 8 a la vez, para no agotar los descriptores de la app.
            let queue = OperationQueue()
            queue.maxConcurrentOperationCount = 8
            for ip in alive {
                queue.addOperation {
                    guard !token.isCancelled, let base = snapshot[ip] else { return }
                    results.add(details(base, location: urls[ip], types: types[ip] ?? [], gateway: gateway, token: token))
                }
            }
            while queue.operationCount > 0 {
                usleep(60_000)
                for h in results.take() { found[h.ip] = h; step += 1 }
                report(0.8 + 0.15 * Double(step) / Double(max(1, alive.count)))
            }
            for h in results.take() { found[h.ip] = h }
            if let community = o.snmpCommunity, !community.isEmpty, let gw = o.gateway, found[gw] != nil, !token.isCancelled {
                phase = "Leyendo la tabla del router"
                report(0.96, force: true)
                if let sys = SNMP.system(gw, community: community, token: token) {
                    touch(gw, "SNMP") { $0.snmpName = sys.name; $0.snmpDescr = sys.descr }
                    for (ip, mac) in SNMP.arpTable(gw, community: community, token: token) where found[ip] != nil {
                        touch(ip, "tabla del router") { $0.arpMAC = mac }
                    }
                }
            }
        }
        for ip in Array(found.keys) { found[ip]?.services.sort { $0.port < $1.port } }
        phase = "Terminado"
        report(1, force: true)
        return done(blocked && found.count <= 1)
    }

    static func details(_ base: HostFinding, location: String?, types: Set<String>, gateway: IPv4?, token: CancelToken) -> HostFinding {
        var h = base
        let ip = base.ip
        if let location { h.upnp = SSDP.describe(location: location, ip: ip, token: token) }
        if let port = h.services.map(\.port).first(where: { [80, 8080, 81, 5000].contains($0) }), let r = RawHTTP.get(ip, port: port, timeoutMs: 1800, token: token) {
            h.webTitle = r.title
            h.webServer = r.headers["server"]
        }
        for i in h.services.indices where [21, 22, 23].contains(h.services[i].port) {
            h.services[i].banner = TCP.banner(ip, h.services[i].port, token: token)
        }
        if !types.isEmpty {
            let wanted = Set(types.sorted().prefix(16))
            let packets = wanted.map { UDP.Packet(ip, UnicastMDNS.port, DNSMessage.query(id: 0x4c54, questions: [($0 + ".local", 12)])) }
            var records: [DNSRecord] = []
            UDP.exchange(packets, listenMs: 900, token: token) { from, _, data in
                if from == ip, let m = DNSMessage(data) { records += m.records }
                return false
            }
            h.bonjour = UnicastMDNS.services(from: records, types: wanted)
            for r in records where r.type == 28 && !h.ipv6.contains(r.value) { h.ipv6.append(r.value) }
        }
        if let gateway, h.dnsName == nil { h.dnsName = DNSClient.reverse(ip, server: gateway, timeoutMs: 1000) }
        return h
    }
}

/// Une lo que encuentra el buscador Bonjour de iOS con el escaneo propio.
public struct BonjourHost: Sendable, Hashable {
    public var service: BonjourService
    public var host: String
    public var ipv4: [IPv4]
    public var ipv6: [String]
    public init(service: BonjourService, host: String, ipv4: [IPv4], ipv6: [String]) {
        self.service = service; self.host = host; self.ipv4 = ipv4; self.ipv6 = ipv6
    }

    public static func apply(_ list: [BonjourHost], to hosts: [HostFinding], subnet: Subnet, selfIP: IPv4?, gateway: IPv4?) -> [HostFinding] {
        var map = Dictionary(hosts.map { ($0.ip, $0) }, uniquingKeysWith: { a, _ in a })
        for item in list {
            for ip in item.ipv4 where subnet.contains(ip) {
                var h = map[ip] ?? HostFinding(ip: ip)
                h.isSelf = ip == selfIP
                h.isGateway = ip == gateway
                h.methods.insert("Bonjour")
                h.mdnsHost = h.mdnsHost ?? item.host.trimmingCharacters(in: CharacterSet(charactersIn: "."))
                if let i = h.bonjour.firstIndex(where: { $0.id == item.service.id }) {
                    if h.bonjour[i].txt.count < item.service.txt.count { h.bonjour[i] = item.service }
                } else { h.bonjour.append(item.service) }
                for a in item.ipv6 where !h.ipv6.contains(a) { h.ipv6.append(a) }
                map[ip] = h
            }
        }
        return map.values.sorted { $0.ip < $1.ip }
    }
}
