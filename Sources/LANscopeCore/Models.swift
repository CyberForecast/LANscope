import Foundation

public enum DeviceKind: String, Codable, CaseIterable, Identifiable, Sendable {
    case router, phone, tablet, computer, watch, tv, speaker, printer, camera, nas, console, light, iot, server, network, unknown
    public var id: String { rawValue }

    public var label: String {
        switch self {
        case .router: return "Router"
        case .phone: return "Móvil"
        case .tablet: return "Tableta"
        case .computer: return "Ordenador"
        case .watch: return "Reloj"
        case .tv: return "Televisión"
        case .speaker: return "Altavoz"
        case .printer: return "Impresora"
        case .camera: return "Cámara"
        case .nas: return "Almacenamiento (NAS)"
        case .console: return "Consola"
        case .light: return "Iluminación"
        case .iot: return "Domótica"
        case .server: return "Servidor"
        case .network: return "Equipo de red"
        case .unknown: return "Sin identificar"
        }
    }

    public var symbol: String {
        switch self {
        case .router: return "wifi.router"
        case .phone: return "iphone"
        case .tablet: return "ipad"
        case .computer: return "desktopcomputer"
        case .watch: return "applewatch"
        case .tv: return "tv"
        case .speaker: return "hifispeaker"
        case .printer: return "printer"
        case .camera: return "video"
        case .nas: return "externaldrive.connected.to.line.below"
        case .console: return "gamecontroller"
        case .light: return "lightbulb"
        case .iot: return "homekit"
        case .server: return "server.rack"
        case .network: return "network"
        case .unknown: return "questionmark.circle"
        }
    }
}

public struct ServiceInfo: Codable, Hashable, Sendable, Identifiable {
    public var id: UInt16 { port }
    public var port: UInt16
    public var banner: String?
    public var name: String { PortCatalog.name(port) }
    public init(port: UInt16, banner: String? = nil) { self.port = port; self.banner = banner }
}

/// Lo que se averigua de un equipo en un escaneo.
public struct HostFinding: Sendable {
    public var ip: IPv4
    public var latency: Double?
    public var ttl: Int?
    public var isGateway = false
    public var isSelf = false
    public var methods: Set<String> = []
    public var dnsName: String?
    public var mdnsHost: String?
    public var netbios: NetBIOS.Status?
    public var upnp: SSDP.Description?
    public var upnpServer: String?
    public var bonjour: [BonjourService] = []
    public var services: [ServiceInfo] = []
    public var webTitle: String?
    public var webServer: String?
    public var ipv6: [String] = []
    public var snmpName: String?
    public var snmpDescr: String?
    public var arpMAC: String?

    public init(ip: IPv4) { self.ip = ip }

    public var mac: (value: String, source: String)? {
        if let m = arpMAC { return (m, "tabla ARP del router (SNMP)") }
        if let m = netbios?.mac { return (m, "NetBIOS") }
        for s in bonjour { if let m = s.mac { return (m, "Bonjour") } }
        for a in ipv6 { if let m = MAC.fromIPv6(a) { return (m, "dirección IPv6") } }
        if let s = upnp?.serial, let m = MAC.normalize(s) { return (m, "ficha UPnP") }
        return nil
    }

    public var name: String? {
        if let n = upnp?.name, !n.isEmpty, !n.contains(ip.description) { return n }
        let order = ["_device-info", "_airplay", "_companion-link", "_googlecast", "_raop", "_smb", "_ipp", "_hap", "_workstation"]
        for t in order { if let n = bonjour.first(where: { $0.type.hasPrefix(t) })?.friendlyName { return n } }
        if let n = bonjour.lazy.compactMap(\.friendlyName).first { return n }
        if let n = mdnsHost, !n.isEmpty { return HostFinding.short(n) }
        if let n = netbios?.name, !n.isEmpty { return n }
        if let n = snmpName { return n }
        if let n = dnsName, !n.isEmpty, IPv4(n) == nil { return HostFinding.short(n) }
        return webTitle
    }

    public var hostname: String? { mdnsHost ?? dnsName ?? netbios?.name }
    public var model: String? { upnp?.model ?? bonjour.lazy.compactMap(\.model).first }

    static func short(_ host: String) -> String {
        var h = host
        for s in [".local", ".lan", ".home", ".localdomain", ".home.arpa"] where h.lowercased().hasSuffix(s) { h = String(h.dropLast(s.count)) }
        return h
    }
}

public struct KnownDevice: Codable, Identifiable, Hashable, Sendable {
    public var id = UUID()
    public var networkID: String
    public var ip: IPv4
    public var previousIPs: [IPv4] = []
    public var mac: String?
    public var macSource: String?
    public var vendor: String?
    public var hostname: String?
    public var autoName: String?
    public var customName: String?
    public var autoKind: DeviceKind = .unknown
    public var customKind: DeviceKind?
    public var model: String?
    public var notes = ""
    public var favorite = false
    public var trusted = false
    public var isGateway = false
    public var isSelf = false
    public var firstSeen: Date
    public var lastSeen: Date
    public var online = true
    public var latency: Double?
    public var latencies: [Double] = []
    public var services: [ServiceInfo] = []
    public var bonjour: [BonjourService] = []
    public var facts: [String: String] = [:]
    /// Resultado de los últimos escaneos (visto o no visto), para la línea de presencia.
    public var presence: [Bool] = []

    public var kind: DeviceKind { customKind ?? autoKind }
    public var title: String {
        if let c = customName, !c.isEmpty { return c }
        if let a = autoName, !a.isEmpty { return a }
        if isGateway { return "Router" }
        if let v = vendor { return "\(v)" }
        return ip.description
    }
    public var ports: [UInt16] { services.map(\.port) }

    public init(networkID: String, ip: IPv4, date: Date) {
        self.networkID = networkID; self.ip = ip; firstSeen = date; lastSeen = date
    }
}

public struct NetworkRecord: Codable, Identifiable, Hashable, Sendable {
    public var id: String
    public var name: String
    public var cidr: String
    public var gateway: String?
    public var firstSeen: Date
    public var lastScan: Date
    public init(id: String, name: String, cidr: String, gateway: String?, firstSeen: Date, lastScan: Date) { self.id=id;self.name=name;self.cidr=cidr;self.gateway=gateway;self.firstSeen=firstSeen;self.lastScan=lastScan }
}

public struct ScanRecord: Codable, Identifiable, Hashable, Sendable {
    public var id = UUID()
    public var networkID: String
    public var date: Date
    public var duration: Double
    public var found: Int
    public var new: Int
    public var gone: Int
}

public struct NetEvent: Codable, Identifiable, Hashable, Sendable {
    public enum Kind: String, Codable, Sendable { case new, back, gone, ipChanged, portOpened, monitorDown, monitorUp }
    public var id = UUID()
    public var date: Date
    public var networkID: String?
    public var deviceID: UUID?
    public var kind: Kind
    public var text: String

    public init(date: Date, networkID: String? = nil, deviceID: UUID? = nil, kind: Kind, text: String) {
        self.date = date; self.networkID = networkID; self.deviceID = deviceID; self.kind = kind; self.text = text
    }
}

public enum TargetKind: String, Codable, CaseIterable, Identifiable, Sendable {
    case web, ping, tcp, dns
    public var id: String { rawValue }
    public var label: String {
        switch self {
        case .web: return "Web"
        case .ping: return "IP / equipo"
        case .tcp: return "Servicio (puerto)"
        case .dns: return "DNS"
        }
    }
    public var symbol: String {
        switch self {
        case .web: return "globe"
        case .ping: return "dot.radiowaves.left.and.right"
        case .tcp: return "point.3.connected.trianglepath.dotted"
        case .dns: return "text.magnifyingglass"
        }
    }
}

public struct MonitorCheck: Codable, Hashable, Sendable {
    public enum Status: String, Codable, Sendable { case up, slow, down }
    public var date: Date
    public var status: Status
    public var ms: Double?
    public var detail: String
    public init(date: Date = Date(), status: Status, ms: Double?, detail: String) {
        self.date = date; self.status = status; self.ms = ms; self.detail = detail
    }
}

public struct MonitorTarget: Codable, Identifiable, Hashable, Sendable {
    public var id = UUID()
    public var name: String
    public var kind: TargetKind
    public var address: String
    public var port: UInt16 = 443
    /// Texto que debe aparecer en la web (opcional).
    public var expectedText = ""
    public var allowInsecure = false
    public var slowMs: Double = 1000
    public var enabled = true
    public var certExpiry: Date?
    public var checks: [MonitorCheck] = []

    public init(name: String, kind: TargetKind, address: String, port: UInt16 = 443) {
        self.name = name; self.kind = kind; self.address = address; self.port = port
    }

    public var last: MonitorCheck? { checks.last }
    public var uptime: Double? {
        checks.isEmpty ? nil : Double(checks.filter { $0.status != .down }.count) / Double(checks.count) * 100
    }
    public var averageMs: Double? {
        let t = checks.compactMap(\.ms)
        return t.isEmpty ? nil : t.reduce(0, +) / Double(t.count)
    }
    public var url: URL? {
        let a = address.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !a.isEmpty else { return nil }
        return URL(string: a.contains("://") ? a : "https://\(a)")
    }

    public mutating func add(_ c: MonitorCheck, keep: Int = 300) {
        checks.append(c)
        if checks.count > keep { checks.removeFirst(checks.count - keep) }
    }
}

public struct AppSettings: Codable, Hashable, Sendable {
    public var sweepRounds = 2
    public var identifyDevices = true
    public var scanPorts = true
    public var useSNMP = true
    public var snmpCommunity = "public"
    public var dnsServer = "1.1.1.1"
    public var autoMonitorSeconds = 0
    public var notifications = false
    public init() {}

    // Los ajustes que falten (de una versión anterior) toman su valor por defecto.
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        sweepRounds = try c.decodeIfPresent(Int.self, forKey: .sweepRounds) ?? sweepRounds
        identifyDevices = try c.decodeIfPresent(Bool.self, forKey: .identifyDevices) ?? identifyDevices
        scanPorts = try c.decodeIfPresent(Bool.self, forKey: .scanPorts) ?? scanPorts
        useSNMP = try c.decodeIfPresent(Bool.self, forKey: .useSNMP) ?? useSNMP
        snmpCommunity = try c.decodeIfPresent(String.self, forKey: .snmpCommunity) ?? snmpCommunity
        dnsServer = try c.decodeIfPresent(String.self, forKey: .dnsServer) ?? dnsServer
        autoMonitorSeconds = try c.decodeIfPresent(Int.self, forKey: .autoMonitorSeconds) ?? autoMonitorSeconds
        notifications = try c.decodeIfPresent(Bool.self, forKey: .notifications) ?? notifications
    }
}

/// Todo lo que guarda la app. Vive en un archivo JSON dentro del iPhone.
public struct AppData: Codable, Sendable {
    public var networks: [NetworkRecord] = []
    public var devices: [KnownDevice] = []
    public var scans: [ScanRecord] = []
    public var events: [NetEvent] = []
    public var targets: [MonitorTarget] = []
    public var settings = AppSettings()
    public init() {}

    /// iOS no deja leer el nombre de la wifi, y muchas casas y oficinas usan la misma numeración
    /// (192.168.1.x). Si no coincide ningún equipo identificable, se trata como una red distinta.
    public func networkID(base: String, findings: [HostFinding]) -> String {
        let candidates = networks.filter { $0.id == base || $0.id.hasPrefix(base + "#") }
        guard !candidates.isEmpty else { return base }
        let now = Set(findings.filter { !$0.isSelf }.flatMap { [$0.mac?.value, $0.hostname?.lowercased()].compactMap { $0 } })
        var best = (id: "", overlap: 0), allRich = true
        for n in candidates {
            let known = Set(devices.filter { $0.networkID == n.id && !$0.isSelf }.flatMap { [$0.mac, $0.hostname?.lowercased()].compactMap { $0 } })
            let common = known.intersection(now).count
            if common > best.overlap { best = (n.id, common) }
            if known.count < 2 { allRich = false }
        }
        if best.overlap > 0 { return best.id }
        if now.count >= 2, allRich { return "\(base)#\(candidates.count + 1)" }
        return candidates.max { $0.lastScan < $1.lastScan }?.id ?? base
    }

    public struct MergeResult: Sendable { public var new = 0; public var gone = 0; public var newNames: [String] = [] }

    /// Incorpora un escaneo completo: reconoce equipos ya vistos, anota cambios y crea los nuevos.
    @discardableResult
    public mutating func merge(
        _ findings: [HostFinding], networkID: String, cidr: String, gateway: String?,
        date: Date = Date(), duration: Double, vendors: VendorDB
    ) -> MergeResult {
        var result = MergeResult()
        let firstScan: Bool
        if let i = networks.firstIndex(where: { $0.id == networkID }) {
            networks[i].lastScan = date
            firstScan = false
        } else {
            networks.append(.init(id: networkID, name: "Red \(cidr)", cidr: cidr, gateway: gateway, firstSeen: date, lastScan: date))
            firstScan = true
        }

        var seen = Set<UUID>()
        // Primero los que tienen MAC o nombre: así un equipo que cambió de IP no se queda con la ficha de otro.
        let ordered = findings.sorted { AppData.strength($0) > AppData.strength($1) }
        for f in ordered {
            let mac = f.mac
            let index = match(f, mac: mac?.value, networkID: networkID, taken: seen)
            var d = index.map { devices[$0] } ?? KnownDevice(networkID: networkID, ip: f.ip, date: date)
            let isNew = index == nil

            if d.ip != f.ip {
                events.append(.init(date: date, networkID: networkID, deviceID: d.id, kind: .ipChanged, text: "\(d.title) pasa de \(d.ip) a \(f.ip)"))
                d.previousIPs.removeAll { $0 == d.ip }
                d.previousIPs.insert(d.ip, at: 0)
                d.previousIPs = Array(d.previousIPs.prefix(10))
                d.ip = f.ip
            }
            if let mac, d.macSource != "manual" {
                d.mac = mac.value
                d.macSource = mac.source
            }
            if let m = d.mac { d.vendor = vendors.vendor(m) ?? f.upnp?.manufacturer ?? d.vendor } else { d.vendor = f.upnp?.manufacturer ?? d.vendor }
            d.hostname = f.hostname ?? d.hostname
            d.autoName = f.name ?? d.autoName
            d.model = f.model ?? d.model
            d.isGateway = f.isGateway
            d.isSelf = f.isSelf
            let kind = Identifier.kind(f, vendor: d.vendor)
            if kind != .unknown { d.autoKind = kind }
            if let l = f.latency {
                d.latency = l
                d.latencies = Array((d.latencies + [l]).suffix(40))
            }
            if !f.services.isEmpty {
                let old = Set(d.ports)
                if !isNew, !old.isEmpty {
                    for s in f.services where !old.contains(s.port) {
                        events.append(.init(date: date, networkID: networkID, deviceID: d.id, kind: .portOpened, text: "\(d.title): nuevo servicio \(s.name) (puerto \(s.port))"))
                    }
                }
                // Se conservan los puertos hallados a mano fuera de la lista rápida.
                let quick = Set(PortCatalog.quick)
                let kept = d.services.filter { s in !quick.contains(s.port) && !f.services.contains { $0.port == s.port } }
                d.services = (f.services + kept).sorted { $0.port < $1.port }
            }
            if !f.bonjour.isEmpty { d.bonjour = f.bonjour.sorted { $0.type < $1.type } }
            for (k, v) in Identifier.facts(f) { d.facts[k] = v }

            if isNew {
                result.new += 1
                result.newNames.append(d.title)
                // En el primer escaneo todo es nuevo: no tiene sentido llenar el historial de avisos.
                if firstScan { d.trusted = true } else {
                    events.append(.init(date: date, networkID: networkID, deviceID: d.id, kind: .new, text: "Equipo nuevo: \(d.title) (\(d.ip))"))
                }
            } else if !d.online {
                events.append(.init(date: date, networkID: networkID, deviceID: d.id, kind: .back, text: "\(d.title) vuelve a estar conectado"))
            }
            d.online = true
            d.lastSeen = date
            d.presence = Array((d.presence + [true]).suffix(60))
            seen.insert(d.id)
            if let index { devices[index] = d } else { devices.append(d) }
        }

        for i in devices.indices where devices[i].networkID == networkID && !seen.contains(devices[i].id) {
            devices[i].presence = Array((devices[i].presence + [false]).suffix(60))
            if devices[i].online {
                devices[i].online = false
                result.gone += 1
                events.append(.init(date: date, networkID: networkID, deviceID: devices[i].id, kind: .gone, text: "\(devices[i].title) ya no responde"))
            }
        }
        scans.append(.init(networkID: networkID, date: date, duration: duration, found: findings.count, new: firstScan ? 0 : result.new, gone: result.gone))
        if firstScan { result.new = 0; result.newNames = [] }
        trim()
        return result
    }

    static func strength(_ f: HostFinding) -> Int { (f.mac != nil ? 4 : 0) + (f.isGateway || f.isSelf ? 2 : 0) + (f.hostname != nil ? 1 : 0) }

    private func match(_ f: HostFinding, mac: String?, networkID: String, taken: Set<UUID>) -> Int? {
        let pool = devices.indices.filter { devices[$0].networkID == networkID && !taken.contains(devices[$0].id) }
        if let mac, let i = pool.first(where: { devices[$0].mac == mac }) { return i }
        if f.isSelf, let i = pool.first(where: { devices[$0].isSelf }) { return i }
        if let h = f.hostname?.lowercased(), let i = pool.first(where: { devices[$0].hostname?.lowercased() == h && AppData.compatible(devices[$0].mac, mac) }) { return i }
        return pool.first {
            let d = devices[$0]
            guard d.ip == f.ip, AppData.compatible(d.mac, mac) else { return false }
            // Misma IP pero otro nombre conocido: el router se la ha dado a otro equipo.
            if d.mac == nil || mac == nil, let a = d.hostname?.lowercased(), let b = f.hostname?.lowercased(), a != b,
               a.hasSuffix(".local") == b.hasSuffix(".local") { return false }
            return true
        }
    }

    static func compatible(_ a: String?, _ b: String?) -> Bool { a == nil || b == nil || a == b }

    public mutating func trim() {
        if events.count > 1000 { events.removeFirst(events.count - 1000) }
        if scans.count > 500 { scans.removeFirst(scans.count - 500) }
    }

    /// Hoja de cálculo sencilla con los equipos de una red.
    public func csv(networkID: String) -> String {
        func q(_ s: String) -> String {
            // Un texto que empiece por estos signos se ejecutaría como fórmula en Excel.
            let safe = s.first.map { "=+-@".contains($0) } == true ? "'" + s : s
            return "\"" + safe.replacingOccurrences(of: "\"", with: "\"\"") + "\""
        }
        let f = ISO8601DateFormatter()
        var out = "Nombre;IP;MAC;Fabricante;Tipo;Modelo;Conectado;Latencia ms;Puertos;Primera vez;Última vez;Notas\n"
        for d in devices.filter({ $0.networkID == networkID }).sorted(by: { $0.ip < $1.ip }) {
            let latency = d.latency.map { String(format: "%.1f", $0) } ?? ""
            let ports = d.ports.map { String($0) }.joined(separator: " ")
            var row: [String] = [d.title, d.ip.description, d.mac ?? "", d.vendor ?? ""]
            row += [d.kind.label, d.model ?? "", d.online ? "Sí" : "No", latency, ports]
            row += [f.string(from: d.firstSeen), f.string(from: d.lastSeen), d.notes]
            out += row.map(q).joined(separator: ";") + "\n"
        }
        return out
    }
}
