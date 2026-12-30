import SwiftUI
import LANscopeCore

struct PortScanTool: View {
    enum Profile: String, CaseIterable { case quick = "Rápido", common = "Común", low = "1–1024", all = "Todos", custom = "Elegir" }

    @State var host = ""
    @State private var profile = Profile.common
    @State private var custom = "80, 443, 8000-8100"
    @State private var open: [ServiceInfo] = []
    @State private var done = 0
    @State private var total = 0
    @State private var closed = 0
    @State private var message: String?
    @State private var target: IPv4?
    @State private var task: Task<Void, Never>?
    @EnvironmentObject private var store: AppStore
    @Environment(\.openURL) private var openURL

    private var ports: [UInt16]? {
        switch profile {
        case .quick: return PortCatalog.quick
        case .common: return PortCatalog.common
        case .low: return Array(1...1024)
        case .all: return Array(1...65535)
        case .custom: return PortCatalog.parse(custom)
        }
    }

    var body: some View {
        Screen(title: "Escáner de puertos") {
            Card {
                HostField(text: $host, onSubmit: start)
                Picker("Puertos", selection: $profile) { ForEach(Profile.allCases, id: \.self) { Text($0.rawValue) } }.pickerStyle(.segmented).disabled(task != nil)
                if profile == .custom {
                    Field("80, 443, 8000-8100", text: $custom, keyboard: .numbersAndPunctuation)
                    if ports == nil { Text("Escribe puertos entre 1 y 65535 separados por comas. Los rangos, con guion.").font(.footnote).foregroundStyle(Theme.bad) }
                }
                if let n = ports?.count { Text(profile == .all ? "\(n) puertos. Puede tardar varios minutos." : "\(n) puertos").font(.footnote).foregroundStyle(Theme.secondary) }
                ActionButton(title: "Escanear puertos", symbol: "play.fill", running: task != nil, disabled: host.isEmpty || ports == nil) { if task == nil { start() } else { stop() } }
            }
            if task != nil {
                VStack(alignment: .leading, spacing: 6) {
                    ProgressView(value: Double(done), total: Double(max(1, total)))
                    Text("\(done) de \(total)").font(.footnote).monospacedDigit().foregroundStyle(Theme.secondary)
                }
            }
            if let message { Notice(text: message) }
            if !open.isEmpty {
                Card("Abiertos en \(target?.description ?? "")") {
                    ForEach(open) { s in
                        HStack(alignment: .firstTextBaseline) {
                            Text(String(s.port)).font(.system(.body, design: .monospaced)).foregroundStyle(Theme.good).frame(width: 64, alignment: .leading)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(s.name).font(.subheadline.weight(.medium))
                                if let d = PortCatalog.all[s.port]?.detail { Text(d).font(.caption).foregroundStyle(Theme.secondary) }
                                if let b = s.banner { Text(b).font(.system(.caption, design: .monospaced)).foregroundStyle(Theme.accent).lineLimit(2).textSelection(.enabled) }
                            }
                            Spacer()
                            if let t = target, let u = PortCatalog.webURL(host: t.description, port: s.port) { Button("Abrir") { openURL(u) }.buttonStyle(.bordered).controlSize(.small) }
                        }
                    }
                }
            }
            Text("Escanea solo equipos tuyos o con permiso de su dueño.").font(.footnote).foregroundStyle(Theme.secondary)
        }
        .onAppear { if !Demo.screen.isEmpty { start() } }
        .onDisappear(perform: stop)
    }

    private func stop() { task?.cancel(); task = nil }

    private func start() {
        guard task == nil, !host.isEmpty, let list = ports else { return }
        open = []; done = 0; closed = 0; total = list.count; message = nil; target = nil
        let name = Resolver.hostOnly(host)
        task = Task {
            guard let ip = await offload({ _ in Resolver.ipv4(name).first }) else {
                if !Task.isCancelled { message = "No se encuentra «\(name)»."; task = nil }
                return
            }
            target = ip
            let me = task
            await offload { token in
                var n = 0, refused = 0, last = Date.distantPast
                TCP.scan(list.map { (ip, $0) }, concurrency: 110, timeoutMs: ip.isPrivate ? 700 : 1500, token: token) { r in
                    n += 1
                    if r.state == .closed { refused += 1 }
                    let isOpen = r.state == .open
                    guard isOpen || Date().timeIntervalSince(last) > 0.15 || n == list.count else { return }
                    last = Date()
                    let count = n, no = refused
                    DispatchQueue.main.async {
                        guard me == task else { return }
                        done = max(done, count); closed = no
                        if isOpen { open.append(ServiceInfo(port: r.port)); open.sort { $0.port < $1.port } }
                    }
                }
            }
            // Deja que lleguen los últimos resultados a la pantalla.
            try? await Task.sleep(nanoseconds: 60_000_000)
            if Task.isCancelled { return }
            let found = open
            let banners = await offload { token -> [UInt16: String] in
                var out: [UInt16: String] = [:]
                for s in found.prefix(40) where !token.isCancelled && ![443, 8443, 62078].contains(s.port) {
                    if PortCatalog.webURL(host: ip.description, port: s.port) != nil {
                        if let r = RawHTTP.get(ip, port: s.port, token: token) { out[s.port] = [r.title, r.headers["server"]].compactMap { $0 }.joined(separator: " · ") }
                    } else { out[s.port] = TCP.banner(ip, s.port, token: token) }
                }
                return out.filter { !$0.value.isEmpty }
            }
            if Task.isCancelled { return }
            for i in open.indices { open[i].banner = banners[open[i].port] }
            store.addServices(open, ip: ip)
            if open.isEmpty {
                message = closed > 0 ? "Ningún puerto abierto. El equipo está encendido y rechaza las conexiones." : "Ningún puerto respondió: el equipo está apagado o un cortafuegos lo oculta."
            }
            task = nil
        }
    }
}

struct SecurityTool: View {
    @EnvironmentObject private var store: AppStore

    static func headline(high: Int, medium: Int) -> String {
        if high > 0 { return high == 1 ? "Hay 1 punto importante" : "Hay \(high) puntos importantes" }
        if medium > 0 { return medium == 1 ? "Hay 1 punto que conviene revisar" : "Hay \(medium) puntos que conviene revisar" }
        return "Nada preocupante"
    }

    var body: some View {
        let items = store.devices.map { (device: $0, risks: RiskAdvisor.findings(ports: $0.ports)) }.filter { !$0.risks.isEmpty }
        let high = items.flatMap(\.risks).filter { $0.level == .high }.count
        let medium = items.flatMap(\.risks).filter { $0.level == .medium }.count
        let unknown = store.devices.filter { !$0.trusted }
        Screen(title: "Seguridad") {
            if store.devices.isEmpty {
                EmptyState(symbol: "lock.shield", title: "Primero escanea tu red", text: "Esta revisión usa los servicios encontrados en el último escaneo.")
            } else {
                Card {
                    Text(SecurityTool.headline(high: high, medium: medium))
                        .font(.title3.weight(.semibold)).foregroundStyle(high > 0 ? Theme.bad : medium > 0 ? Theme.warn : Theme.good)
                    Text("Se basa en los puertos abiertos de \(store.devices.count) equipos. No comprueba contraseñas ni fallos del software.").font(.subheadline).foregroundStyle(Theme.secondary)
                }
                if !unknown.isEmpty {
                    Card("Equipos sin confirmar") {
                        ForEach(unknown) { d in NavigationLink { DeviceDetailView(id: d.id) } label: { Label("\(d.title) (\(d.ip.description))", systemImage: d.kind.symbol).font(.subheadline) } }
                    }
                }
                ForEach(items.sorted { ($0.risks.first?.level ?? .info) > ($1.risks.first?.level ?? .info) }, id: \.device.id) { item in
                    Card(item.device.title) {
                        Text(item.device.ip.description).font(.footnote).foregroundStyle(Theme.secondary)
                        ForEach(item.risks) { RiskRow(risk: $0) }
                    }
                }
            }
        }
    }
}

struct BonjourTool: View {
    @StateObject private var browser = BonjourBrowser()

    var body: some View {
        let groups = Dictionary(grouping: browser.found, by: { $0.service.type }).sorted { Identifier.serviceName($0.key) < Identifier.serviceName($1.key) }
        Screen(title: "Bonjour") {
            Card {
                HStack { Stat(label: "Servicios", value: "\(browser.found.count)"); Stat(label: "Tipos", value: "\(groups.count)") }
                ActionButton(title: "Buscar servicios", symbol: "play.fill", running: browser.isRunning) { if browser.isRunning { browser.stop() } else { browser.start() } }
            }
            ForEach(groups, id: \.key) { type, items in
                Card(Identifier.serviceName(type)) {
                    ForEach(items, id: \.self) { i in
                        DisclosureGroup {
                            Row(label: "Equipo", value: i.host)
                            Row(label: "IP", value: (i.ipv4.map(\.description) + i.ipv6).joined(separator: "\n"), mono: true)
                            Row(label: "Puerto", value: "\(i.service.port)", mono: true)
                            ForEach(i.service.txt.sorted { $0.key < $1.key }, id: \.key) { Row(label: $0.key, value: $0.value, mono: true) }
                        } label: { Text(i.service.name).font(.subheadline).lineLimit(1) }
                    }
                }
            }
            if browser.found.isEmpty, browser.isRunning { HStack { Spacer(); ProgressView("Buscando…"); Spacer() } }
        }
        .onAppear { browser.start() }
        .onDisappear { browser.stop() }
    }
}

struct WakeTool: View {
    @EnvironmentObject private var store: AppStore
    @EnvironmentObject private var network: NetworkStatus
    @State private var mac = ""
    @State private var ip = ""
    @State private var message: String?

    static func explain(_ r: UDP.WakeResult?) -> String {
        guard let r else { return "La MAC no es válida." }
        if r.broadcastOK { return "Señal enviada. El equipo puede tardar un minuto en arrancar." }
        if r.unicastOK { return "Señal enviada directamente a su IP, porque iOS no permite la difusión a toda la red. Funciona si el equipo se apagó hace poco o tiene IP fija en el router." }
        return "iOS no ha dejado enviar la señal. Comprueba que estás en la misma wifi."
    }

    var body: some View {
        let known = store.devices.filter { $0.mac != nil && !$0.isSelf }
        Screen(title: "Encender equipo") {
            Card {
                Field("MAC (AA:BB:CC:DD:EE:FF)", text: $mac, keyboard: .asciiCapable)
                Field("Última IP (recomendado)", text: $ip, keyboard: .numbersAndPunctuation)
                ActionButton(title: "Enviar señal", symbol: "power", disabled: MAC.normalize(mac) == nil) { send() }
            }
            if let message { Notice(text: message) }
            if !known.isEmpty {
                Card("Equipos con MAC conocida") {
                    ForEach(known) { d in
                        Button { mac = d.mac ?? ""; ip = d.ip.description } label: {
                            HStack { Label(d.title, systemImage: d.kind.symbol); Spacer(); Text(d.mac ?? "").font(.system(.caption, design: .monospaced)).foregroundStyle(Theme.secondary) }.font(.subheadline)
                        }
                    }
                }
            }
            Text("El equipo debe tener activado Wake-on-LAN en la BIOS y estar conectado por cable.").font(.footnote).foregroundStyle(Theme.secondary)
        }
    }

    private func send() {
        let m = mac, b = network.subnet?.broadcast, last = IPv4(ip.trimmingCharacters(in: .whitespaces))
        Task { message = WakeTool.explain(await offload { _ in UDP.wake(m, broadcast: b, lastIP: last) }) }
    }
}

struct SNMPTool: View {
    @EnvironmentObject private var store: AppStore
    @EnvironmentObject private var network: NetworkStatus
    @State private var host = ""
    @State private var community = "public"
    @State private var rows: [(ip: IPv4, mac: String)] = []
    @State private var name: String?
    @State private var descr: String?
    @State private var message: String?
    @State private var task: Task<Void, Never>?

    var body: some View {
        Screen(title: "SNMP") {
            Card {
                HostField(text: $host, onSubmit: start)
                Field("Comunidad", text: $community)
                ActionButton(title: "Consultar", symbol: "play.fill", running: task != nil, disabled: host.isEmpty || community.isEmpty) { if task == nil { start() } else { stop() } }
            }
            if let message { Notice(text: message) }
            if name != nil || descr != nil {
                Card("Equipo") {
                    if let name { Row(label: "Nombre", value: name) }
                    if let descr { Text(descr).font(.footnote).foregroundStyle(Theme.secondary).textSelection(.enabled) }
                }
            }
            if !rows.isEmpty {
                Card("Tabla ARP (\(rows.count))") {
                    ForEach(rows, id: \.ip) { r in
                        VStack(alignment: .leading, spacing: 2) {
                            Row(label: r.ip.description, value: r.mac, mono: true)
                            if let v = store.vendors.vendor(r.mac) { Text(v).font(.caption).foregroundStyle(Theme.accent) }
                        }
                    }
                }
            }
        }
        .onAppear { if host.isEmpty { host = network.gateway?.description ?? "" } }
        .onDisappear(perform: stop)
    }

    private func stop() { task?.cancel(); task = nil }
    private func start() {
        guard task == nil else { return }
        rows = []; name = nil; descr = nil; message = nil
        let h = Resolver.hostOnly(host), c = community
        task = Task {
            let r = await offload { token -> (found: Bool, name: String?, descr: String?, arp: [IPv4: String]) in
                guard let ip = Resolver.ipv4(h).first, let s = SNMP.system(ip, community: c, token: token) else { return (false, nil, nil, [:]) }
                return (true, s.name, s.descr, SNMP.arpTable(ip, community: c, token: token))
            }
            if Task.isCancelled { return }
            name = r.name; descr = r.descr
            rows = r.arp.map { (ip: $0.key, mac: $0.value) }.sorted { $0.ip < $1.ip }
            if !r.found { message = "No responde por SNMP. Lo más probable es que esté desactivado o que la comunidad sea otra." }
            else if rows.isEmpty { message = "Responde, pero no publica su tabla ARP." }
            task = nil
        }
    }
}
