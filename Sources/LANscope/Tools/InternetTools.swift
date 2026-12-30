import SwiftUI
import LANscopeCore

struct WebTool: View {
    @State private var address = ""
    @State private var insecure = false
    @State private var result: WebResult?
    @State private var task: Task<Void, Never>?

    var body: some View {
        Screen(title: "Web y certificado") {
            Card {
                Field("https://ejemplo.com", text: $address, keyboard: .URL).submitLabel(.go).onSubmit(start)
                Toggle("Aceptar certificado propio", isOn: $insecure).font(.subheadline)
                ActionButton(title: "Analizar", symbol: "play.fill", running: task != nil, disabled: url == nil) { if task == nil { start() } else { stop() } }
            }
            if let r = result { report(r) }
        }
        .onAppear { if Demo.screen == "web" { address = "https://www.apple.com"; start() } }
        .onDisappear(perform: stop)
    }

    private var url: URL? {
        let u = MonitorTarget(name: "", kind: .web, address: address).url
        return u?.host == nil ? nil : u
    }

    @ViewBuilder private func report(_ r: WebResult) -> some View {
        Card {
            if let e = r.error { Text(e).font(.title3.weight(.semibold)).foregroundStyle(Theme.bad) } else {
                Text("HTTP \(r.status)").font(.title3.weight(.semibold)).foregroundStyle(r.status < 400 ? Theme.good : Theme.bad)
                Row(label: "Tiempo total", value: Fmt.ms(r.ms))
                Row(label: "Tamaño", value: ByteCountFormatter.string(fromByteCount: Int64(r.bytes), countStyle: .file))
                if let v = r.httpVersion { Row(label: "Protocolo", value: v) }
                if let v = r.tlsVersion { Row(label: "Cifrado", value: v) }
                if let v = r.remoteAddress { Row(label: "Servidor", value: v, mono: true) }
                if let u = r.finalURL { Row(label: "Dirección final", value: u.absoluteString) }
            }
        }
        if !r.phases.isEmpty {
            let top = max(1, r.phases.map(\.ms).max() ?? 1)
            Card("En qué se va el tiempo") {
                ForEach(r.phases, id: \.name) { p in
                    HStack(spacing: 10) {
                        Text(p.name).font(.footnote).foregroundStyle(Theme.secondary).frame(width: 76, alignment: .leading)
                        GeometryReader { g in Capsule().fill(Theme.accent).frame(width: max(3, g.size.width * CGFloat(p.ms / top))) }.frame(height: 8)
                        Text(Fmt.ms(p.ms)).font(.footnote).monospacedDigit().frame(width: 64, alignment: .trailing)
                    }
                }
            }
        }
        if let c = r.certificates.first {
            Card("Certificado") {
                if let t = r.trusted { Row(label: "De confianza", value: t ? "Sí" : "No", color: t ? Theme.good : Theme.bad) }
                Row(label: "Emitido para", value: c.subject)
                Row(label: "Emitido por", value: c.issuer)
                if let d = c.notBefore { Row(label: "Desde", value: Fmt.date(d)) }
                if let d = c.notAfter { Row(label: "Hasta", value: Fmt.date(d)) }
                if let n = c.daysLeft { Row(label: "Le quedan", value: n < 0 ? "Caducado" : "\(n) días", color: n < 0 ? Theme.bad : n < 15 ? Theme.warn : Theme.good) }
                if !c.names.isEmpty { DisclosureGroup("Dominios incluidos (\(c.names.count))") { Text(c.names.prefix(100).joined(separator: "\n")).font(.system(.footnote, design: .monospaced)).frame(maxWidth: .infinity, alignment: .leading).textSelection(.enabled) }.font(.subheadline) }
            }
        }
        if !r.redirects.isEmpty {
            Card("Redirecciones") { ForEach(Array(r.redirects.enumerated()), id: \.offset) { Text("\($0.offset + 1). \($0.element.absoluteString)").font(.footnote).textSelection(.enabled) } }
        }
        if !r.headers.isEmpty {
            Card("Seguridad de la web") {
                ForEach(WebTool.security, id: \.0) { header, meaning in
                    let present = r.headers.contains { $0.name.lowercased() == header }
                    Label(meaning, systemImage: present ? "checkmark.circle.fill" : "minus.circle").font(.subheadline).foregroundStyle(present ? Theme.good : Theme.secondary)
                }
            }
            Card("Cabeceras") {
                ForEach(r.headers, id: \.name) { h in
                    VStack(alignment: .leading, spacing: 1) {
                        Text(h.name).font(.caption).foregroundStyle(Theme.accent)
                        Text(h.value).font(.system(.caption, design: .monospaced)).lineLimit(6).textSelection(.enabled)
                    }
                }
            }
        }
    }

    private static let security: [(String, String)] = [
        ("strict-transport-security", "Obliga a usar HTTPS"), ("content-security-policy", "Limita qué código se ejecuta"),
        ("x-frame-options", "Impide incrustarla en otra web"), ("x-content-type-options", "Evita confundir tipos de archivo"),
        ("referrer-policy", "Controla qué datos pasa a otras webs"),
    ]

    private func stop() { task?.cancel(); task = nil }
    private func start() {
        guard task == nil, let url else { return }
        result = nil
        task = Task {
            let r = await WebProbe.run(url, allowInsecure: insecure)
            if Task.isCancelled { return }
            result = r
            task = nil
        }
    }
}

struct DNSTool: View {
    @EnvironmentObject private var store: AppStore
    @EnvironmentObject private var network: NetworkStatus
    @State private var name = ""
    @State private var type = DNSType.a
    @State private var server = ""
    @State private var answer: DNSAnswer?
    @State private var task: Task<Void, Never>?

    var body: some View {
        Screen(title: "Consulta DNS") {
            Card {
                Field("ejemplo.com o una IP", text: $name, keyboard: .URL).submitLabel(.go).onSubmit(start)
                HStack {
                    Picker("Tipo", selection: $type) { ForEach(DNSType.allCases) { Text($0.label).tag($0) } }
                    Spacer()
                    Picker("Servidor", selection: $server) {
                        ForEach(DNSClient.publicServers, id: \.ip) { Text($0.name).tag($0.ip) }
                        if let g = network.gateway { Text("Router").tag(g.description) }
                    }
                }
                ActionButton(title: "Consultar", symbol: "magnifyingglass", running: task != nil, disabled: name.isEmpty) { if task == nil { start() } else { stop() } }
            }
            if let a = answer {
                if let e = a.error { Notice(text: e, symbol: "exclamationmark.triangle", color: Theme.warn) }
                if !a.records.isEmpty {
                    Card("Respuesta en \(Fmt.ms(a.ms))") {
                        ForEach(a.records) { r in
                            VStack(alignment: .leading, spacing: 3) {
                                HStack { Tag(r.typeLabel); Text(r.name).font(.footnote).foregroundStyle(Theme.secondary).lineLimit(1); Spacer(); Text("TTL \(r.ttl)").font(.caption).foregroundStyle(Theme.secondary) }
                                Text(r.value).font(.system(.subheadline, design: .monospaced)).textSelection(.enabled)
                            }
                        }
                    }
                }
            }
        }
        .onAppear { if server.isEmpty { server = store.data.settings.dnsServer } }
        .onDisappear(perform: stop)
    }

    private func stop() { task?.cancel(); task = nil }
    private func start() {
        guard task == nil, let s = IPv4(server) else { return }
        var query = Resolver.hostOnly(name), kind = type
        guard !query.isEmpty else { return }
        // Si se escribe una IP, lo útil es la consulta inversa.
        if let ip = IPv4(query) { query = ip.reverseName; kind = .ptr; type = .ptr }
        answer = nil
        let q = query, k = kind.rawValue
        task = Task {
            let a = await offload { DNSClient.query(q, k, server: s, token: $0) }
            if Task.isCancelled { return }
            answer = a
            task = nil
        }
    }
}

struct DNSBenchmarkTool: View {
    struct Item: Identifiable { var id: String { ip }; let name: String, ip: String; var avg: Double?; var fails = 0; var done = false }
    @EnvironmentObject private var network: NetworkStatus
    @State private var items: [Item] = []
    @State private var task: Task<Void, Never>?

    var body: some View {
        let sorted = items.sorted { ($0.avg ?? .infinity) < ($1.avg ?? .infinity) }
        let top = max(1, items.compactMap(\.avg).max() ?? 1)
        Screen(title: "Comparar DNS") {
            Card {
                Text("Mide cuánto tarda cada servidor en resolver cinco dominios conocidos.").font(.subheadline).foregroundStyle(Theme.secondary)
                ActionButton(title: "Comparar", symbol: "speedometer", running: task != nil) { if task == nil { start() } else { stop() } }
            }
            if !items.isEmpty {
                Card {
                    ForEach(sorted) { i in
                        VStack(alignment: .leading, spacing: 5) {
                            HStack {
                                Text(i.name).font(.subheadline.weight(.medium))
                                Text(i.ip).font(.system(.caption, design: .monospaced)).foregroundStyle(Theme.secondary)
                                Spacer()
                                if !i.done { ProgressView().controlSize(.small) } else { Text(i.avg == nil ? "No responde" : Fmt.ms(i.avg)).font(.subheadline).monospacedDigit() }
                            }
                            GeometryReader { g in Capsule().fill(i.id == sorted.first?.id ? Theme.good : Theme.accent).frame(width: g.size.width * CGFloat((i.avg ?? 0) / top)) }.frame(height: 6)
                            if i.fails > 0, i.avg != nil { Text("\(i.fails) consultas sin respuesta").font(.caption).foregroundStyle(Theme.warn) }
                        }
                    }
                }
            }
        }
        .onDisappear(perform: stop)
    }

    private func stop() { task?.cancel(); task = nil }
    private func start() {
        items = DNSClient.publicServers.map { Item(name: $0.name, ip: $0.ip) }
        if let g = network.gateway { items.insert(Item(name: "Tu router", ip: g.description), at: 0) }
        let list = items
        task = Task {
            for item in list {
                guard let ip = IPv4(item.ip) else { continue }
                let times = await offload { token in
                    ["google.com", "apple.com", "wikipedia.org", "amazon.es", "elpais.com"].map { d -> Double? in
                        let a = DNSClient.query(d, 1, server: ip, timeoutMs: 1600, token: token)
                        return a.records.isEmpty ? nil : a.ms
                    }
                }
                if Task.isCancelled { return }
                guard let i = items.firstIndex(where: { $0.id == item.id }) else { continue }
                let ok = times.compactMap { $0 }
                items[i].avg = ok.isEmpty ? nil : ok.reduce(0, +) / Double(ok.count)
                items[i].fails = times.count - ok.count
                items[i].done = true
            }
            task = nil
        }
    }
}

struct WhoisTool: View {
    @State private var query = ""
    @State private var text: String?
    @State private var task: Task<Void, Never>?

    var body: some View {
        Screen(title: "Whois") {
            Card {
                Field("ejemplo.com o una IP", text: $query, keyboard: .URL).submitLabel(.go).onSubmit(start)
                ActionButton(title: "Consultar", symbol: "magnifyingglass", running: task != nil, disabled: query.isEmpty) { if task == nil { start() } else { stop() } }
                if Resolver.hostOnly(query).lowercased().hasSuffix(".es") {
                    Text("El registro de dominios .es solo responde a IP autorizadas. Consúltalos en la web de dominios.es.").font(.footnote).foregroundStyle(Theme.warn)
                }
            }
            if let text {
                Card {
                    CopyButton(text: text).font(.subheadline)
                    Text(text).font(.system(.caption, design: .monospaced)).textSelection(.enabled)
                }
            }
        }
        .onDisappear(perform: stop)
    }

    private func stop() { task?.cancel(); task = nil }
    private func start() {
        guard task == nil, !query.isEmpty else { return }
        text = nil
        let q = query
        task = Task {
            let r = await offload { Whois.lookup(q, token: $0) }
            if Task.isCancelled { return }
            text = r
            task = nil
        }
    }
}

struct IPInfoTool: View {
    struct Info { var ip: IPv4; var name: String?; var asn: String?; var prefix: String?; var country: String?; var owner: String? }
    @EnvironmentObject private var store: AppStore
    @State private var host = ""
    @State private var info: Info?
    @State private var message: String?
    @State private var task: Task<Void, Never>?

    var body: some View {
        Screen(title: "Información de IP") {
            Card {
                HostField(text: $host, onSubmit: start)
                ActionButton(title: "Consultar", symbol: "magnifyingglass", running: task != nil, disabled: host.isEmpty) { if task == nil { start() } else { stop() } }
            }
            if let message { Notice(text: message) }
            if let i = info {
                Card(i.ip.description) {
                    Row(label: "Nombre inverso", value: i.name ?? "No tiene")
                    if let v = i.owner { Row(label: "Operador", value: v) }
                    if let v = i.asn { Row(label: "Sistema autónomo", value: v) }
                    if let v = i.prefix { Row(label: "Bloque", value: v, mono: true) }
                    if let v = i.country { Row(label: "País de registro", value: Locale(identifier: "es").localizedString(forRegionCode: v) ?? v) }
                }
                Text("El país es donde está registrado el bloque de direcciones. No indica dónde está la persona o el servidor.").font(.footnote).foregroundStyle(Theme.secondary)
            }
        }
        .onDisappear(perform: stop)
    }

    private func stop() { task?.cancel(); task = nil }
    private func start() {
        guard task == nil, !host.isEmpty else { return }
        info = nil; message = nil
        let h = Resolver.hostOnly(host), server = store.dnsServer
        task = Task {
            let r = await offload { _ -> Info? in
                guard let ip = Resolver.ipv4(h).first else { return nil }
                if ip.isPrivate { return Info(ip: ip) }
                let a = DNSClient.asn(ip, server: server)
                return Info(ip: ip, name: DNSClient.reverse(ip, server: server), asn: a?.asn, prefix: a?.prefix, country: a?.country, owner: a?.name)
            }
            if Task.isCancelled { return }
            if let r, r.ip.isPrivate { message = "\(r.ip) es una dirección privada: solo existe dentro de tu red." }
            else if let r { info = r } else { message = "No se encuentra «\(h)»." }
            task = nil
        }
    }
}

struct SubnetTool: View {
    @EnvironmentObject private var network: NetworkStatus
    @State private var text = "192.168.1.0/24"
    @State private var prefix = 24.0

    var body: some View {
        Screen(title: "Subredes") {
            Card {
                Field("192.168.1.0/24", text: $text, keyboard: .numbersAndPunctuation)
                    .onChange(of: text) { _, new in if let s = Subnet(new) { prefix = Double(s.prefix) } }
                HStack {
                    Text("/\(Int(prefix))").font(.headline).monospacedDigit().frame(width: 44, alignment: .leading)
                    Slider(value: Binding(get: { prefix }, set: change), in: 0...32, step: 1).accessibilityLabel("Prefijo")
                }
                if let mine = network.subnet { Button("Usar mi red (\(mine.description))") { text = mine.description }.font(.subheadline) }
            }
            if let s = Subnet(text) {
                Card(s.description) {
                    Row(label: "Máscara", value: s.mask.description, mono: true)
                    Row(label: "Máscara inversa", value: s.wildcard.description, mono: true)
                    Row(label: "Red", value: s.network.description, mono: true)
                    Row(label: "Primer equipo", value: s.firstHost.description, mono: true)
                    Row(label: "Último equipo", value: s.lastHost.description, mono: true)
                    Row(label: "Difusión", value: s.prefix >= 31 ? "No tiene" : s.broadcast.description, mono: true)
                    Row(label: "Equipos posibles", value: s.usableCount.formatted())
                    Row(label: "Ámbito", value: s.network.isPrivate ? "Privada" : "Pública")
                    Row(label: "Máscara en binario", value: s.mask.octets.map { o in String(repeating: "0", count: o.leadingZeroBitCount) + (o == 0 ? "" : String(o, radix: 2)) }.joined(separator: "."), mono: true)
                }
            } else { Notice(text: "Escribe una red como 192.168.1.0/24 o 10.0.0.0 255.255.0.0.") }
        }
    }

    private func change(_ p: Double) {
        prefix = p
        let base = text.split(whereSeparator: { $0 == "/" || $0 == " " }).first.map(String.init) ?? "192.168.1.0"
        if IPv4(base) != nil { text = "\(base)/\(Int(p))" }
    }
}

struct VendorTool: View {
    @EnvironmentObject private var store: AppStore
    @State private var mac = ""

    private var hex: String { mac.uppercased().filter(\.isHexDigit) }

    var body: some View {
        Screen(title: "Fabricante por MAC") {
            Card {
                Field("A4:83:E7 o la MAC completa", text: $mac, keyboard: .asciiCapable)
                if hex.count >= 6 {
                    if MAC.isRandomized(hex) { Notice(text: "Es una MAC aleatoria o asignada por software: no tiene fabricante.", symbol: "shuffle") }
                    else if let v = store.vendors.vendor(hex) { Text(v).font(.title3.weight(.semibold)) }
                    else { Text("No está en la base del IEEE incluida en la app.").font(.subheadline).foregroundStyle(Theme.secondary) }
                } else { Text("Bastan los seis primeros caracteres.").font(.subheadline).foregroundStyle(Theme.secondary) }
            }
            if store.vendors.count > 0 { Text("\(store.vendors.count.formatted()) prefijos disponibles sin conexión.").font(.footnote).foregroundStyle(Theme.secondary) }
        }
    }
}
