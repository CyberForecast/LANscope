import SwiftUI
import LANscopeCore

struct PingTool: View {
    @State var host = ""
    @State private var replies: [PingReply] = []
    @State private var address: IPv4?
    @State private var error: String?
    @State private var count = 0
    @State private var payload = 32
    @State private var task: Task<Void, Never>?

    var body: some View {
        let stats = PingStats(replies)
        Screen(title: "Ping") {
            Card {
                HostField(text: $host, onSubmit: start)
                Picker("Envíos", selection: $count) {
                    Text("Continuo").tag(0); Text("10").tag(10); Text("50").tag(50); Text("100").tag(100)
                }.pickerStyle(.segmented).disabled(task != nil)
                Stepper("Tamaño: \(payload) bytes", value: $payload, in: 32...1432, step: 100).font(.subheadline).disabled(task != nil)
                ActionButton(title: "Iniciar ping", symbol: "play.fill", running: task != nil, disabled: host.isEmpty) { if task == nil { start() } else { stop() } }
            }
            if let error { Notice(text: error, symbol: "exclamationmark.triangle", color: Theme.warn) }
            if !replies.isEmpty {
                Card(address.map { "Respuesta de \($0)" }) {
                    Sparkline(values: replies.suffix(80).map(\.ms)).frame(height: 80)
                    HStack {
                        Stat(label: "Mínima", value: Fmt.ms(stats.received > 0 ? stats.min : nil))
                        Stat(label: "Media", value: Fmt.ms(stats.received > 0 ? stats.avg : nil), color: Theme.latency(stats.received > 0 ? stats.avg : nil))
                        Stat(label: "Máxima", value: Fmt.ms(stats.received > 0 ? stats.max : nil))
                    }
                    HStack {
                        Stat(label: "Variación", value: Fmt.ms(stats.received > 1 ? stats.jitter : nil))
                        Stat(label: "Pérdida", value: Fmt.percent(stats.loss), color: stats.loss > 0 ? Theme.bad : Theme.good)
                        Stat(label: "Recibidos", value: "\(stats.received) de \(stats.sent)")
                    }
                }
                Card("Detalle") {
                    ForEach(replies.suffix(40).reversed()) { r in
                        HStack {
                            Text("\(r.seq + 1)").foregroundStyle(Theme.secondary).frame(width: 44, alignment: .leading)
                            Text(r.ms.map { Fmt.ms($0) } ?? r.error ?? "Sin respuesta").foregroundStyle(r.ms == nil ? Theme.bad : Theme.latency(r.ms))
                            Spacer()
                            if let t = r.ttl { Text("TTL \(t)").foregroundStyle(Theme.secondary) }
                        }
                        .font(.footnote).monospacedDigit()
                    }
                }
            }
        }
        .onAppear { if !Demo.screen.isEmpty { start() } }
        .onDisappear(perform: stop)
    }

    private func stop() { task?.cancel(); task = nil }

    private func start() {
        guard task == nil, !host.isEmpty else { return }
        replies = []; error = nil; address = nil
        let name = Resolver.hostOnly(host), limit = count, size = payload
        task = Task {
            guard let ip = await offload({ _ in Resolver.ipv4(name).first }) else {
                if !Task.isCancelled { error = "No se encuentra «\(name)»."; task = nil }
                return
            }
            address = ip
            var seq = 0
            while !Task.isCancelled, limit == 0 || seq < limit {
                let n = seq
                let r = await offload { _ in ICMP.once(ip, seq: n, timeoutMs: 1500, payload: size) }
                if Task.isCancelled { return }
                replies.append(r)
                if replies.count > 1000 { replies.removeFirst() }
                seq += 1
                if limit == 0 || seq < limit { try? await Task.sleep(nanoseconds: 700_000_000) }
            }
            if !Task.isCancelled { task = nil }
        }
    }
}

struct TracerouteTool: View {
    @State var host = ""
    @State private var hops: [TraceHop] = []
    @State private var message: String?
    @State private var target: IPv4?
    @State private var task: Task<Void, Never>?
    @EnvironmentObject private var store: AppStore

    var body: some View {
        Screen(title: "Traceroute") {
            Card {
                HostField(text: $host, onSubmit: start)
                ActionButton(title: "Trazar la ruta", symbol: "play.fill", running: task != nil, disabled: host.isEmpty) { if task == nil { start() } else { stop() } }
            }
            if let message { Notice(text: message) }
            if !hops.isEmpty {
                Card(target.map { "Hacia \($0)" }) {
                    ForEach(hops) { h in
                        HStack(alignment: .top, spacing: 12) {
                            Text("\(h.ttl)").font(.footnote.weight(.semibold)).monospacedDigit()
                                .frame(width: 28, height: 28)
                                .background(h.reached ? Theme.accent : Theme.raised, in: Circle())
                                .foregroundStyle(h.reached ? Theme.background : Theme.bright)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(h.ip?.description ?? "No responde").font(.system(.subheadline, design: .monospaced)).foregroundStyle(h.ip == nil ? Theme.secondary : .primary).textSelection(.enabled)
                                if let n = h.name { Text(n).font(.caption).foregroundStyle(Theme.secondary).lineLimit(1) }
                                if let a = h.asn { Text(a).font(.caption).foregroundStyle(Theme.accent).lineLimit(1) }
                            }
                            Spacer()
                            Text(Fmt.ms(h.best)).font(.subheadline).monospacedDigit().foregroundStyle(Theme.latency(h.best))
                        }
                    }
                }
                Text("Que un salto intermedio no responda es normal: muchos routers de operadora ignoran estas consultas.").font(.footnote).foregroundStyle(Theme.secondary)
            }
        }
        .onDisappear(perform: stop)
    }

    private func stop() { task?.cancel(); task = nil }

    private func start() {
        guard task == nil, !host.isEmpty else { return }
        hops = []; message = nil; target = nil
        let name = Resolver.hostOnly(host), server = store.dnsServer
        task = Task {
            guard let ip = await offload({ _ in Resolver.ipv4(name).first }) else {
                if !Task.isCancelled { message = "No se encuentra «\(name)»."; task = nil }
                return
            }
            target = ip
            let me = task
            let end = await offload { token in
                ICMP.traceroute(ip, token: token) { hop in
                    DispatchQueue.main.async {
                        guard me == task else { return }
                        hops.append(hop)
                        annotate(hop, server)
                    }
                }
            }
            if !Task.isCancelled { message = end; task = nil }
        }
    }

    private func annotate(_ hop: TraceHop, _ server: IPv4) {
        guard let ip = hop.ip else { return }
        Task {
            let info = await offload { _ -> (String?, String?) in
                let asn = DNSClient.asn(ip, server: server).map { "\($0.asn) \($0.name)" }
                return (ip.isPrivate ? nil : DNSClient.reverse(ip, server: server), asn)
            }
            guard let i = hops.firstIndex(where: { $0.ttl == hop.ttl && $0.ip == ip }) else { return }
            hops[i].name = info.0
            hops[i].asn = ip.isPrivate ? "Red privada" : info.1
        }
    }
}

struct SpeedTool: View {
    @StateObject private var tester = SpeedTester()

    var body: some View {
        Screen(title: "Velocidad") {
            Card {
                VStack(spacing: 4) {
                    Text(big).font(.system(size: 64, weight: .semibold, design: .rounded)).monospacedDigit().foregroundStyle(Theme.bright)
                        .contentTransition(.numericText())
                    Text(label).font(.subheadline).foregroundStyle(Theme.secondary)
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 12)
                if tester.samples.count > 1 { Sparkline(values: tester.samples).frame(height: 70) }
                HStack {
                    Stat(label: "Descarga (Mbps)", value: Fmt.mbps(tester.download))
                    Stat(label: "Subida (Mbps)", value: Fmt.mbps(tester.upload))
                }
                HStack {
                    Stat(label: "Latencia", value: Fmt.ms(tester.ping.flatMap { $0.received > 0 ? $0.avg : nil }))
                    Stat(label: "Variación", value: Fmt.ms(tester.ping.flatMap { $0.received > 1 ? $0.jitter : nil }))
                }
                ActionButton(title: tester.stage == .done ? "Repetir" : "Medir velocidad", symbol: "play.fill", running: tester.isRunning) {
                    if tester.isRunning { tester.stop() } else { tester.start() }
                }
            }
            if let e = tester.error { Notice(text: e, symbol: "exclamationmark.triangle", color: Theme.warn) }
            Text(tester.megabytes > 0 ? "Esta prueba ha transferido \(Int(tester.megabytes)) MB." : "La prueba transfiere muchos datos: en una conexión rápida puede pasar de 1 GB. Mejor con wifi. Mide contra los servidores de Cloudflare.")
                .font(.footnote).foregroundStyle(Theme.secondary)
        }
        .onDisappear { tester.stop() }
    }

    private var big: String {
        switch tester.stage {
        case .download, .upload: return Fmt.mbps(tester.current)
        case .done: return Fmt.mbps(tester.download)
        default: return "—"
        }
    }
    private var label: String {
        switch tester.stage {
        case .idle: return "Mbps"
        case .latency: return "Midiendo latencia…"
        case .download: return "Mbps de descarga"
        case .upload: return "Mbps de subida"
        case .done: return "Mbps de descarga"
        }
    }
}

/// Recorre la conexión por tramos y señala el primero que falla.
struct DiagnosisTool: View {
    struct Step: Identifiable {
        enum State { case waiting, running, ok, warn, bad }
        let id: Int
        let title: String
        var state = State.waiting
        var detail = ""
    }

    @State private var steps: [Step] = []
    @State private var verdict: (text: String, color: Color)?
    @State private var task: Task<Void, Never>?
    @EnvironmentObject private var network: NetworkStatus

    private static let titles = ["Wi-Fi", "Router", "Internet", "DNS", "Páginas web"]

    var body: some View {
        Screen(title: "Diagnóstico") {
            Card {
                Text("Comprueba cada tramo, desde tu iPhone hasta internet, y te dice cuál falla.").font(.subheadline).foregroundStyle(Theme.secondary)
                ActionButton(title: "Diagnosticar", symbol: "stethoscope", running: task != nil) { if task == nil { start() } else { stop() } }
            }
            if !steps.isEmpty {
                Card {
                    ForEach(steps) { s in
                        HStack(alignment: .top, spacing: 12) {
                            icon(s.state).frame(width: 26, height: 26)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(s.title).font(.subheadline.weight(.medium))
                                if !s.detail.isEmpty { Text(s.detail).font(.footnote).foregroundStyle(Theme.secondary) }
                            }
                            Spacer()
                        }
                    }
                }
            }
            if let verdict { Notice(text: verdict.text, symbol: verdict.color == Theme.good ? "checkmark.circle" : "exclamationmark.triangle", color: verdict.color) }
        }
        .onDisappear(perform: stop)
    }

    @ViewBuilder private func icon(_ s: Step.State) -> some View {
        switch s {
        case .waiting: Image(systemName: "circle").foregroundStyle(Theme.line)
        case .running: ProgressView()
        case .ok: Image(systemName: "checkmark.circle.fill").foregroundStyle(Theme.good)
        case .warn: Image(systemName: "exclamationmark.circle.fill").foregroundStyle(Theme.warn)
        case .bad: Image(systemName: "xmark.circle.fill").foregroundStyle(Theme.bad)
        }
    }

    private func stop() { task?.cancel(); task = nil }
    private func set(_ i: Int, _ s: Step.State, _ d: String = "") { guard !Task.isCancelled else { return }; steps[i].state = s; steps[i].detail = d }

    private func pings(_ ip: IPv4) async -> PingStats {
        PingStats(await offload { token in (0..<6).map { i in token.isCancelled ? PingReply(seq: i, ms: nil, ttl: nil) : ICMP.once(ip, seq: i, timeoutMs: 900) } })
    }

    private func start() {
        network.refresh()
        verdict = nil
        steps = DiagnosisTool.titles.enumerated().map { Step(id: $0.offset, title: $0.element) }
        task = Task {
            var advice: [String] = []
            set(0, .running)
            if let ip = network.ip { set(0, .ok, "Conectado con la IP \(ip)") }
            else { set(0, .warn, "Sin Wi-Fi: usando \(network.connection.lowercased())") }

            if network.ip != nil, let g = network.gateway {
                set(1, .running)
                let s = await pings(g)
                if s.received == 0 { set(1, .warn, "El router no contesta al ping. Algunos lo tienen desactivado.") }
                else if s.loss > 0 || s.avg > 40 {
                    set(1, .warn, "Media \(Fmt.ms(s.avg)), pérdida \(Fmt.percent(s.loss))")
                    advice.append("La señal wifi es floja o hay interferencias: acércate al router o usa la banda de 5 GHz.")
                } else { set(1, .ok, "Media \(Fmt.ms(s.avg)), sin pérdidas") }
            } else { set(1, .warn, "No se aplica sin Wi-Fi") }

            set(2, .running)
            var s = await pings(IPv4("1.1.1.1")!)
            if s.received == 0 { s = await pings(IPv4("8.8.8.8")!) }
            let internet = s.received > 0
            if !internet { set(2, .bad, "Ni Cloudflare ni Google responden al ping") }
            else if s.loss > 0 || s.avg > 100 {
                set(2, .warn, "Media \(Fmt.ms(s.avg)), pérdida \(Fmt.percent(s.loss))")
                if advice.isEmpty { advice.append("La conexión de tu operadora va lenta o pierde datos. Si sigue así, reinicia el router y avisa a la compañía.") }
            } else { set(2, .ok, "Media \(Fmt.ms(s.avg))") }

            set(3, .running)
            let began = Date()
            let resolved = await offload { _ in !Resolver.ipv4("www.apple.com").isEmpty }
            if resolved { set(3, .ok, "Resuelve nombres en \(Fmt.ms(Date().timeIntervalSince(began) * 1000))") } else { set(3, .bad, "No se pueden resolver nombres de dominio") }

            set(4, .running)
            let web = await WebProbe.run(URL(string: "https://www.apple.com/library/test/success.html")!, timeout: 8)
            if web.error == nil, web.status == 200 { set(4, .ok, "Carga en \(Fmt.ms(web.ms))") } else { set(4, .bad, web.error ?? "Error HTTP \(web.status)") }

            guard !Task.isCancelled else { return }
            let webOK = steps[4].state == .ok
            if webOK, advice.isEmpty { verdict = ("Tu conexión funciona bien.", Theme.good) }
            else if webOK { verdict = (advice.joined(separator: " "), Theme.warn) }
            else if internet, !resolved { verdict = ("Hay internet, pero falla el DNS. Prueba a poner 1.1.1.1 como DNS en Ajustes → Wi-Fi → tu red → Configurar DNS.", Theme.bad) }
            else if internet { verdict = ("Hay internet, pero las webs no cargan. Revisa si tienes una VPN, un filtro o un portal de acceso.", Theme.bad) }
            else if network.ip != nil { verdict = ("Tu iPhone llega a la wifi, pero no a internet. El fallo está en el router o en la operadora: reinicia el router y, si sigue igual, llama a la compañía.", Theme.bad) }
            else { verdict = ("No hay conexión. Comprueba que la Wi-Fi o los datos móviles están activados.", Theme.bad) }
            task = nil
        }
    }
}

struct ConnectionTool: View {
    @EnvironmentObject private var network: NetworkStatus
    @EnvironmentObject private var store: AppStore
    @State private var publicIP: String?
    @State private var isp: String?
    @State private var node: String?
    @State private var failed = false

    var body: some View {
        Screen(title: "Mi conexión") {
            Card("En internet") {
                Row(label: "IP pública", value: publicIP ?? (failed ? "No disponible" : "Consultando…"), mono: true)
                if let isp { Row(label: "Operador", value: isp) }
                if let node { Row(label: "Nodo de Cloudflare más cercano", value: node) }
                if let publicIP { CopyButton(text: publicIP).font(.subheadline) }
            }
            Card("En tu red") {
                Row(label: "Conexión", value: network.connection)
                Row(label: "IP", value: network.ip?.description ?? "—", mono: true)
                Row(label: "Máscara", value: network.subnet?.mask.description ?? "—", mono: true)
                Row(label: "Red", value: network.subnet?.description ?? "—", mono: true)
                Row(label: "Router", value: network.gateway?.description ?? "—", mono: true)
                Row(label: "Direcciones posibles", value: network.subnet.map { "\($0.usableCount)" } ?? "—")
                Row(label: "VPN", value: network.vpn ? "Activa" : "No")
            }
            Card("Interfaces") {
                ForEach(network.interfaces) { i in Row(label: i.name, value: i.address, mono: true) }
            }
        }
        .task { await load() }
        .refreshable { await load() }
    }

    private func load() async {
        network.refresh()
        failed = false
        let r = await WebProbe.run(URL(string: "https://1.1.1.1/cdn-cgi/trace")!, timeout: 8)
        var values: [String: String] = [:]
        for line in r.body.split(separator: "\n") {
            if let eq = line.firstIndex(of: "=") { values[String(line[..<eq])] = String(line[line.index(after: eq)...]) }
        }
        guard let ip = values["ip"] else { failed = publicIP == nil; return }
        publicIP = ip
        node = values["colo"]
        guard let v4 = IPv4(ip) else { return }
        let server = store.dnsServer
        isp = await offload { _ in DNSClient.asn(v4, server: server).map { "\($0.name) (\($0.asn))" } }
    }
}
