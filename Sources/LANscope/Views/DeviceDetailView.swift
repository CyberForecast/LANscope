import SwiftUI
import LANscopeCore

struct DeviceDetailView: View {
    let id: UUID
    @EnvironmentObject private var store: AppStore
    @EnvironmentObject private var network: NetworkStatus
    @Environment(\.dismiss) private var dismiss
    @Environment(\.openURL) private var openURL
    @State private var editing = false
    @State private var confirmDelete = false
    @State private var live: [PingReply] = []
    @State private var pinging: Task<Void, Never>?
    @State private var wakeMessage: String?

    var body: some View {
        Group {
            if let d = store.device(id) { content(d) } else { Screen(title: "Equipo") { EmptyState(symbol: "trash", title: "Equipo eliminado", text: "") } }
        }
        .onDisappear { pinging?.cancel(); pinging = nil }
    }

    private func content(_ d: KnownDevice) -> some View {
        Screen(title: d.title) {
            header(d)
            if !d.trusted {
                Card {
                    Text("Equipo nuevo en tu red").font(.headline)
                    Text("Si sabes de quién es, márcalo como conocido. Si no, cambia la contraseña de la wifi para expulsarlo.").font(.subheadline).foregroundStyle(Theme.secondary)
                    Button("Lo conozco") { store.update(id) { $0.trusted = true } }.buttonStyle(.borderedProminent)
                }
            }
            pingCard(d)
            info(d)
            services(d)
            if !d.bonjour.isEmpty { bonjour(d) }
            history(d)
            if !d.notes.isEmpty { Card("Notas") { Text(d.notes).font(.subheadline).textSelection(.enabled) } }
        }
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Menu {
                    Button { editing = true } label: { Label("Editar", systemImage: "pencil") }
                    Button { store.update(id) { $0.favorite.toggle() } } label: { Label(d.favorite ? "Quitar de favoritos" : "Añadir a favoritos", systemImage: "star") }
                    Button { addMonitor(d) } label: { Label("Vigilar en Monitor", systemImage: "waveform.path.ecg") }
                    Button(role: .destructive) { confirmDelete = true } label: { Label("Eliminar del historial", systemImage: "trash") }
                } label: { Image(systemName: "ellipsis") }
                .accessibilityLabel("Más opciones")
            }
        }
        .sheet(isPresented: $editing) { DeviceEditor(device: d) }
        .confirmationDialog("¿Eliminar este equipo del historial?", isPresented: $confirmDelete, titleVisibility: .visible) {
            Button("Eliminar", role: .destructive) { dismiss(); store.delete(id) }
        }
    }

    private func header(_ d: KnownDevice) -> some View {
        Card {
            HStack(spacing: 14) {
                Image(systemName: d.kind.symbol).font(.system(size: 28)).foregroundStyle(Theme.bright)
                    .frame(width: 64, height: 64)
                    .background(Theme.raised, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
                VStack(alignment: .leading, spacing: 4) {
                    Text(d.title).font(.title3.weight(.semibold))
                    Text(d.kind.label).font(.subheadline).foregroundStyle(Theme.secondary)
                    Text(d.online ? "Conectado" : "Visto \(Fmt.ago(d.lastSeen))").font(.subheadline).foregroundStyle(d.online ? Theme.good : Theme.secondary)
                }
            }
        }
    }

    private func pingCard(_ d: KnownDevice) -> some View {
        Card("Latencia") {
            let stats = PingStats(live)
            if live.isEmpty {
                if d.latencies.count > 1 { Sparkline(values: d.latencies).frame(height: 44) }
                Text(d.latency.map { "En el último escaneo: \(Fmt.ms($0))" } ?? "Sin mediciones").font(.subheadline).foregroundStyle(Theme.secondary)
            } else {
                Sparkline(values: live.suffix(60).map(\.ms)).frame(height: 54)
                HStack {
                    Stat(label: "Ahora", value: Fmt.ms(live.last?.ms), color: Theme.latency(live.last?.ms))
                    Stat(label: "Media", value: Fmt.ms(stats.received > 0 ? stats.avg : nil))
                    Stat(label: "Pérdida", value: Fmt.percent(stats.loss), color: stats.loss > 0 ? Theme.warn : .primary)
                }
            }
            HStack(spacing: 10) {
                Button(pinging == nil ? "Medir en directo" : "Detener") { togglePing(d.ip) }.buttonStyle(.bordered)
                if d.mac != nil, !d.isSelf {
                    Button("Encender (WoL)") { wake(d) }.buttonStyle(.bordered)
                }
            }
            if let wakeMessage { Text(wakeMessage).font(.footnote).foregroundStyle(Theme.secondary) }
        }
    }

    private func info(_ d: KnownDevice) -> some View {
        Card("Información") {
            Row(label: "IP", value: d.ip.description, mono: true)
            if let mac = d.mac {
                Row(label: "MAC", value: mac, mono: true)
                Row(label: "Origen de la MAC", value: d.macSource == "manual" ? "Escrita a mano" : d.macSource ?? "—")
                if MAC.isRandomized(mac) { Text("Es una MAC aleatoria: el equipo la inventa para esta wifi, así que no revela el fabricante.").font(.footnote).foregroundStyle(Theme.secondary) }
            } else {
                Row(label: "MAC", value: "No disponible")
                Text("iOS no deja leer la MAC de otros equipos y este no la anuncia. Puedes copiarla del router y escribirla en Editar.").font(.footnote).foregroundStyle(Theme.secondary)
            }
            if let v = d.vendor { Row(label: "Fabricante", value: v) }
            if let v = d.model { Row(label: "Modelo", value: v) }
            if let v = d.hostname { Row(label: "Nombre de red", value: v) }
            ForEach(d.facts.sorted { $0.key < $1.key }, id: \.key) { Row(label: $0.key, value: $0.value) }
            if !d.previousIPs.isEmpty { Row(label: "IP anteriores", value: d.previousIPs.map(\.description).joined(separator: "\n"), mono: true) }
            CopyButton(text: summary(d)).font(.subheadline)
        }
    }

    private func services(_ d: KnownDevice) -> some View {
        Card("Servicios accesibles") {
            if d.services.isEmpty {
                Text("No se han encontrado puertos abiertos entre los más habituales.").font(.subheadline).foregroundStyle(Theme.secondary)
            }
            ForEach(d.services) { s in
                HStack(alignment: .firstTextBaseline) {
                    Text("\(String(s.port))").font(.system(.subheadline, design: .monospaced)).foregroundStyle(Theme.bright).frame(width: 58, alignment: .leading)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(s.name).font(.subheadline)
                        if let b = s.banner { Text(b).font(.caption).foregroundStyle(Theme.secondary).lineLimit(2) }
                    }
                    Spacer()
                    if let url = PortCatalog.webURL(host: d.ip.description, port: s.port) {
                        Button("Abrir") { openURL(url) }.buttonStyle(.bordered).controlSize(.small)
                    }
                }
            }
            let risks = RiskAdvisor.findings(ports: d.ports).filter { $0.level > .info }
            ForEach(risks) { RiskRow(risk: $0) }
            NavigationLink { PortScanTool(host: d.ip.description) } label: { Label("Buscar más puertos", systemImage: "door.left.hand.open").font(.subheadline) }
            NavigationLink { TracerouteTool(host: d.ip.description) } label: { Label("Ver la ruta hasta él", systemImage: "point.topleft.down.curvedto.point.bottomright.up").font(.subheadline) }
        }
    }

    private func bonjour(_ d: KnownDevice) -> some View {
        Card("Servicios que anuncia") {
            ForEach(d.bonjour) { s in
                DisclosureGroup {
                    ForEach(s.txt.sorted { $0.key < $1.key }, id: \.key) { Row(label: $0.key, value: $0.value, mono: true) }
                    Row(label: "Tipo", value: s.type, mono: true)
                } label: {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(Identifier.serviceName(s.type)).font(.subheadline)
                        Text(s.name).font(.caption).foregroundStyle(Theme.secondary).lineLimit(1)
                    }
                }
            }
        }
    }

    private func history(_ d: KnownDevice) -> some View {
        Card("Historial") {
            if d.presence.count > 1 {
                HistoryBars(colors: d.presence.map { $0 ? Theme.good : Theme.line })
                Text("Presencia en los últimos escaneos").font(.caption).foregroundStyle(Theme.secondary)
            }
            Row(label: "Primera vez", value: Fmt.date(d.firstSeen))
            Row(label: "Última vez", value: Fmt.date(d.lastSeen))
            ForEach(store.data.events.filter { $0.deviceID == id }.suffix(8).reversed()) { EventRow(event: $0) }
        }
    }

    private func togglePing(_ ip: IPv4) {
        if let p = pinging { p.cancel(); pinging = nil; return }
        live = []
        pinging = Task {
            var seq = 0
            while !Task.isCancelled {
                let n = seq
                let r = await offload { _ in ICMP.once(ip, seq: n, timeoutMs: 1000) }
                guard !Task.isCancelled else { return }
                live.append(r)
                if live.count > 300 { live.removeFirst() }
                seq += 1
                try? await Task.sleep(nanoseconds: 700_000_000)
            }
        }
    }

    private func wake(_ d: KnownDevice) {
        guard let mac = d.mac else { return }
        let broadcast = network.subnet?.broadcast, ip = d.ip
        Task {
            let r = await offload { _ in UDP.wake(mac, broadcast: broadcast, lastIP: ip) }
            wakeMessage = WakeTool.explain(r)
        }
    }

    private func addMonitor(_ d: KnownDevice) {
        store.data.targets.append(MonitorTarget(name: d.title, kind: .ping, address: d.ip.description))
    }

    private func summary(_ d: KnownDevice) -> String {
        var lines = [d.title, "IP: \(d.ip)"]
        if let m = d.mac { lines.append("MAC: \(m)") }
        if let v = d.vendor { lines.append("Fabricante: \(v)") }
        if let v = d.model { lines.append("Modelo: \(v)") }
        if !d.services.isEmpty { lines.append("Puertos: " + d.services.map { "\($0.port) (\($0.name))" }.joined(separator: ", ")) }
        return lines.joined(separator: "\n")
    }
}

struct RiskRow: View {
    let risk: RiskFinding
    var body: some View {
        Notice(text: "\(risk.title) (puerto \(risk.port)). \(risk.advice)",
               symbol: risk.level == .high ? "exclamationmark.octagon" : risk.level == .medium ? "exclamationmark.triangle" : "info.circle",
               color: risk.level == .high ? Theme.bad : risk.level == .medium ? Theme.warn : Theme.bright)
    }
}

struct DeviceEditor: View {
    let device: KnownDevice
    @EnvironmentObject private var store: AppStore
    @Environment(\.dismiss) private var dismiss
    @State private var name: String
    @State private var kind: DeviceKind?
    @State private var mac: String
    @State private var notes: String

    init(device: KnownDevice) {
        self.device = device
        _name = State(initialValue: device.customName ?? "")
        _kind = State(initialValue: device.customKind)
        _mac = State(initialValue: device.mac ?? "")
        _notes = State(initialValue: device.notes)
    }

    private var macValid: Bool { mac.trimmingCharacters(in: .whitespaces).isEmpty || MAC.normalize(mac) != nil }

    var body: some View {
        NavigationStack {
            Form { Group {
                Section("Nombre") { TextField(device.autoName ?? device.ip.description, text: $name) }
                Section("Tipo") {
                    Picker("Tipo", selection: $kind) {
                        Text("Automático (\(device.autoKind.label))").tag(DeviceKind?.none)
                        ForEach(DeviceKind.allCases) { Label($0.label, systemImage: $0.symbol).tag(Optional($0)) }
                    }
                }
                Section {
                    TextField("AA:BB:CC:DD:EE:FF", text: $mac).textInputAutocapitalization(.characters).autocorrectionDisabled()
                } header: { Text("MAC") } footer: {
                    Text(macValid ? "Suele aparecer en la lista de equipos de la web del router." : "No parece una MAC válida. Ejemplo: A4:83:E7:12:34:56")
                        .foregroundStyle(macValid ? Theme.secondary : Theme.bad)
                }
                Section("Notas") { TextField("Dónde está, de quién es…", text: $notes, axis: .vertical).lineLimit(3...8) }
            }.listRowBackground(Theme.card) }
            .formStyle()
            .navigationTitle("Editar equipo")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancelar") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) { Button("Guardar") { save() }.disabled(!macValid) }
            }
        }
        .preferredColorScheme(.dark)
    }

    private func save() {
        let vendors = store.vendors
        store.update(device.id) { d in
            d.customName = name.trimmingCharacters(in: .whitespaces).isEmpty ? nil : name.trimmingCharacters(in: .whitespaces)
            d.customKind = kind
            d.notes = notes
            let new = MAC.normalize(mac)
            if new != d.mac {
                d.mac = new
                d.macSource = new == nil ? nil : "manual"
                if let new { d.vendor = vendors.vendor(new) ?? d.vendor }
            }
        }
        dismiss()
    }
}
