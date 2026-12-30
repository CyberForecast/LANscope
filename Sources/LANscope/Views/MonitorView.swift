import SwiftUI
import LANscopeCore

struct MonitorView: View {
    @EnvironmentObject private var store: AppStore
    @EnvironmentObject private var monitor: MonitorController
    @State private var adding = false
    @State private var run: Task<Void, Never>?

    var body: some View {
        NavigationStack {
            Screen(title: "Monitor", large: true) {
                if store.data.targets.isEmpty {
                    EmptyState(symbol: "waveform.path.ecg", title: "Nada que vigilar todavía", text: "Añade webs, IP, equipos o servicios y comprueba todos a la vez con un botón.")
                    ActionButton(title: "Añadir el primero", symbol: "plus") { adding = true }
                    Card("Sugerencias") {
                        ForEach(MonitorView.suggestions) { t in
                            Button { store.data.targets.append(t) } label: {
                                HStack { Label(t.name, systemImage: t.kind.symbol); Spacer(); Image(systemName: "plus.circle.fill") }.font(.subheadline).frame(minHeight: 36)
                            }
                        }
                    }
                } else {
                    overview
                    LazyVStack(spacing: 8) {
                        ForEach(store.data.targets) { t in
                            NavigationLink { MonitorDetailView(id: t.id) } label: { TargetRow(target: t, checking: monitor.checking.contains(t.id)) }.buttonStyle(.plain)
                        }
                    }
                }
            }
            .toolbar { ToolbarItem(placement: .topBarTrailing) { Button { adding = true } label: { Image(systemName: "plus") }.accessibilityLabel("Añadir") } }
            .sheet(isPresented: $adding) { TargetEditor(target: nil) }
        }
        .sensoryFeedback(.success, trigger: monitor.finished)
    }

    static let suggestions = [
        MonitorTarget(name: "Internet (Cloudflare)", kind: .ping, address: "1.1.1.1"),
        MonitorTarget(name: "Google", kind: .web, address: "https://www.google.com"),
        MonitorTarget(name: "Resolución DNS", kind: .dns, address: "apple.com"),
    ]

    private var overview: some View {
        let active = store.data.targets.filter(\.enabled)
        let down = active.filter { $0.last?.status == .down }.count
        let slow = active.filter { $0.last?.status == .slow }.count
        let pending = active.filter { $0.last == nil }.count
        return Card {
            Text(headline(active: active.count, down: down, slow: slow, pending: pending))
                .font(.title3.weight(.semibold))
                .foregroundStyle(down > 0 ? Theme.bad : slow > 0 ? Theme.warn : pending > 0 ? .primary : Theme.good)
            HStack {
                Stat(label: "Funcionan", value: "\(active.filter { $0.last?.status == .up }.count)", color: Theme.good)
                Stat(label: "Lentos", value: "\(slow)", color: slow > 0 ? Theme.warn : .primary)
                Stat(label: "Caídos", value: "\(down)", color: down > 0 ? Theme.bad : .primary)
            }
            ActionButton(title: "Comprobar todo", symbol: "arrow.clockwise", running: monitor.isChecking, disabled: active.isEmpty) {
                if monitor.isChecking { run?.cancel() } else { run = Task { await monitor.checkAll(store) } }
            }
            HStack {
            Text("Repetir").font(.subheadline).foregroundStyle(Theme.secondary)
            Spacer()
            Picker("Repetir con la app abierta", selection: Binding(
                get: { store.data.settings.autoMonitorSeconds },
                set: { store.data.settings.autoMonitorSeconds = $0; monitor.setAuto(store, active: true) }
            )) {
                Text("Solo al pulsar").tag(0)
                Text("Cada 30 segundos").tag(30)
                Text("Cada minuto").tag(60)
                Text("Cada 5 minutos").tag(300)
            }
            }
        }
    }

    private func headline(active: Int, down: Int, slow: Int, pending: Int) -> String {
        if active == 0 { return "Todo en pausa" }
        if down > 0 { return down == 1 ? "Hay 1 caído" : "Hay \(down) caídos" }
        if pending == active { return "Listo para comprobar" }
        if slow > 0 { return "Todo responde, con lentitud en \(slow)" }
        return "Todo funciona"
    }
}

struct TargetRow: View {
    let target: MonitorTarget
    let checking: Bool

    var body: some View {
        VStack(spacing: 10) {
            HStack(spacing: 12) {
                Image(systemName: target.kind.symbol).font(.system(size: 18)).foregroundStyle(Theme.bright)
                    .frame(width: 44, height: 44)
                    .background(Theme.raised, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                VStack(alignment: .leading, spacing: 2) {
                    Text(target.name).font(.body.weight(.medium)).lineLimit(1)
                    Text(target.last?.detail ?? target.address).font(.footnote).foregroundStyle(Theme.secondary).lineLimit(1)
                }
                Spacer(minLength: 4)
                if checking { ProgressView() } else if !target.enabled { Tag("En pausa", color: Theme.secondary) } else {
                    VStack(alignment: .trailing, spacing: 2) {
                        Text(TargetRow.label(target.last?.status)).font(.subheadline.weight(.semibold)).foregroundStyle(Theme.status(target.last?.status))
                        if let ms = target.last?.ms { Text(Fmt.ms(ms)).font(.footnote).monospacedDigit().foregroundStyle(Theme.secondary) }
                    }
                }
            }
            if target.checks.count > 1 { HistoryBars(colors: target.checks.suffix(30).map { Theme.status($0.status) }) }
        }
        .padding(12)
        .background(Theme.card, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
        .opacity(target.enabled ? 1 : 0.6)
        .contentShape(Rectangle())
        .accessibilityElement(children: .combine)
    }

    static func label(_ s: MonitorCheck.Status?) -> String {
        switch s {
        case .up?: return "Funciona"
        case .slow?: return "Lento"
        case .down?: return "Caído"
        case nil: return "Sin datos"
        }
    }
}

struct MonitorDetailView: View {
    let id: UUID
    @EnvironmentObject private var store: AppStore
    @EnvironmentObject private var monitor: MonitorController
    @Environment(\.dismiss) private var dismiss
    @Environment(\.openURL) private var openURL
    @State private var editing = false
    @State private var confirmDelete = false

    var body: some View {
        if let t = store.data.targets.first(where: { $0.id == id }) {
            Screen(title: t.name) {
                Card {
                    Text(TargetRow.label(t.last?.status)).font(.title2.weight(.semibold)).foregroundStyle(Theme.status(t.last?.status))
                    if let l = t.last { Text("\(l.detail) · \(Fmt.ago(l.date))").font(.subheadline).foregroundStyle(Theme.secondary) }
                    HStack {
                        Stat(label: "Respuesta", value: Fmt.ms(t.last?.ms))
                        Stat(label: "Media", value: Fmt.ms(t.averageMs))
                        Stat(label: "Disponible", value: t.uptime.map(Fmt.percent) ?? "—")
                    }
                    if t.checks.count > 1 { Sparkline(values: t.checks.suffix(60).map { $0.status == .down ? nil : $0.ms }).frame(height: 60) }
                    ActionButton(title: "Comprobar", symbol: "arrow.clockwise", disabled: monitor.checking.contains(id)) { Task { await monitor.check(id, store) } }
                }
                Card("Datos") {
                    Row(label: "Tipo", value: t.kind.label)
                    Row(label: "Dirección", value: t.address)
                    if t.kind == .tcp { Row(label: "Puerto", value: "\(t.port) (\(PortCatalog.name(t.port)))") }
                    if let e = t.certExpiry {
                        let days = Int(floor(e.timeIntervalSinceNow / 86400))
                        Row(label: "Certificado", value: days < 0 ? "Caducado" : "Caduca en \(days) días", color: days < 0 ? Theme.bad : days < 15 ? Theme.warn : .primary)
                    }
                    if t.kind == .web, let u = t.url { Button { openURL(u) } label: { Label("Abrir la web", systemImage: "safari").font(.subheadline) } }
                    Toggle("Activo", isOn: Binding(get: { t.enabled }, set: { v in edit { $0.enabled = v } })).font(.subheadline)
                }
                if !t.checks.isEmpty {
                    Card("Últimas comprobaciones") {
                        ForEach(Array(t.checks.suffix(25).reversed().enumerated()), id: \.offset) { _, c in
                            HStack(alignment: .firstTextBaseline) {
                                Circle().fill(Theme.status(c.status)).frame(width: 8, height: 8)
                                VStack(alignment: .leading, spacing: 1) {
                                    Text(c.detail).font(.subheadline)
                                    Text(Fmt.date(c.date)).font(.caption).foregroundStyle(Theme.secondary)
                                }
                                Spacer()
                                Text(Fmt.ms(c.ms)).font(.footnote).monospacedDigit().foregroundStyle(Theme.secondary)
                            }
                        }
                    }
                }
            }
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Menu {
                        Button { editing = true } label: { Label("Editar", systemImage: "pencil") }
                        Button { edit { $0.checks = [] } } label: { Label("Borrar mediciones", systemImage: "eraser") }
                        Button(role: .destructive) { confirmDelete = true } label: { Label("Eliminar", systemImage: "trash") }
                    } label: { Image(systemName: "ellipsis") }
                    .accessibilityLabel("Más opciones")
                }
            }
            .sheet(isPresented: $editing) { TargetEditor(target: t) }
            .confirmationDialog("¿Dejar de vigilar \(t.name)?", isPresented: $confirmDelete, titleVisibility: .visible) {
                Button("Eliminar", role: .destructive) { dismiss(); store.data.targets.removeAll { $0.id == id } }
            }
        } else {
            Screen(title: "Monitor") { EmptyState(symbol: "trash", title: "Eliminado", text: "") }
        }
    }

    private func edit(_ change: (inout MonitorTarget) -> Void) {
        guard let i = store.data.targets.firstIndex(where: { $0.id == id }) else { return }
        change(&store.data.targets[i])
    }
}

struct TargetEditor: View {
    let target: MonitorTarget?
    @EnvironmentObject private var store: AppStore
    @EnvironmentObject private var monitor: MonitorController
    @Environment(\.dismiss) private var dismiss
    @State private var draft: MonitorTarget
    @State private var port: String

    init(target: MonitorTarget?) {
        self.target = target
        let t = target ?? MonitorTarget(name: "", kind: .web, address: "")
        _draft = State(initialValue: t)
        _port = State(initialValue: String(t.port))
    }

    private var address: String { draft.address.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var valid: Bool {
        guard !address.isEmpty else { return false }
        switch draft.kind {
        case .web: return draft.url?.host != nil
        case .tcp: return (UInt16(port) ?? 0) > 0
        default: return true
        }
    }

    var body: some View {
        NavigationStack {
            Form { Group {
                Section {
                    Picker("Tipo", selection: $draft.kind) { ForEach(TargetKind.allCases) { Label($0.label, systemImage: $0.symbol).tag($0) } }
                } footer: { Text(help) }
                Section("Dirección") {
                    TextField(placeholder, text: $draft.address)
                        .keyboardType(.URL).textInputAutocapitalization(.never).autocorrectionDisabled()
                    if draft.kind == .tcp { TextField("Puerto", text: $port).keyboardType(.numberPad) }
                }
                Section("Nombre") { TextField(Resolver.hostOnly(address).isEmpty ? "Opcional" : Resolver.hostOnly(address), text: $draft.name) }
                Section {
                    Stepper("Lento a partir de \(Int(draft.slowMs)) ms", value: $draft.slowMs, in: 100...10000, step: 100)
                    if draft.kind == .web {
                        TextField("Texto que debe aparecer (opcional)", text: $draft.expectedText)
                        Toggle("Aceptar certificado propio", isOn: $draft.allowInsecure)
                    }
                } header: { Text("Opciones") } footer: {
                    if draft.kind == .web { Text("«Aceptar certificado propio» sirve para routers y NAS de casa. No lo actives en webs de internet.") }
                }
            }.listRowBackground(Theme.card) }
            .formStyle()
            .navigationTitle(target == nil ? "Añadir" : "Editar")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancelar") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) { Button("Guardar") { save() }.disabled(!valid) }
            }
        }
        .preferredColorScheme(.dark)
    }

    // Como String y no como literal: SwiftUI convertiría la dirección en un enlace.
    private var placeholder: String { draft.kind == .web ? "https://ejemplo.com" : "192.168.1.10 o ejemplo.com" }

    private var help: String {
        switch draft.kind {
        case .web: return "Abre la página y comprueba que responde bien. También vigila la caducidad del certificado."
        case .ping: return "Envía un ping. Vale para cualquier equipo, dentro o fuera de casa."
        case .tcp: return "Comprueba que un puerto acepta conexiones: SSH, base de datos, servidor de juegos…"
        case .dns: return "Comprueba que el dominio se resuelve a una IP."
        }
    }

    private func save() {
        var t = draft
        t.address = address
        t.port = UInt16(port) ?? t.port
        t.name = t.name.trimmingCharacters(in: .whitespaces)
        if t.name.isEmpty { t.name = Resolver.hostOnly(address) }
        if let i = store.data.targets.firstIndex(where: { $0.id == t.id }) {
            // Con otra dirección, las mediciones antiguas ya no significan nada.
            if store.data.targets[i].address != t.address || store.data.targets[i].kind != t.kind || store.data.targets[i].port != t.port { t.checks = []; t.certExpiry = nil }
            store.data.targets[i] = t
        } else { store.data.targets.append(t) }
        dismiss()
        Task { await monitor.check(t.id, store) }
    }
}
