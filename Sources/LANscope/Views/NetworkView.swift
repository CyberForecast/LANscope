import SwiftUI
import LANscopeCore

struct NetworkView: View {
    @EnvironmentObject private var store: AppStore
    @EnvironmentObject private var network: NetworkStatus
    @EnvironmentObject private var scanner: ScanController
    @State private var search = ""
    @State private var sort = Sort.ip
    @State private var filter = Filter.all

    enum Sort: String, CaseIterable { case ip = "Dirección IP", name = "Nombre", latency = "Latencia", kind = "Tipo", recent = "Más recientes" }
    enum Filter: String, CaseIterable { case all = "Todos", online = "Conectados", new = "Por revisar", favorite = "Favoritos" }

    private var shown: [KnownDevice] {
        let q = search.trimmingCharacters(in: .whitespaces).lowercased()
        return store.devices.filter { d in
            switch filter {
            case .all: break
            case .online: if !d.online { return false }
            case .new: if d.trusted { return false }
            case .favorite: if !d.favorite { return false }
            }
            guard !q.isEmpty else { return true }
            let fields: [String] = [d.title, d.ip.description, d.mac ?? "", d.vendor ?? "", d.kind.label, d.hostname ?? ""]
            return fields.contains { $0.lowercased().contains(q) }
        }
        .sorted { a, b in
            if a.online != b.online { return a.online }
            switch sort {
            case .ip: return a.ip < b.ip
            case .name: return a.title.localizedCaseInsensitiveCompare(b.title) == .orderedAscending
            case .latency: return (a.latency ?? .infinity) < (b.latency ?? .infinity)
            case .kind: return a.kind.label == b.kind.label ? a.ip < b.ip : a.kind.label < b.kind.label
            case .recent: return a.firstSeen > b.firstSeen
            }
        }
    }

    var body: some View {
        NavigationStack {
            Screen(title: "LANscope", large: true) {
                summary
                if let w = store.loadWarning { Notice(text: w, symbol: "exclamationmark.triangle", color: Theme.warn) }
                if network.vpn { Notice(text: "Tienes una VPN activa. Puede impedir que se vean los equipos de tu red.", symbol: "lock.shield", color: Theme.warn) }
                if let m = scanner.message { Notice(text: m) }
                if scanner.isScanning { scanning } else { list }
            }
            .searchable(text: $search, prompt: "Nombre, IP, MAC o fabricante")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Menu {
                        Picker("Mostrar", selection: $filter) { ForEach(Filter.allCases, id: \.self) { Text($0.rawValue) } }
                        Picker("Ordenar por", selection: $sort) { ForEach(Sort.allCases, id: \.self) { Text($0.rawValue) } }
                        if store.data.networks.count > 1 {
                            Picker("Red", selection: Binding(get: { store.currentNetworkID }, set: { store.selectNetwork($0) })) {
                                ForEach(store.data.networks) { Text($0.name).tag(Optional($0.id)) }
                            }
                        }
                    } label: { Image(systemName: "line.3.horizontal.decrease") }
                    .accessibilityLabel("Filtrar y ordenar")
                }
            }
        }
        .sensoryFeedback(.success, trigger: scanner.finished)
    }

    private var summary: some View {
        Card {
            HStack(spacing: 14) {
                ZStack {
                    RadarView(active: scanner.isScanning)
                    Image(systemName: network.isWiFi ? "wifi" : "wifi.slash").font(.title3.weight(.semibold)).foregroundStyle(Theme.bright)
                }
                .frame(width: 76, height: 76)
                VStack(alignment: .leading, spacing: 4) {
                    Text(store.currentNetwork?.name ?? network.connection).font(.title3.weight(.semibold)).lineLimit(2)
                    if let ip = network.ip {
                        Text("Este iPhone: \(ip.description)").font(.subheadline).foregroundStyle(Theme.secondary)
                        Text("Router: \(network.gateway?.description ?? "—")").font(.subheadline).foregroundStyle(Theme.secondary)
                    } else {
                        Text(network.connection).font(.subheadline).foregroundStyle(Theme.secondary)
                    }
                }
            }
            HStack {
                Stat(label: "Conectados", value: "\(store.devices.filter(\.online).count)", color: Theme.good)
                Stat(label: "Conocidos", value: "\(store.devices.count)")
                Stat(label: "Por revisar", value: "\(store.devices.filter { !$0.trusted }.count)", color: store.devices.contains { !$0.trusted } ? Theme.warn : .primary)
            }
            ActionButton(title: "Escanear la red", symbol: "dot.radiowaves.left.and.right", running: scanner.isScanning) {
                if scanner.isScanning { scanner.stop() } else { scanner.start(store: store, network: network) }
            }
            if let n = store.currentNetwork, !scanner.isScanning {
                Text("Último escaneo: \(Fmt.ago(n.lastScan))").font(.caption).foregroundStyle(Theme.secondary)
            }
        }
    }

    @ViewBuilder private var scanning: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text(scanner.phase).font(.subheadline)
                Spacer()
                Text("\(scanner.live.count) encontrados").font(.subheadline).foregroundStyle(Theme.secondary).monospacedDigit()
            }
            ProgressView(value: min(1, max(0, scanner.progress)))
        }
        .padding(.horizontal, 4)
        LazyVStack(spacing: 8) {
            ForEach(scanner.live, id: \.ip) { h in
                let mac = h.mac?.value
                let vendor = mac.flatMap { store.vendors.vendor($0) } ?? h.upnp?.manufacturer
                DeviceRow(symbol: Identifier.kind(h, vendor: vendor).symbol, title: h.name ?? vendor ?? h.ip.description,
                          subtitle: h.ip.description, latency: h.latency, online: true)
            }
        }
    }

    @ViewBuilder private var list: some View {
        if store.devices.isEmpty {
            EmptyState(symbol: "network", title: "Todavía no hay equipos", text: "Pulsa «Escanear la red». La primera vez, iOS te pedirá permiso para acceder a la red local: hay que aceptarlo.")
        } else if shown.isEmpty {
            EmptyState(symbol: "magnifyingglass", title: "Sin resultados", text: "Ningún equipo coincide con la búsqueda o el filtro.")
        } else {
            LazyVStack(spacing: 8) {
                ForEach(shown) { d in
                    NavigationLink { DeviceDetailView(id: d.id) } label: {
                        DeviceRow(symbol: d.kind.symbol, title: d.title, subtitle: [d.ip.description, d.vendor].compactMap { $0 }.joined(separator: " · "),
                                  latency: d.latency, online: d.online, isNew: !d.trusted, favorite: d.favorite, note: d.isSelf ? "Este iPhone" : nil)
                    }
                    .buttonStyle(.plain)
                }
            }
        }
    }
}

struct DeviceRow: View {
    let symbol: String
    let title: String
    let subtitle: String
    var latency: Double?
    var online: Bool
    var isNew = false
    var favorite = false
    var note: String?

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: symbol)
                .font(.system(size: 19))
                .foregroundStyle(online ? Theme.bright : Theme.secondary)
                .frame(width: 44, height: 44)
                .background(Theme.raised, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(title).font(.body.weight(.medium)).lineLimit(1)
                    if favorite { Image(systemName: "star.fill").font(.caption).foregroundStyle(Theme.warn) }
                }
                Text(subtitle).font(.footnote).foregroundStyle(Theme.secondary).lineLimit(1)
            }
            Spacer(minLength: 4)
            if isNew { Tag("Nuevo", color: Theme.warn) }
            if let note { Text(note).font(.footnote).foregroundStyle(Theme.secondary) }
            else if online { Text(Fmt.ms(latency)).font(.footnote).monospacedDigit().foregroundStyle(Theme.latency(latency)) }
            else { Text("Desconectado").font(.footnote).foregroundStyle(Theme.secondary) }
        }
        .padding(10)
        .background(Theme.card, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
        .opacity(online ? 1 : 0.65)
        .contentShape(Rectangle())
        .accessibilityElement(children: .combine)
    }
}

/// Radar de la cabecera. Solo se mueve mientras se escanea.
struct RadarView: View {
    let active: Bool
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        TimelineView(.animation(minimumInterval: 1.0 / 30, paused: !active || reduceMotion)) { timeline in
            let angle = timeline.date.timeIntervalSinceReferenceDate.truncatingRemainder(dividingBy: 2) / 2 * 360
            ZStack {
                ForEach(1..<4, id: \.self) { i in
                    Circle().stroke(Theme.accent.opacity(0.55 - Double(i) * 0.13), lineWidth: 1).scaleEffect(CGFloat(i) / 3)
                }
                if active {
                    Circle()
                        .fill(AngularGradient(colors: [Theme.accent.opacity(0), Theme.accent.opacity(0), Theme.accent.opacity(0.6)], center: .center))
                        .rotationEffect(.degrees(angle))
                }
            }
        }
        .accessibilityHidden(true)
    }
}
