import SwiftUI
import LANscopeCore

struct HistoryView: View {
    @EnvironmentObject private var store: AppStore
    @State private var tab = 0

    var body: some View {
        NavigationStack {
            Screen(title: "Historial", large: true) {
                Picker("Ver", selection: $tab) {
                    Text("Cambios").tag(0)
                    Text("Escaneos").tag(1)
                    Text("Redes").tag(2)
                }
                .pickerStyle(.segmented)
                switch tab {
                case 0: events
                case 1: scans
                default: networks
                }
            }
        }
    }

    @ViewBuilder private var events: some View {
        if store.data.events.isEmpty {
            EmptyState(symbol: "clock", title: "Sin cambios todavía", text: "Aquí aparecerán los equipos nuevos, los que se desconectan, los que cambian de IP y las caídas de lo que vigilas.")
        } else {
            LazyVStack(alignment: .leading, spacing: 8) {
                ForEach(store.data.events.suffix(300).reversed()) { e in
                    if let id = e.deviceID, store.device(id) != nil {
                        NavigationLink { DeviceDetailView(id: id) } label: { EventRow(event: e, boxed: true) }.buttonStyle(.plain)
                    } else { EventRow(event: e, boxed: true) }
                }
            }
        }
    }

    @ViewBuilder private var scans: some View {
        if store.data.scans.isEmpty {
            EmptyState(symbol: "dot.radiowaves.left.and.right", title: "Sin escaneos", text: "Cada escaneo queda anotado aquí con el número de equipos encontrados.")
        } else {
            if store.data.scans.count > 2 {
                Card("Equipos por escaneo") { Sparkline(values: store.data.scans.suffix(60).map { Double($0.found) }).frame(height: 60) }
            }
            LazyVStack(spacing: 8) {
                ForEach(store.data.scans.suffix(200).reversed()) { s in
                    Card {
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(Fmt.date(s.date)).font(.subheadline.weight(.medium))
                                Text("\(store.data.networks.first { $0.id == s.networkID }?.name ?? "Red") · \(Int(s.duration.rounded())) s").font(.footnote).foregroundStyle(Theme.secondary)
                            }
                            Spacer()
                            VStack(alignment: .trailing, spacing: 2) {
                                Text("\(s.found) equipos").font(.subheadline)
                                if s.new > 0 || s.gone > 0 { Text("\(s.new) nuevos, \(s.gone) menos").font(.footnote).foregroundStyle(Theme.secondary) }
                            }
                        }
                    }
                }
            }
        }
    }

    @ViewBuilder private var networks: some View {
        if store.data.networks.isEmpty {
            EmptyState(symbol: "wifi", title: "Sin redes", text: "Cada wifi que escanees tendrá aquí su propia lista de equipos.")
        } else {
            ForEach(store.data.networks.sorted { $0.lastScan > $1.lastScan }) { NetworkCard(network: $0) }
        }
    }
}

struct NetworkCard: View {
    let network: NetworkRecord
    @EnvironmentObject private var store: AppStore
    @State private var renaming = false
    @State private var confirm = false
    @State private var name = ""

    var body: some View {
        Card {
            HStack {
                Text(network.name).font(.headline)
                Spacer()
                if store.currentNetworkID == network.id { Tag("En pantalla") }
            }
            Row(label: "Rango", value: network.cidr, mono: true)
            Row(label: "Router", value: network.gateway ?? "—", mono: true)
            Row(label: "Equipos conocidos", value: "\(store.data.devices.filter { $0.networkID == network.id }.count)")
            Row(label: "Último escaneo", value: Fmt.date(network.lastScan))
            HStack(spacing: 10) {
                Button("Ver equipos") { store.selectNetwork(network.id) }
                Button("Cambiar nombre") { name = network.name; renaming = true }
                Button("Borrar", role: .destructive) { confirm = true }
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
        }
        .alert("Nombre de la red", isPresented: $renaming) {
            TextField("Casa, oficina…", text: $name)
            Button("Guardar") { if !name.trimmingCharacters(in: .whitespaces).isEmpty { store.renameNetwork(network.id, to: name) } }
            Button("Cancelar", role: .cancel) {}
        }
        .confirmationDialog("Se borrarán los equipos y el historial de \(network.name).", isPresented: $confirm, titleVisibility: .visible) {
            Button("Borrar", role: .destructive) { store.deleteNetwork(network.id) }
        }
    }
}

struct EventRow: View {
    let event: NetEvent
    var boxed = false

    private var style: (symbol: String, color: Color) {
        switch event.kind {
        case .new: return ("plus.circle.fill", Theme.warn)
        case .back: return ("arrow.up.circle.fill", Theme.good)
        case .gone: return ("arrow.down.circle.fill", Theme.secondary)
        case .ipChanged: return ("arrow.left.arrow.right.circle.fill", Theme.accent)
        case .portOpened: return ("door.left.hand.open", Theme.warn)
        case .monitorDown: return ("xmark.circle.fill", Theme.bad)
        case .monitorUp: return ("checkmark.circle.fill", Theme.good)
        }
    }

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Image(systemName: style.symbol).foregroundStyle(style.color).frame(width: 24)
            VStack(alignment: .leading, spacing: 2) {
                Text(event.text).font(.subheadline).multilineTextAlignment(.leading)
                Text(Fmt.date(event.date)).font(.caption).foregroundStyle(Theme.secondary)
            }
            Spacer(minLength: 0)
        }
        .padding(boxed ? 12 : 0)
        .background(boxed ? Theme.card : Color.clear, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
        .accessibilityElement(children: .combine)
    }
}
