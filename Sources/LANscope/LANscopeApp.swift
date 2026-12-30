import SwiftUI
import LANscopeCore

@main
struct LANscopeApp: App {
    @StateObject private var store: AppStore
    @StateObject private var network = NetworkStatus()
    @StateObject private var scanner = ScanController()
    @StateObject private var monitor: MonitorController
    @Environment(\.scenePhase) private var phase

    init() {
        _store = StateObject(wrappedValue: AppStore())
        _monitor = StateObject(wrappedValue: MonitorController())
    }

    var body: some Scene {
        WindowGroup {
            DemoRoot()
                .environmentObject(store)
                .environmentObject(network)
                .environmentObject(scanner)
                .environmentObject(monitor)
                .preferredColorScheme(.dark)
                .tint(Theme.accent)
        }
        .onChange(of: phase) { _, new in
            switch new {
            case .active:
                network.refresh()
                monitor.setAuto(store, active: true)
            case .background:
                monitor.setAuto(store, active: false)
                store.save()
                MonitorController.scheduleBackground(store)
            default: break
            }
        }
        .backgroundTask(.appRefresh(MonitorController.backgroundID)) {
            await MonitorController.scheduleBackground(store)
            await monitor.checkAll(store)
            await store.save()
        }
    }
}

struct RootView: View {
    var body: some View {
        TabView {
            NetworkView().tabItem { Label("Red", systemImage: "wifi") }
            MonitorView().tabItem { Label("Monitor", systemImage: "waveform.path.ecg") }
            ToolsView().tabItem { Label("Herramientas", systemImage: "wrench.and.screwdriver") }
            HistoryView().tabItem { Label("Historial", systemImage: "clock.arrow.circlepath") }
            SettingsView().tabItem { Label("Ajustes", systemImage: "gearshape") }
        }
    }
}
