import SwiftUI
import LANscopeCore
@MainActor enum Demo {
    static let screen = ProcessInfo.processInfo.environment["DEMO"] ?? ""
    static func fill(_ store: AppStore) {
        guard store.data.devices.isEmpty else { return }
        let list: [(String, String, String?, DeviceKind, Double, [UInt16], Bool, Bool)] = [
            ("192.168.1.1", "Router", "F4:F2:6D:00:00:01", .router, 2.1, [53, 80, 443], true, true), ("192.168.1.20", "Tele del salón", "00:1B:63:11:22:33", .tv, 8.4, [7000, 8008], true, true),
            ("192.168.1.31", "iPhone de Ana", nil, .phone, 46, [62078], true, true), ("192.168.1.40", "NAS", "00:11:32:AA:BB:CC", .nas, 3.2, [22, 23, 445, 5000], true, true),
            ("192.168.1.44", "Impresora HP", nil, .printer, 18, [631, 9100], true, true), ("192.168.1.52", "Espressif", "24:0A:C4:01:02:03", .iot, 134, [80], true, false), ("192.168.1.60", "Portátil", "DA:A1:19:00:00:01", .computer, 9, [445], false, true)]
        let now = Date()
        store.data.networks = [.init(id: "n", name: "Casa", cidr: "192.168.1.0/24", gateway: "192.168.1.1", firstSeen: now, lastScan: now)]
        store.data.devices = list.map { x in
            var d = KnownDevice(networkID: "n", ip: IPv4(x.0)!, date: now.addingTimeInterval(-864000)); d.autoName = x.1; d.mac = x.2; d.macSource = x.2 == nil ? nil : "NetBIOS"; d.autoKind = x.3; d.latency = x.4
            d.services = x.5.map { ServiceInfo(port: $0) }; d.online = x.6; d.trusted = x.7; d.presence = (0..<24).map { $0 % 7 != 3 }; d.latencies = (0..<20).map { x.4 + Double($0 % 5) }; d.lastSeen = now
            if let m = x.2 { d.vendor = store.vendors.vendor(m) }; d.isGateway = x.3 == .router; return d }
        store.selectNetwork("n")
        var a = MonitorTarget(name: "Mi web", kind: .web, address: "https://ejemplo.com"), b = MonitorTarget(name: "NAS", kind: .tcp, address: "192.168.1.40", port: 5000), c = MonitorTarget(name: "Router", kind: .ping, address: "192.168.1.1")
        for i in 0..<26 { a.add(.init(status: i == 9 ? .slow : .up, ms: 120 + Double(i % 6) * 22, detail: "HTTP 200")); b.add(.init(status: i > 23 ? .down : .up, ms: i > 23 ? nil : 6, detail: i > 23 ? "El puerto 5000 no responde" : "Puerto abierto")); c.add(.init(status: .up, ms: 2.3, detail: "Responde al ping (192.168.1.1)")) }
        a.certExpiry = now.addingTimeInterval(86400 * 12); store.data.targets = [a, b, c]
        store.data.events = [.init(date: now.addingTimeInterval(-9000), kind: .gone, text: "Portátil ya no responde"), .init(date: now.addingTimeInterval(-4000), kind: .ipChanged, text: "NAS pasa de 192.168.1.12 a 192.168.1.40"), .init(date: now.addingTimeInterval(-100), kind: .new, text: "Equipo nuevo: Espressif (192.168.1.52)"), .init(date: now, kind: .monitorDown, text: "NAS no responde: El puerto 5000 no responde")]
    }
}
struct DemoRoot: View {
    @EnvironmentObject var store: AppStore
    var body: some View {
        Group {
            switch Demo.screen {
            case "monitor": MonitorView()
            case "tools": ToolsView()
            case "history": HistoryView()
            case "settings": SettingsView()
            case "device": NavigationStack { if let d = store.devices.first(where: { $0.kind == .nas }) { DeviceDetailView(id: d.id) } }
            case "mondetail": NavigationStack { if let t = store.data.targets.first { MonitorDetailView(id: t.id) } }
            case "editor": TargetEditor(target: nil)
            case "ping": NavigationStack { PingTool(host: "127.0.0.1") }
            case "ports": NavigationStack { PortScanTool(host: "127.0.0.1") }
            case "web": NavigationStack { WebTool() }
            case "subnet": NavigationStack { SubnetTool() }
            case "security": NavigationStack { SecurityTool() }
            default: RootView()
            }
        }
        .task { try? await Task.sleep(nanoseconds: 700_000_000); if Demo.screen != "empty" { Demo.fill(store) } }
    }
}
