import Foundation
import BackgroundTasks
import UserNotifications
import LANscopeCore

/// Comprueba las webs, equipos y servicios que añade el usuario.
@MainActor
final class MonitorController: ObservableObject {
    static let backgroundID = "com.lanscope.app.monitor"

    @Published private(set) var checking: Set<UUID> = []
    @Published private(set) var lastRun: Date?
    @Published private(set) var finished = 0
    private var autoTask: Task<Void, Never>?

    var isChecking: Bool { !checking.isEmpty }

    /// Comprueba todos los activos a la vez.
    func checkAll(_ store: AppStore) async {
        let targets = store.data.targets.filter { $0.enabled && !checking.contains($0.id) }
        guard !targets.isEmpty else { return }
        await withTaskGroup(of: Void.self) { group in
            for t in targets { group.addTask { await self.check(t.id, store) } }
        }
        lastRun = Date()
        finished += 1
    }

    func check(_ id: UUID, _ store: AppStore) async {
        guard let target = store.data.targets.first(where: { $0.id == id }), !checking.contains(id) else { return }
        checking.insert(id)
        let server = store.dnsServer
        var expiry: Date?
        let result: MonitorCheck
        if target.kind == .web {
            (result, expiry) = await MonitorController.web(target)
        } else {
            result = await offload { Checks.run(target, dnsServer: server, token: $0) }
        }
        checking.remove(id)
        guard !Task.isCancelled, let i = store.data.targets.firstIndex(where: { $0.id == id }) else { return }
        let before = store.data.targets[i].last?.status
        store.data.targets[i].add(result)
        if let expiry { store.data.targets[i].certExpiry = expiry }

        let isDown = result.status == .down
        if isDown, before != .down {
            store.data.events.append(.init(date: Date(), kind: .monitorDown, text: "\(target.name) no responde: \(result.detail)"))
            if store.data.settings.notifications { Notifier.send("\(target.name) no responde", result.detail) }
        } else if !isDown, before == .down {
            store.data.events.append(.init(date: Date(), kind: .monitorUp, text: "\(target.name) vuelve a funcionar"))
            if store.data.settings.notifications { Notifier.send("\(target.name) vuelve a funcionar", result.detail) }
        }
    }

    static func web(_ t: MonitorTarget) async -> (MonitorCheck, Date?) {
        guard let url = t.url, url.host != nil else { return (.init(status: .down, ms: nil, detail: "La dirección no es válida"), nil) }
        let r = await WebProbe.run(url, allowInsecure: t.allowInsecure)
        let expiry = r.certificates.first?.notAfter
        if let e = r.error { return (.init(status: .down, ms: nil, detail: e), expiry) }
        // 401, 403… significan que la web funciona pero pide permiso.
        let alive = (200..<400).contains(r.status) || [401, 403, 405, 429].contains(r.status)
        guard alive else { return (.init(status: .down, ms: r.ms, detail: "Responde con error HTTP \(r.status)"), expiry) }
        if !t.expectedText.isEmpty, !r.body.localizedCaseInsensitiveContains(t.expectedText) {
            return (.init(status: .down, ms: r.ms, detail: "Responde, pero no aparece «\(t.expectedText)»"), expiry)
        }
        return (.init(status: r.ms > t.slowMs ? .slow : .up, ms: r.ms, detail: "HTTP \(r.status)"), expiry)
    }

    /// Repite la comprobación mientras la app está abierta.
    func setAuto(_ store: AppStore, active: Bool) {
        autoTask?.cancel()
        autoTask = nil
        let seconds = store.data.settings.autoMonitorSeconds
        guard active, seconds > 0 else { return }
        autoTask = Task {
            while !Task.isCancelled {
                await checkAll(store)
                try? await Task.sleep(nanoseconds: UInt64(seconds) * 1_000_000_000)
            }
        }
    }

    /// Pide a iOS que despierte la app de vez en cuando. Cuándo lo hace lo decide el sistema.
    static func scheduleBackground(_ store: AppStore) {
        guard store.data.settings.notifications, store.data.targets.contains(where: \.enabled) else { return }
        let request = BGAppRefreshTaskRequest(identifier: backgroundID)
        request.earliestBeginDate = Date(timeIntervalSinceNow: 15 * 60)
        try? BGTaskScheduler.shared.submit(request)
    }
}

enum Notifier {
    static func ask() async -> Bool {
        (try? await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound])) ?? false
    }

    static func send(_ title: String, _ body: String) {
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = body
        content.sound = .default
        UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: nil))
    }
}
