import Foundation
import SwiftUI
import LANscopeCore

/// Datos guardados de la app: equipos, historial, monitores y ajustes.
@MainActor
final class AppStore: ObservableObject {
    @Published var data = AppData() { didSet { scheduleSave() } }
    @Published private(set) var currentNetworkID: String?
    @Published private(set) var loadWarning: String?

    private(set) var vendors = VendorDB()
    private var saveTask: Task<Void, Never>?

    static var fileURL: URL {
        FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0].appendingPathComponent("lanscope.json")
    }

    init() {
        let url = AppStore.fileURL
        if let raw = try? Data(contentsOf: url) {
            do {
                data = try JSONDecoder().decode(AppData.self, from: raw)
            } catch {
                // No se sobrescribe un archivo ilegible: se aparta para no perder el historial.
                let backup = url.deletingPathExtension().appendingPathExtension("danado-\(Int(Date().timeIntervalSince1970)).json")
                try? FileManager.default.moveItem(at: url, to: backup)
                loadWarning = "No se pudo leer el historial anterior. Se ha guardado una copia como \(backup.lastPathComponent)."
            }
        }
        currentNetworkID = data.networks.max { $0.lastScan < $1.lastScan }?.id
        Task {
            let db = await offload { _ -> VendorDB in
                guard let file = Bundle.module.url(forResource: "oui", withExtension: "txt"),
                      let text = try? String(contentsOf: file, encoding: .utf8) else { return VendorDB() }
                return VendorDB(text: text)
            }
            vendors = db
            objectWillChange.send()
        }
    }

    private func scheduleSave() {
        saveTask?.cancel()
        saveTask = Task {
            try? await Task.sleep(nanoseconds: 800_000_000)
            if !Task.isCancelled { save() }
        }
    }

    func save() {
        guard let raw = try? JSONEncoder().encode(data) else { return }
        try? raw.write(to: AppStore.fileURL, options: .atomic)
    }

    // MARK: Equipos

    var currentNetwork: NetworkRecord? { data.networks.first { $0.id == currentNetworkID } }
    var devices: [KnownDevice] { data.devices.filter { $0.networkID == currentNetworkID } }

    func selectNetwork(_ id: String?) { currentNetworkID = id }
    func device(_ id: UUID) -> KnownDevice? { data.devices.first { $0.id == id } }

    func update(_ id: UUID, _ edit: (inout KnownDevice) -> Void) {
        guard let i = data.devices.firstIndex(where: { $0.id == id }) else { return }
        edit(&data.devices[i])
    }

    func delete(_ id: UUID) { data.devices.removeAll { $0.id == id } }

    func renameNetwork(_ id: String, to name: String) {
        guard let i = data.networks.firstIndex(where: { $0.id == id }) else { return }
        data.networks[i].name = name
    }

    func deleteNetwork(_ id: String) {
        data.networks.removeAll { $0.id == id }
        data.devices.removeAll { $0.networkID == id }
        data.scans.removeAll { $0.networkID == id }
        data.events.removeAll { $0.networkID == id }
        if currentNetworkID == id { currentNetworkID = data.networks.first?.id }
    }

    /// Guarda en la ficha del equipo los puertos encontrados con el escáner.
    func addServices(_ services: [ServiceInfo], ip: IPv4) {
        guard let i = data.devices.firstIndex(where: { $0.networkID == currentNetworkID && $0.ip == ip }) else { return }
        for s in services {
            if let j = data.devices[i].services.firstIndex(where: { $0.port == s.port }) {
                if s.banner != nil { data.devices[i].services[j].banner = s.banner }
            } else { data.devices[i].services.append(s) }
        }
        data.devices[i].services.sort { $0.port < $1.port }
    }

    var dnsServer: IPv4 { IPv4(data.settings.dnsServer) ?? IPv4("1.1.1.1")! }

    // MARK: Exportar

    func exportCSV() -> URL? {
        guard let id = currentNetworkID else { return nil }
        // El BOM hace que Excel muestre bien los acentos.
        return write("LANscope-equipos.csv", Data(("\u{FEFF}" + data.csv(networkID: id)).utf8))
    }

    func exportJSON() -> URL? {
        let e = JSONEncoder()
        e.outputFormatting = [.prettyPrinted, .sortedKeys]
        e.dateEncodingStrategy = .iso8601
        return (try? e.encode(data)).flatMap { write("LANscope-datos.json", $0) }
    }

    private func write(_ name: String, _ content: Data) -> URL? {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(name)
        do { try content.write(to: url, options: .atomic); return url } catch { return nil }
    }
}
