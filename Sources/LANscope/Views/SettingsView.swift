import SwiftUI
import LANscopeCore

struct SettingsView: View {
    @EnvironmentObject private var store: AppStore
    @EnvironmentObject private var monitor: MonitorController
    @State private var confirm = false
    @State private var csv: URL?
    @State private var json: URL?
    @State private var denied = false

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Toggle("Identificar equipos", isOn: $store.data.settings.identifyDevices)
                    Toggle("Buscar servicios abiertos", isOn: $store.data.settings.scanPorts)
                    Stepper("Intentos de ping: \(store.data.settings.sweepRounds)", value: $store.data.settings.sweepRounds, in: 1...4)
                } header: { Text("Escaneo") } footer: { Text("Con las dos opciones apagadas el escaneo es más rápido, pero solo verás las IP.") }

                Section {
                    Toggle("Leer las MAC del router por SNMP", isOn: $store.data.settings.useSNMP)
                    if store.data.settings.useSNMP {
                        TextField("Comunidad", text: $store.data.settings.snmpCommunity).textInputAutocapitalization(.never).autocorrectionDisabled()
                    }
                } header: { Text("Direcciones MAC") } footer: { Text("Solo funciona si tu router tiene SNMP activado. Lo habitual en routers de operadora es que no lo tenga.") }

                Section {
                    Picker("Servidor DNS", selection: $store.data.settings.dnsServer) {
                        ForEach(DNSClient.publicServers, id: \.ip) { Text("\($0.name) (\($0.ip))").tag($0.ip) }
                    }
                } header: { Text("Herramientas") } footer: { Text("Lo usan la consulta DNS, el monitor y la información de IP.") }

                Section {
                    Toggle("Avisar si algo se cae", isOn: Binding(get: { store.data.settings.notifications }, set: setNotifications))
                    if denied { Text("Las notificaciones están desactivadas en Ajustes → LANscope.").font(.footnote).foregroundStyle(Theme.warn) }
                } header: { Text("Avisos") } footer: { Text("Con la app cerrada, iOS decide cuándo dejarla comprobar: puede ser cada varias horas o no hacerlo. No sirve como vigilancia continua.") }

                Section("Tus datos") {
                    if let csv { ShareLink(item: csv) { Label("Exportar equipos (CSV)", systemImage: "tablecells") } }
                    if let json { ShareLink(item: json) { Label("Exportar todo (JSON)", systemImage: "square.and.arrow.up") } }
                    Button("Borrar todo el historial", role: .destructive) { confirm = true }
                }

                Section { NavigationLink("Qué permite y qué no permite iOS") { LimitsView() } } footer: {
                    Text("Los datos se guardan solo en este iPhone. Escanea únicamente redes tuyas o con permiso de su dueño.")
                }
            }
            .scrollContentBackground(.hidden)
            .background(Theme.background.ignoresSafeArea())
            .navigationTitle("Ajustes")
            .onAppear { csv = store.exportCSV(); json = store.exportJSON() }
            .confirmationDialog("Se borrarán equipos, redes, escaneos y cambios. Los monitores se conservan.", isPresented: $confirm, titleVisibility: .visible) {
                Button("Borrar", role: .destructive) {
                    store.data.devices = []
                    store.data.networks = []
                    store.data.scans = []
                    store.data.events = []
                    store.selectNetwork(nil)
                }
            }
        }
    }

    private func setNotifications(_ on: Bool) {
        guard on else { store.data.settings.notifications = false; denied = false; return }
        Task {
            let ok = await Notifier.ask()
            store.data.settings.notifications = ok
            denied = !ok
        }
    }
}

struct LimitsView: View {
    var body: some View {
        Screen(title: "Límites de iOS") {
            item("Direcciones MAC", "iOS oculta la tabla ARP desde iOS 11. LANscope obtiene la MAC cuando el propio equipo la anuncia (NetBIOS, Bonjour, UPnP o IPv6) o cuando el router la da por SNMP. En los demás puedes escribirla a mano.")
            item("Nombre de la wifi", "Leerlo exige un permiso que Apple solo da a cuentas de desarrollador de pago. Puedes ponerle nombre a cada red en Historial → Redes.")
            item("Multicast y difusión", "También requieren un permiso especial de Apple. Por eso LANscope pregunta a los equipos uno a uno, y encender equipos (Wake-on-LAN) no siempre funciona.")
            item("Equipos que no aparecen", "Un móvil en reposo o con cortafuegos puede no contestar a nada. Desbloquéalo y repite el escaneo.")
            item("Redes de invitados", "Muchos routers aíslan a los equipos entre sí. En ese caso solo verás el router y tu iPhone.")
            item("Segundo plano", "iOS suspende la app al salir de ella. El escaneo y el monitor funcionan con la app abierta.")
            item("Traceroute y ping", "Funcionan de verdad por ICMP, sin permisos especiales.")
        }
    }

    private func item(_ title: String, _ text: String) -> some View {
        Card(title) { Text(text).font(.subheadline).foregroundStyle(Theme.secondary) }
    }
}
