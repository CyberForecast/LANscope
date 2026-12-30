import SwiftUI
import LANscopeCore

struct ToolsView: View {
    private let columns = [GridItem(.adaptive(minimum: 150), spacing: 10)]

    var body: some View {
        NavigationStack {
            Screen(title: "Herramientas", large: true) {
                group("Conexión") {
                    tile("Diagnóstico", "¿Dónde falla internet?", "stethoscope") { DiagnosisTool() }
                    tile("Velocidad", "Descarga y subida", "gauge.with.needle") { SpeedTool() }
                    tile("Ping", "Latencia y pérdidas", "dot.radiowaves.left.and.right") { PingTool() }
                    tile("Traceroute", "Camino hasta un destino", "point.topleft.down.curvedto.point.bottomright.up") { TracerouteTool() }
                    tile("Mi conexión", "IP local y pública", "iphone.radiowaves.left.and.right") { ConnectionTool() }
                }
                group("Red local") {
                    tile("Puertos", "Servicios abiertos", "door.left.hand.open") { PortScanTool() }
                    tile("Seguridad", "Revisión de tu red", "lock.shield") { SecurityTool() }
                    tile("Bonjour", "Servicios anunciados", "antenna.radiowaves.left.and.right") { BonjourTool() }
                    tile("Encender equipo", "Wake-on-LAN", "power") { WakeTool() }
                    tile("SNMP", "Tabla ARP del router", "list.bullet.rectangle") { SNMPTool() }
                }
                group("Internet") {
                    tile("Web y certificado", "Cabeceras, TLS y tiempos", "globe") { WebTool() }
                    tile("Consulta DNS", "A, MX, TXT y más", "text.magnifyingglass") { DNSTool() }
                    tile("Comparar DNS", "El servidor más rápido", "speedometer") { DNSBenchmarkTool() }
                    tile("Whois", "Dueño de un dominio o IP", "person.text.rectangle") { WhoisTool() }
                    tile("Información de IP", "Operador y país", "mappin.and.ellipse") { IPInfoTool() }
                }
                group("Calculadoras") {
                    tile("Subredes", "Máscara, rango y hosts", "square.grid.3x3") { SubnetTool() }
                    tile("Fabricante por MAC", "Base del IEEE", "barcode") { VendorTool() }
                }
            }
        }
    }

    private func group<C: View>(_ title: String, @ViewBuilder content: () -> C) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(title).font(.headline).padding(.top, 4)
            LazyVGrid(columns: columns, spacing: 10) { content() }
        }
    }

    private func tile<D: View>(_ title: String, _ text: String, _ symbol: String, @ViewBuilder destination: @escaping () -> D) -> some View {
        NavigationLink { destination() } label: {
            VStack(alignment: .leading, spacing: 8) {
                Image(systemName: symbol).font(.system(size: 21)).foregroundStyle(Theme.bright).frame(height: 26)
                Text(title).font(.subheadline.weight(.semibold)).lineLimit(1).minimumScaleFactor(0.8)
                Text(text).font(.caption).foregroundStyle(Theme.secondary).lineLimit(2, reservesSpace: true)
            }
            .padding(14)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Theme.card, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
        }
        .buttonStyle(.plain)
    }
}
