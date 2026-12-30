import XCTest
@testable import LANscopeCore

final class CoreTests: XCTestCase {
    func testIPv4() {
        XCTAssertEqual(IPv4("192.168.1.20")?.description, "192.168.1.20")
        XCTAssertNil(IPv4("192.168.1.256")); XCTAssertNil(IPv4("1.2.3")); XCTAssertNil(IPv4("1.2.3.")); XCTAssertNil(IPv4("a.b.c.d"))
        XCTAssertEqual(IPv4("1.2.3.4")?.reverseName, "4.3.2.1.in-addr.arpa")
        XCTAssertTrue(IPv4("172.20.0.1")!.isPrivate); XCTAssertFalse(IPv4("172.32.0.1")!.isPrivate)
    }

    func testSubnet() {
        let s = Subnet("192.168.1.77/26")!
        XCTAssertEqual(s.network.description, "192.168.1.64")
        XCTAssertEqual(s.broadcast.description, "192.168.1.127")
        XCTAssertEqual(s.mask.description, "255.255.255.192")
        XCTAssertEqual(s.hosts.count, 62)
        XCTAssertEqual(Subnet("10.0.0.1/32")!.hosts.count, 1)
        XCTAssertEqual(Subnet("10.0.0.0/31")!.hosts.count, 2)
        XCTAssertEqual(Subnet("0.0.0.0/0")!.addressCount, 4_294_967_296)
        XCTAssertEqual(Subnet("10.1.2.3 255.255.0.0")!.prefix, 16)
        XCTAssertNil(Subnet("10.1.2.3 255.0.255.0")); XCTAssertNil(Subnet("10.0.0.0/33"))
        XCTAssertEqual(Subnet("10.1.2.3/16")!.limited(around: IPv4("10.1.2.3")!).description, "10.1.2.0/24")
    }

    func testMAC() {
        XCTAssertEqual(MAC.normalize("aabb.ccdd.eeff"), "AA:BB:CC:DD:EE:FF")
        XCTAssertEqual(MAC.normalize("0:1b:63:84:45:e6"), "00:1B:63:84:45:E6")
        XCTAssertNil(MAC.normalize("02:00:00:00:00:00")); XCTAssertNil(MAC.normalize("hola"))
        XCTAssertTrue(MAC.isRandomized("DA:A1:19:00:00:01")); XCTAssertFalse(MAC.isRandomized("00:1B:63:84:45:E6"))
        XCTAssertEqual(MAC.fromIPv6("fe80::21b:63ff:fe84:45e6%en0"), "00:1B:63:84:45:E6")
        XCTAssertNil(MAC.fromIPv6("2001:db8::1"))
        XCTAssertEqual(UDP.magicPacket("00:1B:63:84:45:E6")?.count, 102)
    }

    func testVendor() {
        let db = VendorDB(text: "001B63\tApple\n70B3D5\tIEEE\n70B3D5001\tPequeño fabricante\n")
        XCTAssertEqual(db.vendor("00:1B:63:84:45:E6"), "Apple")
        XCTAssertEqual(db.vendor("70:B3:D5:00:1A:BC"), "Pequeño fabricante")
        XCTAssertNil(db.vendor("AA:BB:CC:DD:EE:FF"))
    }

    func testPorts() {
        XCTAssertEqual(PortCatalog.parse("80, 443,8000-8002"), [80, 443, 8000, 8001, 8002])
        XCTAssertNil(PortCatalog.parse("80,abc")); XCTAssertNil(PortCatalog.parse("0")); XCTAssertNil(PortCatalog.parse("90-80")); XCTAssertNil(PortCatalog.parse("70000"))
        XCTAssertEqual(PortCatalog.parse("1-65535")?.count, 65535)
        XCTAssertEqual(PortCatalog.quick.filter { PortCatalog.all[$0] == nil }, [])
        XCTAssertEqual(RiskAdvisor.findings(ports: [80, 23, 21]).map(\.port), [23, 21, 80])
    }

    func testChecksum() {
        let p = ICMPSocket.echoRequest(id: 0x1234, seq: 7, payload: 33)
        XCTAssertEqual(ICMPSocket.checksum(p), 0)
    }

    func testTimeExceededParse() {
        var ip = [UInt8](repeating: 0, count: 20); ip[0] = 0x45; ip[8] = 61
        let packet = ip + [11, 0, 0, 0, 0, 0, 0, 0] + ip + ICMPSocket.echoRequest(id: 99, seq: 5, payload: 0)
        let m = ICMPSocket.parse(packet, from: IPv4("10.0.0.1")!)
        XCTAssertEqual(m?.type, 11); XCTAssertEqual(m?.id, 99); XCTAssertEqual(m?.seq, 5)
        // Sin cabecera IP también debe entenderse.
        XCTAssertEqual(ICMPSocket.parse([0, 0, 0, 0, 0, 9, 0, 2], from: IPv4("10.0.0.1")!)?.seq, 2)
    }

    func testDNSParse() {
        var m = DNSMessage.query(id: 7, questions: [("casa.local", 1)])
        m[2] = 0x84; m[7] = 1
        m += [0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 168, 1, 5]
        let d = DNSMessage(m)
        XCTAssertEqual(d?.records.first?.value, "192.168.1.5"); XCTAssertEqual(d?.records.first?.name, "casa.local")
        // Puntero que se apunta a sí mismo: no debe colgarse.
        XCTAssertNil(DNSMessage.name([0xc0, 0], 0))
        XCTAssertEqual(DNSMessage.ipv6([0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]), "2001:db8::1")
        XCTAssertEqual(DNSMessage.ipv6([UInt8](repeating: 0, count: 16)), "::")
    }

    /// Los paquetes llegan de cualquiera: basura aleatoria no puede cerrar la app.
    func testParsersSurviveGarbage() {
        var g = SystemRandomNumberGenerator()
        for _ in 0..<60_000 {
            var d = (0..<Int.random(in: 0...160, using: &g)).map { _ in UInt8.random(in: 0...255, using: &g) }
            _ = DNSMessage(d); _ = NetBIOS.parse(d); _ = SNMP.parse(d); _ = SSDP.parse(d); _ = RawHTTP.parse(d)
            _ = CertificateInfo(der: d); _ = ICMPSocket.parse(d, from: IPv4(raw: 1)); _ = RawHTTP.dechunk(d)
            if d.count > 12 { // variantes con cabecera creíble
                d[2] = 0x84; d[4] = 0; d[5] = 0; d[6] = 0; d[7] = 5
                d[0] = 0x4c; d[1] = 0x53
                _ = DNSMessage(d); _ = NetBIOS.parse(d)
                d[0] = 0x30; d[1] = UInt8(min(127, d.count - 2)); _ = SNMP.parse(d); _ = CertificateInfo(der: d)
            }
        }
        XCTAssertEqual(RawHTTP.dechunk(Array("7fffffffffffffff\r\nhola".utf8)), Array("hola".utf8))
        XCTAssertNotNil(RawHTTP.dechunk(Array("-5\r\nhola".utf8)))
    }

    func testHTTPParse() {
        let r = RawHTTP.parse(Array("HTTP/1.1 200 OK\r\nServer: x\r\nTransfer-Encoding: chunked\r\n\r\n1a\r\n<html><title>Mi &amp; casa\r\n8\r\n</title>\r\n0\r\n\r\n".utf8))
        XCTAssertEqual(r?.title, "Mi & casa"); XCTAssertEqual(r?.headers["server"], "x")
    }

    func testHostOnly() {
        XCTAssertEqual(Resolver.hostOnly("https://user@ejemplo.com:8443/a?b"), "ejemplo.com")
        XCTAssertEqual(Resolver.hostOnly(" 192.168.1.1:80 "), "192.168.1.1")
    }

    private func host(_ ip: String, mac: String? = nil, name: String? = nil) -> HostFinding {
        var h = HostFinding(ip: IPv4(ip)!); h.arpMAC = mac; h.dnsName = name; return h
    }

    func testHistory() {
        var data = AppData()
        let db = VendorDB()
        func scan(_ h: [HostFinding]) -> AppData.MergeResult { data.merge(h, networkID: "n", cidr: "192.168.1.0/24", gateway: nil, duration: 1, vendors: db) }

        XCTAssertEqual(scan([host("192.168.1.10", mac: "00:1B:63:00:00:01"), host("192.168.1.11", name: "tele")]).new, 0, "el primer escaneo no avisa")
        XCTAssertEqual(data.devices.count, 2); XCTAssertTrue(data.events.isEmpty)
        let id = data.devices.first { $0.mac != nil }!.id

        // Cambia de IP y otro equipo desconocido ocupa la suya.
        let r = scan([host("192.168.1.10", mac: "00:1B:63:00:00:99"), host("192.168.1.50", mac: "00:1B:63:00:00:01")])
        XCTAssertEqual(r.new, 1); XCTAssertEqual(r.gone, 1)
        let moved = data.devices.first { $0.id == id }!
        XCTAssertEqual(moved.ip.description, "192.168.1.50"); XCTAssertEqual(moved.previousIPs.map(\.description), ["192.168.1.10"])
        XCTAssertEqual(Set(data.events.map(\.kind)), [.new, .ipChanged, .gone])

        // Vuelve la tele, reconocida por su nombre en otra IP.
        _ = scan([host("192.168.1.70", name: "TELE")])
        XCTAssertEqual(data.devices.count, 3)
        XCTAssertTrue(data.events.contains { $0.kind == .back })
        XCTAssertEqual(data.devices.filter(\.online).count, 1)

        // Lo que se guarda se puede volver a leer.
        let copy = try! JSONDecoder().decode(AppData.self, from: JSONEncoder().encode(data))
        XCTAssertEqual(copy.devices, data.devices)
        XCTAssertEqual(data.csv(networkID: "n").split(separator: "\n").count, 4)
    }

    func testSameRangeDifferentNetwork() {
        var data = AppData()
        let home = [host("192.168.1.10", mac: "00:1B:63:00:00:01"), host("192.168.1.11", name: "tele")]
        let office = [host("192.168.1.10", mac: "00:1B:63:00:00:51"), host("192.168.1.12", name: "impresora")]
        XCTAssertEqual(data.networkID(base: "b", findings: home), "b")
        _ = data.merge(home, networkID: "b", cidr: "", gateway: nil, duration: 1, vendors: .init())
        XCTAssertEqual(data.networkID(base: "b", findings: office), "b#2")
        _ = data.merge(office, networkID: "b#2", cidr: "", gateway: nil, duration: 1, vendors: .init())
        XCTAssertEqual(data.networkID(base: "b", findings: home), "b"); XCTAssertEqual(data.networkID(base: "b", findings: office), "b#2")
    }

    func testOldSettingsLoad() throws {
        let s = try JSONDecoder().decode(AppSettings.self, from: Data(#"{"sweepRounds":3}"#.utf8))
        XCTAssertEqual(s.sweepRounds, 3); XCTAssertEqual(s.dnsServer, "1.1.1.1")
    }

    func testManualMACIsKept() {
        var data = AppData()
        _ = data.merge([host("10.0.0.2", name: "pc")], networkID: "n", cidr: "", gateway: nil, duration: 1, vendors: .init())
        data.devices[0].mac = "00:1B:63:00:00:07"; data.devices[0].macSource = "manual"
        _ = data.merge([host("10.0.0.2", name: "pc")], networkID: "n", cidr: "", gateway: nil, duration: 1, vendors: .init())
        XCTAssertEqual(data.devices.count, 1); XCTAssertEqual(data.devices[0].mac, "00:1B:63:00:00:07")
    }

    func testBonjourMAC() {
        XCTAssertEqual(BonjourService(type: "_raop._tcp", name: "001B638445E6@Salón", port: 7000, txt: [:]).mac, "00:1B:63:84:45:E6")
        XCTAssertEqual(BonjourService(type: "_raop._tcp", name: "001B638445E6@Salón", port: 7000, txt: [:]).friendlyName, "Salón")
        XCTAssertEqual(BonjourService(type: "_airplay._tcp", name: "TV", port: 1, txt: ["deviceid": "00:1b:63:84:45:e6"]).mac, "00:1B:63:84:45:E6")
        XCTAssertEqual(BonjourService(type: "_workstation._tcp", name: "pi [b8:27:eb:01:02:03]", port: 9, txt: [:]).mac, "B8:27:EB:01:02:03")
    }

    func testMonitor() {
        var t = MonitorTarget(name: "x", kind: .web, address: "ejemplo.com")
        XCTAssertEqual(t.url?.absoluteString, "https://ejemplo.com"); XCTAssertNil(t.uptime)
        for i in 0..<310 { t.add(.init(status: i % 2 == 0 ? .up : .down, ms: 10, detail: "")) }
        XCTAssertEqual(t.checks.count, 300); XCTAssertEqual(t.uptime, 50)
    }

    /// Sockets de verdad contra el propio equipo.
    func testLoopback() {
        let me = IPv4("127.0.0.1")!
        let r = ICMP.once(me)
        XCTAssertNotNil(r.ms, r.error ?? "sin respuesta")
        XCTAssertEqual(ICMP.sweep([me], rounds: 1, waitMs: 200).replies.count, 1)
        var hops: [TraceHop] = []
        XCTAssertNil(ICMP.traceroute(me) { hops.append($0) })
        XCTAssertEqual(hops.first?.reached, true)
        var states: [PortState] = []
        TCP.scan((40000..<40300).map { (me, $0) }) { states.append($0.state) }
        XCTAssertEqual(states.count, 300); XCTAssertGreaterThan(states.filter { $0 == .closed }.count, 290)
        XCTAssertTrue(InterfaceInfo.all().contains { $0.address == "127.0.0.1" && $0.mask == "255.0.0.0" })
        XCTAssertEqual(Resolver.ipv4("localhost"), [me])
    }
}
