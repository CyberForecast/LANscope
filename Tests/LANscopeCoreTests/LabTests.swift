import XCTest
@testable import LANscopeCore

/// Prueba contra una red simulada. Solo se ejecuta si LANSCOPE_LAB=1.
final class LabTests: XCTestCase {
    override func setUpWithError() throws {
        try XCTSkipUnless(ProcessInfo.processInfo.environment["LANSCOPE_LAB"] == "1")
    }
    let gw = IPv4("10.9.0.1")!

    func testFullScan() {
        var o = ScanOptions(subnet: Subnet("10.9.0.0/24")!, selfIP: IPv4("10.9.0.2")!, gateway: gw)
        o.snmpCommunity = "public"
        var phases: [String] = [], last = 0.0
        let t = Date()
        let r = LANScanner.run(o, token: .init()) { if phases.last != $0.phase { phases.append($0.phase) }; XCTAssertGreaterThanOrEqual($0.progress, last - 0.001); last = $0.progress }
        print("SCAN \(Date().timeIntervalSince(t))s", phases)
        for h in r.hosts {
            print("HOST", h.ip, "|", h.name ?? "-", "|", h.mac.map { "\($0)" } ?? "-", "|", Identifier.kind(h, vendor: nil), "|", h.services.map { "\($0.port)" + ($0.banner.map { "[\($0)]" } ?? "") }, "|", h.methods.sorted(), h.model ?? "", h.latency ?? -1)
        }
        let by = Dictionary(uniqueKeysWithValues: r.hosts.map { ($0.ip.description, $0) })
        XCTAssertEqual(by.keys.sorted(), ["10.9.0.1", "10.9.0.2", "10.9.0.20", "10.9.0.30", "10.9.0.40", "10.9.0.50"])
        XCTAssertFalse(r.looksBlocked)
        XCTAssertEqual(by["10.9.0.20"]?.name, "Tele del salón"); XCTAssertEqual(Identifier.kind(by["10.9.0.20"]!, vendor: nil), .tv)
        XCTAssertEqual(by["10.9.0.30"]?.mac?.value, "B8:27:EB:01:02:03"); XCTAssertEqual(by["10.9.0.30"]?.services.first?.banner, "SSH-2.0-OpenSSH_9.6 Debian")
        XCTAssertEqual(by["10.9.0.40"]?.mac?.value, "00:11:32:AA:BB:CC"); XCTAssertEqual(Identifier.kind(by["10.9.0.40"]!, vendor: "Synology"), .nas)
        XCTAssertEqual(by["10.9.0.2"]?.arpMAC, "00:1B:63:84:45:E6")
    }

    func testCancel() {
        let token = CancelToken(); let t = Date()
        DispatchQueue.global().asyncAfter(deadline: .now() + 1) { token.cancel() }
        let r = LANScanner.run(ScanOptions(subnet: Subnet("10.9.0.0/24")!, selfIP: nil, gateway: gw), token: token) { _ in }
        XCTAssertTrue(r.cancelled); XCTAssertLessThan(Date().timeIntervalSince(t), 2.5)
    }

    func testTools() {
        XCTAssertNotNil(ICMP.once(gw).ms)
        XCTAssertNil(ICMP.once(IPv4("10.9.0.99")!, timeoutMs: 500).ms)
        var hops: [TraceHop] = []
        XCTAssertNil(ICMP.traceroute(IPv4("203.0.113.9")!, token: .init()) { hops.append($0) })
        print("HOPS", hops.map { "\($0.ttl) \($0.ip?.description ?? "*") \($0.times.compactMap { $0 }.count)" })
        XCTAssertEqual(hops.map { $0.ip?.description }, ["10.9.0.1", "203.0.113.9"]); XCTAssertEqual(hops.last?.reached, true)

        var open: [UInt16] = []; var total = 0; let t = Date()
        TCP.scan((1...65535).map { (IPv4("10.9.0.40")!, $0) }, concurrency: 120) { total += 1; if $0.state == .open { open.append($0.port) } }
        print("PORTS", open.sorted(), Date().timeIntervalSince(t))
        XCTAssertEqual(open.sorted(), [23, 445, 5000]); XCTAssertEqual(total, 65535)

        XCTAssertEqual(DNSClient.reverse(IPv4("10.9.0.40")!, server: gw), "nas.lan")
        XCTAssertNotNil(DNSClient.query("no.existe", 1, server: gw).error)
        XCTAssertEqual(SNMP.arpTable(gw).count, 4); XCTAssertNil(SNMP.system(gw, community: "otra"))

        var m = MonitorTarget(name: "nas", kind: .tcp, address: "10.9.0.40", port: 5000)
        XCTAssertEqual(Checks.run(m, dnsServer: gw).status, .up)
        m.port = 81; let c = Checks.run(m, dnsServer: gw); XCTAssertEqual(c.status, .down); XCTAssertTrue(c.detail.contains("cerrado"))
        m.kind = .ping; XCTAssertEqual(Checks.run(m, dnsServer: gw).status, .up)
        m.address = "10.9.0.99"; XCTAssertEqual(Checks.run(m, dnsServer: gw).status, .down)
        XCTAssertEqual(UDP.wake("00:11:32:AA:BB:CC", broadcast: IPv4("10.9.0.255"), lastIP: IPv4("10.9.0.40"))?.unicastOK, true)
    }

    func testCertificate() throws {
        let der = try Data(contentsOf: URL(fileURLWithPath: "/tmp/cert.der"))
        let c = try XCTUnwrap(CertificateInfo(der: Array(der)))
        print("CERT", c)
        XCTAssertEqual(c.subject, "casa.ejemplo"); XCTAssertEqual(c.names, ["casa.ejemplo", "www.casa.ejemplo", "10.0.0.5"])
        XCTAssertTrue((29...30).contains(try XCTUnwrap(c.daysLeft)))
    }
}
