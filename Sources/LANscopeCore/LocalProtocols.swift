import Foundation

/// NetBIOS: los PC con Windows y los NAS con Samba responden con su nombre y su MAC real.
public enum NetBIOS {
    public static let port: UInt16 = 137

    public static let statusQuery: [UInt8] = {
        var p: [UInt8] = [0x4c, 0x53, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x20]
        p += Array("CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".utf8)
        return p + [0, 0, 0x21, 0, 1]
    }()

    public struct Status: Equatable, Sendable { public var name: String?; public var group: String?; public var mac: String? }

    public static func parse(_ d: [UInt8]) -> Status? {
        guard d.count > 57, d[0] == 0x4c, d[1] == 0x53, d[2] & 0x80 != 0 else { return nil }
        // Cabecera (12) + nombre (34) + tipo, clase, TTL y longitud (10)
        let count = Int(d[56])
        var out = Status(), i = 57
        for _ in 0..<count {
            guard i + 18 <= d.count else { return out }
            let name = String(decoding: d[i..<i + 15], as: UTF8.self).trimmingCharacters(in: .whitespaces.union(.controlCharacters))
            let suffix = d[i + 15], isGroup = d[i + 16] & 0x80 != 0
            if suffix == 0 || suffix == 0x20 {
                if isGroup { out.group = out.group ?? name } else { out.name = out.name ?? name }
            }
            i += 18
        }
        if i + 6 <= d.count { out.mac = MAC.from(Array(d[i..<i + 6])) }
        return out
    }
}

/// UPnP/SSDP: televisores, routers, altavoces y consolas publican una ficha con marca y modelo.
public enum SSDP {
    public static let port: UInt16 = 1900

    public static func search(_ target: String = "ssdp:all", host: String) -> [UInt8] {
        Array("M-SEARCH * HTTP/1.1\r\nHOST: \(host):1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: \(target)\r\nUSER-AGENT: iOS UPnP/1.1 LANscope/1.0\r\n\r\n".utf8)
    }

    public static func parse(_ d: [UInt8]) -> [String: String]? {
        let lines = String(decoding: d, as: UTF8.self).components(separatedBy: "\r\n")
        guard let f = lines.first, f.hasPrefix("HTTP/1.1 200") || f.hasPrefix("NOTIFY") else { return nil }
        var h: [String: String] = [:]
        for l in lines.dropFirst() {
            guard let i = l.firstIndex(of: ":") else { continue }
            h[l[..<i].uppercased()] = l[l.index(after: i)...].trimmingCharacters(in: .whitespaces)
        }
        return h
    }

    public struct Description: Codable, Hashable, Sendable {
        public var name: String?, manufacturer: String?, model: String?, serial: String?, deviceType: String?, adminURL: String?
    }

    /// Lee la ficha XML. Solo se sigue la dirección si apunta al mismo equipo que respondió.
    static func describe(location: String, ip: IPv4, token: CancelToken) -> Description? {
        guard let u = URLComponents(string: location), u.scheme == "http", u.host == ip.description else { return nil }
        let path = (u.percentEncodedPath.isEmpty ? "/" : u.percentEncodedPath) + (u.percentEncodedQuery.map { "?" + $0 } ?? "")
        guard let port = UInt16(exactly: u.port ?? 80),
              let r = RawHTTP.get(ip, port: port, path: path, token: token), r.status == 200 else { return nil }
        return parseDescription(r.body)
    }

    static func parseDescription(_ xml: String) -> Description {
        let model = [Text.tag("modelName", in: xml), Text.tag("modelNumber", in: xml)].compactMap { $0 }
        return .init(
            name: Text.tag("friendlyName", in: xml), manufacturer: Text.tag("manufacturer", in: xml),
            model: model.count == 2 && model[0].contains(model[1]) ? model[0] : (model.isEmpty ? nil : model.joined(separator: " ")),
            serial: Text.tag("serialNumber", in: xml), deviceType: Text.tag("deviceType", in: xml),
            adminURL: Text.tag("presentationURL", in: xml))
    }
}

/// Un servicio Bonjour/mDNS anunciado por un equipo.
public struct BonjourService: Codable, Hashable, Sendable, Identifiable {
    public var id: String { type + name }
    public var type: String
    public var name: String
    public var port: UInt16
    public var txt: [String: String]
    public init(type: String, name: String, port: UInt16, txt: [String: String]) {
        self.type = type; self.name = name; self.port = port; self.txt = txt
    }

    /// Muchos equipos incluyen su MAC en los datos del servicio.
    public var mac: String? {
        for key in ["deviceid", "mac", "macaddress", "wlan-mac", "bssid", "hwaddr"] {
            if let v = txt.first(where: { $0.key.lowercased() == key })?.value, let m = MAC.normalize(v) { return m }
        }
        if type.hasPrefix("_raop"), let at = name.firstIndex(of: "@") { return MAC.normalize(String(name[..<at])) }
        if type.hasPrefix("_workstation"), let a = name.lastIndex(of: "["), let b = name.lastIndex(of: "]"), a < b {
            return MAC.normalize(String(name[name.index(after: a)..<b]))
        }
        return nil
    }

    public var model: String? {
        for key in ["model", "md", "am", "rpmd", "ty", "usb_mdl", "product"] {
            if let v = txt.first(where: { $0.key.lowercased() == key })?.value, !v.isEmpty, v != "0,1", v != "0,2" {
                return v.trimmingCharacters(in: CharacterSet(charactersIn: "()"))
            }
        }
        return nil
    }

    /// Nombre legible, sin el prefijo técnico que añaden algunos servicios.
    public var friendlyName: String? {
        if let fn = txt["fn"], !fn.isEmpty { return fn }
        if type.hasPrefix("_raop"), let at = name.firstIndex(of: "@") { return String(name[name.index(after: at)...]) }
        if type.hasPrefix("_workstation") { return name.components(separatedBy: " [").first }
        // Estos servicios usan identificadores, no nombres.
        let opaque = ["_googlecast", "_sleep-proxy", "_apple-mobdev2", "_remotepairing", "_asquic", "_matter", "_meshcop", "_trel", "_androidtvremote2_id"]
        if opaque.contains(where: type.hasPrefix) { return nil }
        return name.isEmpty ? nil : name
    }

    static func parseTXT(_ strings: [String]) -> [String: String] {
        var out: [String: String] = [:]
        for s in strings {
            guard let eq = s.firstIndex(of: "=") else { continue }
            out[String(s[..<eq])] = String(s[s.index(after: eq)...])
        }
        return out
    }
}

/// mDNS preguntado directamente a cada equipo (unicast), sin permiso de multicast.
enum UnicastMDNS {
    static let port: UInt16 = 5353
    static let metaQuery = "_services._dns-sd._udp.local"

    static func firstQuery(_ ip: IPv4) -> [UInt8] {
        DNSMessage.query(id: 0x4c53, questions: [(ip.reverseName, 12), (metaQuery, 12)])
    }

    static func services(from records: [DNSRecord], types: Set<String>) -> [BonjourService] {
        var out: [BonjourService] = []
        for ptr in records where ptr.type == 12 {
            let type = ptr.name.replacingOccurrences(of: ".local", with: "")
            guard types.contains(type), ptr.value.hasSuffix("." + ptr.name) else { continue }
            let name = String(ptr.value.dropLast(ptr.name.count + 1))
            var txt: [String] = [], port: UInt16 = 0
            for r in records.reversed() where r.name == ptr.value {
                if r.type == 16 { txt = r.strings }
                if r.type == 33 { port = r.port }
            }
            let s = BonjourService(type: type, name: name, port: port, txt: BonjourService.parseTXT(txt))
            if !out.contains(where: { $0.id == s.id }) { out.append(s) }
        }
        return out
    }
}
