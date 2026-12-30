import Foundation

/// Deduce qué es cada equipo a partir de lo que anuncia, sus puertos y su fabricante.
public enum Identifier {
    public static func kind(_ f: HostFinding, vendor: String?) -> DeviceKind {
        if f.isGateway { return .router }
        if f.isSelf { return .phone }
        let types = Set(f.bonjour.map { $0.type.split(separator: ".").first.map(String.init) ?? $0.type })
        let ports = Set(f.services.map(\.port))
        let model = (f.model ?? "").lowercased()
        let upnpType = (f.upnp?.deviceType ?? "").lowercased()
        let text = [f.name, f.hostname, f.model, f.upnp?.manufacturer, f.webTitle, f.webServer, f.snmpDescr, f.upnpServer, vendor]
            .compactMap { $0?.lowercased() }.joined(separator: " ") + " " + f.services.compactMap { $0.banner?.lowercased() }.joined(separator: " ")
        func has(_ words: String...) -> Bool { words.contains { text.contains($0) } }

        // 1. Modelos de Apple, inequívocos.
        for (prefix, kind) in [("iphone", DeviceKind.phone), ("ipad", .tablet), ("watch", .watch), ("appletv", .tv), ("audioaccessory", .speaker), ("macbook", .computer), ("imac", .computer), ("macmini", .computer), ("macpro", .computer), ("mac1", .computer), ("mac2", .computer)] where model.hasPrefix(prefix) { return kind }
        // 2. Servicios anunciados.
        if upnpType.contains("internetgateway") || upnpType.contains("wlanaccesspoint") || has("access point", "repetidor", "repeater", "range extender") { return .network }
        if types.contains("_ipp") || types.contains("_ipps") || types.contains("_printer") || types.contains("_pdl-datastream") || upnpType.contains("printer") || ports.contains(9100) { return .printer }
        if types.contains("_sonos") || ports.contains(1400) || has("homepod", "sonos", "echo dot", "google home", "nest mini", "soundbar") { return .speaker }
        if types.contains("_androidtvremote2") || types.contains("_amzn-wplay") || has("bravia", "webos", "tizen", "chromecast", "roku", "fire tv", "[tv]", "smart tv", "apple tv", "vizio") || upnpType.contains("tvdevice") { return .tv }
        if types.contains("_axis-video") || types.contains("_rtsp") || ports.contains(554) || ports.contains(37777) || has("camera", "cámara", "hikvision", "dahua", "reolink", "ipcam") { return .camera }
        if has("synology", "qnap", "diskstation", "truenas", "mycloud", "readynas", "asustor") { return .nas }
        if types.contains("_nintendo") || has("playstation", "xbox", "nintendo", "ps5", "ps4", "sony interactive") { return .console }
        if types.contains("_hue") || has("philips hue", "yeelight", "lifx", "signify", "nanoleaf", "wled") { return .light }
        if types.contains("_home-assistant") || ports.contains(8123) || types.contains("_hap") || types.contains("_matter") || types.contains("_esphomelib") || types.contains("_shelly") || has("shelly", "espressif", "tuya", "tasmota", "sonoff", "esp_", "tp-link smart", "kasa", "roborock", "roomba", "irobot") { return .iot }
        if types.contains("_googlecast") { return model.contains("home") || model.contains("nest") || model.contains("audio") ? .speaker : .tv }
        if has("iphone", "galaxy", "android", "pixel", "redmi", "xiaomi-", "oneplus", "huawei-p", "móvil") { return .phone }
        if has("ipad", "tablet") { return .tablet }
        if ports.contains(62078) || types.contains("_apple-mobdev2") { return .phone }
        if has("macbook", "imac", "windows", "laptop", "desktop-", "portatil", "portátil", "-pc") || types.contains("_workstation") || ports.contains(3389) || types.contains("_rfb") || ports.contains(445) || ports.contains(548) || f.netbios != nil { return .computer }
        if ports.contains(32400) || has("proxmox", "ubuntu", "debian", "raspberry", "raspi", "openssh", "nginx", "apache") || (ports.contains(22) && ports.count >= 2) { return .server }
        if has("tp-link", "ubiquiti", "mikrotik", "netgear", "zyxel", "cisco", "aruba", "unifi", "switch") || ports.contains(23) { return .network }
        if types.contains("_airplay") || types.contains("_raop") { return .tv }
        return .unknown
    }

    static func facts(_ f: HostFinding) -> [String: String] {
        var out: [String: String] = [:]
        out["Detectado por"] = f.methods.sorted().joined(separator: ", ")
        if let t = f.ttl, !f.isSelf { out["Sistema probable"] = t > 128 ? "Equipo de red (TTL \(t))" : t > 64 ? "Windows (TTL \(t))" : "Apple, Android o Linux (TTL \(t))" }
        if let v = f.webTitle { out["Título de su web"] = v }
        if let v = f.webServer { out["Servidor web"] = v }
        if let v = f.netbios?.group { out["Grupo de trabajo"] = v }
        if let v = f.netbios?.name { out["Nombre NetBIOS"] = v }
        if let v = f.dnsName { out["Nombre en el router"] = v }
        if let v = f.snmpDescr { out["Descripción SNMP"] = String(v.prefix(200)) }
        if let v = f.upnpServer { out["Software UPnP"] = v }
        if !f.ipv6.isEmpty { out["IPv6"] = f.ipv6.sorted().joined(separator: "\n") }
        return out
    }

    /// Nombre comprensible de un tipo de servicio Bonjour.
    public static func serviceName(_ type: String) -> String {
        let key = type.split(separator: ".").first.map(String.init) ?? type
        return bonjourNames[key] ?? key.trimmingCharacters(in: CharacterSet(charactersIn: "_"))
    }

    public static let bonjourNames: [String: String] = [
        "_airplay": "AirPlay", "_raop": "Audio AirPlay", "_companion-link": "Continuidad de Apple", "_homekit": "Casa (HomeKit)",
        "_hap": "Accesorio HomeKit", "_googlecast": "Google Cast", "_spotify-connect": "Spotify Connect", "_sonos": "Sonos",
        "_ipp": "Impresión (AirPrint)", "_ipps": "Impresión segura", "_printer": "Impresora", "_pdl-datastream": "Impresora (JetDirect)",
        "_scanner": "Escáner", "_uscan": "Escáner (AirScan)", "_uscans": "Escáner seguro", "_smb": "Carpetas compartidas", "_afpovertcp": "Carpetas compartidas de Mac",
        "_nfs": "Archivos NFS", "_ssh": "Consola SSH", "_sftp-ssh": "Archivos por SSH", "_rfb": "Pantalla compartida", "_http": "Página web",
        "_https": "Página web segura", "_workstation": "Ordenador Linux", "_device-info": "Información del equipo", "_androidtvremote2": "Android TV",
        "_amzn-wplay": "Amazon Fire TV", "_hue": "Philips Hue", "_home-assistant": "Home Assistant", "_esphomelib": "ESPHome", "_shelly": "Shelly",
        "_matter": "Matter", "_matterc": "Matter (por configurar)", "_meshcop": "Thread", "_mqtt": "MQTT", "_plexmediasvr": "Plex", "_apple-mobdev2": "iPhone o iPad", "_sleep-proxy": "Reposo de Apple",
        "_rdlink": "Conexión rápida de Apple", "_remotepairing": "Desarrollo Apple", "_daap": "Música compartida", "_ftp": "FTP", "_telnet": "Telnet", "_rtsp": "Vídeo en directo",
        "_axis-video": "Cámara Axis", "_nvstream": "NVIDIA GameStream", "_adb": "Depuración Android", "_adisk": "Time Machine", "_touch-able": "Mando de Apple", "_airport": "AirPort",
    ]
}
