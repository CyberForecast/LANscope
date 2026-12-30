import Foundation

public struct PortInfo: Sendable, Hashable {
    public let port: UInt16
    public let name: String
    public let detail: String
}

public enum PortCatalog {
    public static let all: [UInt16: PortInfo] = {
        var out: [UInt16: PortInfo] = [:]
        for line in raw.split(separator: "\n") {
            let f = line.split(separator: "|").map(String.init)
            guard f.count == 3, let p = UInt16(f[0]) else { continue }
            out[p] = PortInfo(port: p, name: f[1], detail: f[2])
        }
        return out
    }()

    public static func name(_ port: UInt16) -> String { all[port]?.name ?? "Desconocido" }

    /// Los que se miran en cada equipo durante el escaneo de la red.
    public static let quick: [UInt16] = [
        21, 22, 23, 53, 80, 81, 139, 443, 445, 515, 548, 554, 631, 1400, 1883, 3389, 5000, 5001, 5555, 5900,
        7000, 8008, 8009, 8080, 8123, 8443, 9100, 32400, 62078,
    ]
    public static var common: [UInt16] { all.keys.sorted() }

    /// Puertos para despertar a equipos que ignoran el ping.
    public static let wakeup: [UInt16] = [80, 443, 445, 62078, 22]

    /// "80, 443, 8000-8100" → lista ordenada sin repetidos.
    public static func parse(_ text: String) -> [UInt16]? {
        var out = Set<UInt16>()
        for part in text.split(whereSeparator: { $0 == "," || $0 == " " || $0 == ";" }) {
            let r = part.split(separator: "-", omittingEmptySubsequences: false)
            if r.count == 1, let p = UInt16(r[0]), p > 0 { out.insert(p) }
            else if r.count == 2, let a = UInt16(r[0]), let b = UInt16(r[1]), a > 0, a <= b { out.formUnion(a...b) }
            else { return nil }
        }
        return out.isEmpty ? nil : out.sorted()
    }

    /// Dirección que se puede abrir en Safari, si el puerto suele ser web.
    public static func webURL(host: String, port: UInt16) -> URL? {
        switch port {
        case 80: return URL(string: "http://\(host)")
        case 443: return URL(string: "https://\(host)")
        case 8443, 5001, 9443, 8006, 10000, 4443, 7443: return URL(string: "https://\(host):\(port)")
        case 81, 88, 591, 3000, 5000, 8000, 8008, 8080, 8081, 8088, 8096, 8123, 8888, 8989, 7878, 9000, 9090, 9091, 32400, 19999, 1880, 3001, 8086, 5601:
            return URL(string: "http://\(host):\(port)")
        default: return nil
        }
    }

    private static let raw = """
    7|Echo|Servicio de eco antiguo
    20|FTP datos|Transferencia de archivos
    21|FTP|Transferencia de archivos sin cifrar
    22|SSH|Consola remota cifrada
    23|Telnet|Consola remota sin cifrar
    25|SMTP|Envío de correo
    53|DNS|Resolución de nombres
    79|Finger|Información de usuarios
    80|HTTP|Página web
    81|HTTP alternativo|Web de cámaras y routers
    88|Kerberos|Autenticación
    110|POP3|Recepción de correo
    111|RPCbind|Servicios RPC de Unix
    113|Ident|Identificación
    119|NNTP|Grupos de noticias
    123|NTP|Hora
    135|MSRPC|Servicios de Windows
    139|NetBIOS|Archivos compartidos de Windows
    143|IMAP|Correo
    161|SNMP|Gestión de red
    179|BGP|Rutas entre operadores
    389|LDAP|Directorio
    443|HTTPS|Página web cifrada
    445|SMB|Archivos compartidos de Windows
    465|SMTPS|Envío de correo cifrado
    500|IKE|VPN IPsec
    502|Modbus|Automatización industrial
    514|Syslog|Registro
    515|LPD|Impresora
    543|Klogin|Acceso remoto Kerberos
    548|AFP|Archivos compartidos de Mac
    554|RTSP|Vídeo de cámaras
    587|SMTP envío|Envío de correo
    631|IPP|Impresora (AirPrint)
    636|LDAPS|Directorio cifrado
    873|rsync|Copias de seguridad
    902|VMware|Virtualización
    989|FTPS datos|FTP cifrado
    990|FTPS|FTP cifrado
    993|IMAPS|Correo cifrado
    995|POP3S|Correo cifrado
    1080|SOCKS|Proxy
    1194|OpenVPN|VPN
    1400|Sonos|Altavoz Sonos
    1433|SQL Server|Base de datos de Microsoft
    1521|Oracle|Base de datos
    1701|L2TP|VPN
    1723|PPTP|VPN antigua
    1880|Node-RED|Domótica
    1883|MQTT|Mensajería de domótica
    1900|UPnP|Descubrimiento de equipos
    2049|NFS|Archivos compartidos de Unix
    2082|cPanel|Gestión de hosting
    2083|cPanel SSL|Gestión de hosting
    2222|SSH alternativo|Consola remota
    2375|Docker|API de Docker sin cifrar
    2376|Docker TLS|API de Docker
    3000|Web desarrollo|Grafana, Node y similares
    3001|Uptime Kuma|Monitorización
    3128|Squid|Proxy
    3306|MySQL|Base de datos
    3389|RDP|Escritorio remoto de Windows
    3478|STUN|Llamadas y juegos
    3689|DAAP|Música compartida
    4443|HTTPS alternativo|Web cifrada
    4840|OPC UA|Automatización industrial
    5000|UPnP / Synology|NAS, AirPlay o web
    5001|Synology SSL|NAS
    5060|SIP|Telefonía IP
    5061|SIP TLS|Telefonía IP cifrada
    5222|XMPP|Mensajería
    5353|mDNS|Bonjour
    5432|PostgreSQL|Base de datos
    5555|ADB|Depuración de Android
    5601|Kibana|Panel de datos
    5672|AMQP|Cola de mensajes
    5683|CoAP|Domótica
    5900|VNC|Pantalla compartida
    5901|VNC 1|Pantalla compartida
    5985|WinRM|Gestión de Windows
    6379|Redis|Base de datos en memoria
    6667|IRC|Chat
    6881|BitTorrent|Descargas
    7000|AirPlay|Recepción AirPlay
    7443|UniFi|Panel de red
    7547|TR-069|Gestión remota del operador
    7878|Radarr|Biblioteca de películas
    8000|HTTP 8000|Web o cámara
    8006|Proxmox|Virtualización
    8008|Chromecast|Google Cast
    8009|Chromecast TLS|Google Cast
    8080|HTTP 8080|Web alternativa
    8081|HTTP 8081|Web alternativa
    8086|InfluxDB|Base de datos de métricas
    8088|HTTP 8088|Web alternativa
    8096|Jellyfin|Servidor multimedia
    8123|Home Assistant|Domótica
    8291|MikroTik Winbox|Gestión del router
    8443|HTTPS 8443|Web cifrada alternativa
    8554|RTSP alternativo|Vídeo de cámaras
    8883|MQTT TLS|Domótica cifrada
    8888|HTTP 8888|Web alternativa
    8989|Sonarr|Biblioteca de series
    9000|Portainer|Panel de contenedores
    9090|Prometheus|Métricas
    9091|Transmission|Descargas
    9100|JetDirect|Impresora
    9200|Elasticsearch|Buscador
    9443|Portainer SSL|Panel de contenedores
    10000|Webmin|Gestión de servidor
    11211|Memcached|Caché
    19999|Netdata|Métricas
    25565|Minecraft|Servidor de juego
    27017|MongoDB|Base de datos
    32400|Plex|Servidor multimedia
    34567|DVR|Grabador de cámaras
    37777|Dahua|Cámara o grabador
    49152|UPnP dinámico|Servicio UPnP
    51820|WireGuard|VPN
    62078|iPhone/iPad|Sincronización de Apple
    """
}

public struct RiskFinding: Identifiable, Hashable, Sendable {
    public enum Level: Int, Comparable, Sendable {
        case info, medium, high
        public static func < (a: Level, b: Level) -> Bool { a.rawValue < b.rawValue }
    }
    public var id: String { "\(port)" }
    public let port: UInt16
    public let level: Level
    public let title: String
    public let advice: String
}

public enum RiskAdvisor {
    static let table: [UInt16: (RiskFinding.Level, String, String)] = [
        23: (.high, "Telnet abierto", "Manda la contraseña sin cifrar. Desactívalo en la configuración del equipo y usa SSH."),
        2375: (.high, "Docker sin cifrar", "Cualquiera en la red puede controlar ese servidor. Ciérralo o activa TLS."),
        5555: (.high, "Depuración de Android abierta", "Permite instalar apps sin permiso. Apaga la depuración por red en las opciones de desarrollador."),
        6379: (.high, "Redis accesible", "Suele ir sin contraseña. Limítalo al propio equipo."),
        27017: (.high, "MongoDB accesible", "Comprueba que pide contraseña y limita quién puede conectarse."),
        9200: (.high, "Elasticsearch accesible", "Comprueba que pide contraseña y limita quién puede conectarse."),
        11211: (.high, "Memcached accesible", "No tiene contraseña. Limítalo al propio equipo."),
        21: (.medium, "FTP abierto", "Envía usuario y contraseña sin cifrar. Mejor SFTP."),
        3389: (.medium, "Escritorio remoto activo", "Correcto si lo usas. No lo abras nunca hacia internet en el router."),
        5900: (.medium, "Pantalla compartida activa", "Ponle contraseña y no lo abras hacia internet."),
        7547: (.medium, "Gestión remota del operador", "Lo usa la compañía para configurar el router. Desde casa no hace falta."),
        554: (.medium, "Cámara con vídeo en directo", "Cambia la contraseña de fábrica de la cámara."),
        37777: (.medium, "Grabador de cámaras", "Cambia la contraseña de fábrica y actualiza el equipo."),
        34567: (.medium, "Grabador de cámaras", "Cambia la contraseña de fábrica y actualiza el equipo."),
        1883: (.medium, "MQTT sin cifrar", "Ponle usuario y contraseña al servidor de domótica."),
        1723: (.medium, "VPN PPTP", "Es un sistema antiguo y roto. Usa WireGuard u OpenVPN."),
        445: (.info, "Carpetas compartidas de Windows", "Normal en un PC o NAS. Revisa qué carpetas compartes."),
        80: (.info, "Web sin cifrar", "Normal en casa. Comprueba que no conserva la contraseña de fábrica."),
    ]

    public static func findings(ports: [UInt16]) -> [RiskFinding] {
        ports.compactMap { p in table[p].map { RiskFinding(port: p, level: $0.0, title: $0.1, advice: $0.2) } }
            .sorted { ($0.level, $1.port) > ($1.level, $0.port) }
    }
}
