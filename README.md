# LANscope

App de iPhone para ver qué hay conectado a tu red, comprobar servicios y vigilar webs y equipos. Escrita en Swift y SwiftUI, sin dependencias. Se instala con [xtool](https://xtool.sh), sin necesidad de Xcode ni de Mac.

Requiere iOS 17 o posterior.

## Qué hace

| Sección | Contenido |
|---|---|
| **Red** | Escaneo de la wifi, nombre, IP, MAC, fabricante, tipo, latencia y servicios de cada equipo. Búsqueda, filtros, favoritos, notas. |
| **Monitor** | Webs, IP, puertos y DNS que añadas tú. Un botón los comprueba todos: estado, tiempo, disponibilidad y caducidad del certificado. |
| **Herramientas** | Diagnóstico, velocidad, ping, traceroute, puertos, seguridad, Bonjour, Wake-on-LAN, SNMP, web y certificado, DNS, comparador de DNS, whois, información de IP, subredes y fabricante por MAC. |
| **Historial** | Equipos nuevos, desconexiones, cambios de IP, caídas, escaneos anteriores y varias redes por separado. |
| **Ajustes** | Opciones de escaneo, avisos y exportación a CSV y JSON. |

## Instalar en el iPhone desde Windows

### 1. Preparar Windows (una vez)

1. En PowerShell como administrador: `wsl --install -d Ubuntu`. Reinicia.
2. Instala iTunes y comprueba que reconoce el iPhone conectado por cable.
3. Descarga **Xcode 27.1** (`.xip`) desde <https://developer.apple.com/download/all/?q=Xcode>. Hace falta un Apple ID, gratuito. Ocupa varios GB.

### 2. Preparar Ubuntu (una vez)

Instala Swift 6.4 siguiendo <https://swift.org/install/linux> y después:

```bash
sudo apt-get update && sudo apt-get install -y usbmuxd libimobiledevice-utils git
curl -fL "https://github.com/xtool-org/xtool/releases/latest/download/xtool-$(uname -m).AppImage" -o xtool
chmod +x xtool && sudo mv xtool /usr/local/bin/
xtool setup
```

`xtool setup` pide el Apple ID y la ruta del `.xip` (por ejemplo `/mnt/c/Users/TU_USUARIO/Downloads/Xcode_27.1.xip`). Con un Apple ID gratuito se elige la opción *Password*. xtool usa para eso una API privada de Apple y recomienda, por prudencia, un Apple ID secundario.

### 3. Conectar el iPhone con Ubuntu

En Windows, `ipconfig` muestra la IP del adaptador `vEthernet (WSL…)`. Con ella, en PowerShell como administrador (cambia la IP y, si es distinto, el nombre del adaptador):

```powershell
$wsl = "172.22.32.1"
New-NetFirewallRule -DisplayName "WSL iPhone" -Direction Inbound -Protocol TCP -LocalPort 27015 -InterfaceAlias "vEthernet (WSL (Hyper-V firewall))" -Action Allow
netsh interface portproxy set v4tov4 listenport=27015 connectaddress=127.0.0.1 connectport=27015 listenaddress=$wsl
```

En Ubuntu:

```bash
export USBMUXD_SOCKET_ADDRESS="$(ip route list default | awk '{print $3}'):27015"
ideviceinfo   # debe mostrar los datos del iPhone
```

La IP puede cambiar al reiniciar Windows; en ese caso repite la línea de `netsh`.

### 4. Compilar e instalar

```bash
git clone https://github.com/S3RGI09/LANscope.git && cd LANscope
xtool dev
```

La primera vez, en el iPhone:

1. Ajustes → Privacidad y seguridad → **Modo de desarrollador** → activar.
2. Ajustes → General → **VPN y gestión de dispositivos** → confiar en tu Apple ID.
3. Abre LANscope, pulsa «Escanear la red» y **acepta el permiso de red local**.

Con un Apple ID gratuito la app deja de abrirse a los 7 días. Se arregla volviendo a ejecutar `xtool dev`; el historial se conserva si no borras la app.

## Lo que iOS no permite

- **MAC de los demás equipos.** Apple oculta la tabla ARP. La app consigue la MAC solo si el equipo la anuncia (NetBIOS, Bonjour, UPnP, IPv6) o si el router la da por SNMP. En el resto se puede escribir a mano.
- **Nombre de la wifi, multicast y difusión.** Necesitan permisos que Apple no da a cuentas gratuitas. La app pregunta a los equipos de uno en uno, y Wake-on-LAN no siempre llega.
- **Vigilancia continua en segundo plano.** iOS decide cuándo despierta a la app, si lo hace.

## Estructura

```
Sources/LANscopeCore   Motor de red e historial, sin interfaz. Compila también en Linux.
Sources/LANscope       App: State (datos y procesos), Views (pantallas), Tools (herramientas)
Tests                  Pruebas del motor
Info.plist, xtool.yml  Permisos y configuración de xtool
```

La base de fabricantes (`oui.txt`) procede del registro público del IEEE.

Usa el escáner solo en redes tuyas o con permiso de su dueño.
