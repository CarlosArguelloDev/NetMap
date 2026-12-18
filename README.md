# NetMap — Self-Hosted Network Discovery & L2/L3 Topology Mapper

Herramienta web *self-hosted* de descubrimiento automático y mapeo interactivo de topología de red (estilo Auvik / UniFi Topology View), construida en **Go** y **React + TypeScript + Tailwind CSS + React Flow (`@xyflow/react`) + Dagre**.

Funciona **sin requerir dominio, WMI ni SSH**, y escala automáticamente a descubrimiento Capa 2 cuando hay **SNMP** disponible.

---

## Stack Tecnológico

- **Backend & Scanner (Go):** `net/http` + `chi`, concurrencia con goroutines, `gosnmp` (SNMPv2c y SNMPv3) y SQLite (`modernc.org/sqlite` en modo WAL).
- **Frontend (React + TypeScript):** Vite, Tailwind CSS v4, `@xyflow/react` (`React Flow`), `@dagrejs/dagre` y `lucide-react`.
- **Empaquetado opcional en binario único:** `-tags embedweb` incrusta `web/dist` dentro del binario de Go (`embed.FS`).

---

## Motor de Descubrimiento (2 Niveles)

### 1. Descubrimiento Base (redes abiertas / sin credenciales)
- **Múltiples rangos CIDR / VLANs:** acepta uno o varios rangos separados por coma (ej. `192.168.1.0/24, 192.168.16.0/24`).
- **Barrido concurrente:** ICMP ping (con validación estricta de `TTL=`) y fallback TCP (`80, 443, 22, 445, 3389`) para equipos con ICMP filtrado, midiendo latencia en milisegundos.
- **Identificación de equipos:**
  - Lectura multiplataforma de tabla ARP (`arp -a`, `/proc/net/arp`, `arp -an`) y lookup de fabricante por **OUI** (primeros 3 bytes de la MAC).
  - Resolución de hostname vía **DNS inverso** (`net.LookupAddr`), **NetBIOS** (`UDP/137`) y **mDNS** (`UDP/5353`).
  - Sondeo ligero de puertos (`22, 53, 80, 161, 443, 445, 554, 3389, 8080, 9100`) y fingerprinting HTTP (`Server`, `WWW-Authenticate`, `<title>`) para clasificar `device_type` (`router`, `switch`, `server`, `workstation`, `printer`, `camera`, `unknown`).
- **Topología L3 inferida (`l3_inferred`):** agrupa equipos por subred `/24` y los enlaza hacia sus gateways locales y el *default gateway* detectado.

### 2. Descubrimiento Profundo (Switches administrables con SNMP — opcional)
- Soporta **SNMPv2c** (comunidad de solo lectura) y **SNMPv3** (`noAuthNoPriv`, `authNoPriv`, `authPriv` con MD5/SHA/SHA256 y DES/AES/AES256).
- Extrae `System MIB` (`sysName`, `sysDescr`, `sysObjectID`), tabla de interfaces (`IF-MIB`: estado `up`/`down` y velocidad), vecinos L2 vía **LLDP-MIB** / **CISCO-CDP-MIB** (`l2_lldp` con puerto origen y destino, ej. `Gi0/24 ↔ Gi0/1`) y tabla MAC vía **BRIDGE-MIB / Q-BRIDGE-MIB** (`l2_mac` para asociar endpoints al puerto físico del switch).

---

## Interfaz de Usuario

- **Canvas interactivo minimalista:** cuadrícula de puntos, nodos personalizados con ícono por tipo, punto de estado (`online` / `degraded` / `offline`), etiqueta de puertos en enlaces LLDP/CDP, controles de zoom y minimapa.
- **Auto-layout jerárquico compacto:** organiza routers arriba, switches en medio y agrupa nodos hoja numerosos en una cuadrícula ordenada para mantener la legibilidad en redes grandes.
- **Barra superior y filtros:** entrada de rangos CIDR, modal de configuración SNMP opcional, búsqueda rápida (IP, MAC, nombre o fabricante), filtro por tipo de dispositivo, filtro dinámico por VLAN/subred `/24`, botón **Limpiar** y actualizaciones en tiempo real por **SSE**.
- **Inspector lateral derecho:** muestra IP, MAC, fabricante, latencia, puertos abiertos, banner/sistema, tabla de interfaces SNMP, vecinos LLDP/CDP y enlaces navegables.

---

## Estructura del Proyecto

```text
├── cmd/server/          # Entrypoint HTTP + flags (--addr, --db, --mock, --static)
├── internal/
│   ├── api/             # Router chi, handlers REST y broker SSE (/api/events)
│   ├── db/              # Persistencia SQLite (scans, devices, links) y tests
│   ├── model/           # Modelos de dominio y DTOs para React Flow
│   └── scanner/         # Motor de descubrimiento base, SNMP, OUI, ARP, mock y tests
├── deploy/              # Plantilla de unidad systemd (netmap.service)
└── web/                 # Frontend React + TypeScript + Tailwind + React Flow + embed.go
```

---

## Ejecución en Local

### Requisitos
- **Go** 1.22+
- **Node.js** 20+ y **npm**

### 1. Backend (Go)

**Modo Mock (datos de ejemplo para probar el mapa sin depender de la red física):**

```bash
go run ./cmd/server --mock
```

**Modo Real (escaneo de tu red local):**

```bash
go run ./cmd/server --addr :8080 --db netmap.db
```

Flags disponibles:
- `--addr`: dirección y puerto HTTP (por defecto `:8080`).
- `--db`: ruta al archivo SQLite (por defecto `netmap.db`).
- `--mock`: inicia con una topología simulada y escaneos progresivos de prueba.
- `--static`: ruta opcional a un directorio estático (ej. `./web/dist`) si no se compila con `-tags embedweb`.

### 2. Frontend (React + Vite)

En otra terminal:

```bash
cd web
npm install
npm run dev
```

Abre `http://localhost:5173` en tu navegador (el proxy de Vite reenvía `/api/*` automáticamente a `http://localhost:8080`).

---

## API REST & SSE

| Método | Ruta | Descripción |
| :--- | :--- | :--- |
| `GET` | `/api/health` | Estado del servicio, modo mock y si hay un escaneo activo |
| `POST` | `/api/scans` | Inicia un escaneo (`{ "cidrs": ["192.168.1.0/24"], "snmp": { ... } }`) |
| `GET` | `/api/scans/latest` | Último escaneo registrado |
| `GET` | `/api/topology` | Nodos y enlaces listos para React Flow + subredes locales sugeridas |
| `DELETE` | `/api/topology` | Vacía los nodos y enlaces almacenados en la base de datos |
| `GET` | `/api/devices/:id` | Detalles completos del equipo, interfaces, vecinos LLDP/CDP y enlaces |
| `GET` | `/api/events` | Stream **SSE** con progreso del escaneo y equipos descubiertos en tiempo real |

---

## Despliegue en Raspberry Pi / Linux (Binario Único)

Compila el frontend e incrústalo dentro de un binario estático para Linux ARM64 (sin necesidad de Node.js en el servidor destino):

```bash
# 1. Compilar el frontend
cd web && npm install && npm run build && cd ..

# 2. Compilar binario único para Linux ARM64 (Raspberry Pi OS 64-bit)
#    (Para 32-bit usar: GOOS=linux GOARCH=arm GOARM=7)
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -tags embedweb -ldflags="-s -w" -o netmap ./cmd/server

# 3. Copiar y ejecutar en la Raspberry Pi
scp netmap <usuario>@<ip-raspberry>:~/netmap/
ssh <usuario>@<ip-raspberry> "chmod +x ~/netmap/netmap && ~/netmap/netmap --addr :8090 --db ~/netmap/netmap.db"
```

Para dejarlo corriendo como servicio persistente, revisa la plantilla en [deploy/netmap.service](deploy/netmap.service).

---

## Pruebas y Build

```bash
# Pruebas unitarias y de integración HTTP (Go)
go test -v ./...

# Build de producción del frontend
cd web && npm run build
```
