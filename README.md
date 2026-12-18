# NetMap — Self-Hosted Network Discovery & L2/L3 Topology Mapper

MVP funcional de descubrimiento automático y visualización interactiva de topología de red (estilo Auvik / UniFi Topology View), construido con **Go** (`chi`, `gosnmp`, `modernc.org/sqlite`) y **React + TypeScript + Tailwind CSS + React Flow (`@xyflow/react`) + Dagre**.

---

## Arquitectura

- **Descubrimiento Base (sin credenciales):**
  - Expansión de uno o varios rangos CIDR (`192.168.1.0/24`).
  - Barrido concurrente (goroutines) con ICMP ping + fallback TCP para hosts con firewall.
  - Lectura multiplataforma de la tabla ARP y resolución de fabricante por OUI (MAC).
  - Resolución de hostname vía DNS inverso (`net.LookupAddr`), NetBIOS (`UDP/137`) y mDNS (`UDP/5353`).
  - Sondeo ligero de puertos (`22, 53, 80, 161, 443, 445, 3389, 8080, 9100`) e inferencia de `device_type` (`router`, `switch`, `server`, `workstation`, `printer`, `camera`, `unknown`).
  - Topología lógica `l3_inferred` hacia el *default gateway* cuando no hay SNMP.
- **Descubrimiento Profundo (SNMPv2c / SNMPv3 opcional):**
  - Consulta `System MIB` (`sysName`, `sysDescr`, `sysObjectID`), `IF-MIB` (estado y velocidad de interfaces), `LLDP-MIB` / `CISCO-CDP-MIB` (`l2_lldp` con puerto origen y destino) y `BRIDGE-MIB` / `Q-BRIDGE-MIB` (`l2_mac` para asociar endpoints al puerto físico del switch).
- **Persistencia y Tiempo Real:**
  - SQLite (`netmap.db`) con tablas `scans`, `devices` y `links`.
  - Eventos en tiempo real vía **SSE** (`GET /api/events`).

---

## Requisitos

- **Go** 1.22+
- **Node.js** 20+ y **npm**

---

## Cómo ejecutar en local

### 1. Backend (Go)

**Modo Mock (recomendado para probar el mapa visual sin depender de la red física):**

```bash
go run ./cmd/server --mock
```

**Modo Real (escaneo de tu red local):**

```bash
go run ./cmd/server --addr :8080 --db netmap.db
```

El servidor expone la API REST y SSE en `http://localhost:8080`.

### 2. Frontend (React + Vite)

En otra terminal:

```bash
cd web
npm install
npm run dev
```

Abre `http://localhost:5173` en tu navegador (el proxy de Vite reenvía `/api/*` automáticamente a `http://localhost:8080`).

---

## Endpoints REST

| Método | Ruta | Descripción |
| :--- | :--- | :--- |
| `GET` | `/api/health` | Estado del servicio, modo mock y si hay un escaneo activo |
| `POST` | `/api/scans` | Inicia un escaneo (`{ "cidrs": ["192.168.1.0/24"], "snmp": { ... } }`) |
| `GET` | `/api/scans/latest` | Último escaneo registrado |
| `GET` | `/api/topology` | Nodos y enlaces formateados para React Flow |
| `GET` | `/api/devices/:id` | Detalles del equipo, interfaces, vecinos LLDP/CDP y enlaces |
| `GET` | `/api/events` | Stream SSE de progreso y nodos descubiertos en tiempo real |

---

## Pruebas y Build

```bash
# Tests unitarios y de integración HTTP (Go)
go test -v ./...

# Build de producción del frontend
cd web && npm run build
```

---

## Despliegue en Raspberry Pi (binario único)

El backend soporta incrustar `web/dist` dentro del binario de Go usando `-tags embedweb`, de modo que no necesitas instalar Node.js en la Raspberry Pi:

```bash
# 1. Compilar el frontend
cd web && npm install && npm run build && cd ..

# 2. Compilar binario único para Linux ARM64 (Raspberry Pi OS 64-bit)
#    (En 32-bit usar GOARCH=arm GOARM=7)
GOOS=linux GOARCH=arm64 go build -tags embedweb -ldflags="-s -w" -o netmap ./cmd/server

# 3. Copiar a la Raspberry Pi e iniciar
scp netmap <usuario>@<ip-raspberry>:~/netmap/
ssh <usuario>@<ip-raspberry> "chmod +x ~/netmap/netmap && ~/netmap/netmap --addr :8090 --db ~/netmap/netmap.db"
```

También se incluye una plantilla de servicio en [deploy/netmap.service](deploy/netmap.service) para ejecutarlo como demonio con `systemd`.

