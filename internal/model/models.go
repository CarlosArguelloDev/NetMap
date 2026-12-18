// Package model defines domain entities and API/SSE DTOs shared across NetMap.
package model

import "time"

// DeviceType categorizes discovered network endpoints and infrastructure devices.
type DeviceType string

const (
	DeviceRouter      DeviceType = "router"
	DeviceSwitch      DeviceType = "switch"
	DeviceServer      DeviceType = "server"
	DeviceWorkstation DeviceType = "workstation"
	DevicePrinter     DeviceType = "printer"
	DeviceCamera      DeviceType = "camera"
	DeviceUnknown     DeviceType = "unknown"
)

// DeviceStatus represents reachability health of a device.
type DeviceStatus string

const (
	StatusOnline   DeviceStatus = "online"
	StatusDegraded DeviceStatus = "degraded"
	StatusOffline  DeviceStatus = "offline"
)

// LinkType indicates how a topology edge between two devices was discovered.
type LinkType string

const (
	LinkL2LLDP     LinkType = "l2_lldp"
	LinkL2MAC      LinkType = "l2_mac"
	LinkL3Inferred LinkType = "l3_inferred"
)

// InterfaceInfo describes a network interface retrieved via IF-MIB.
type InterfaceInfo struct {
	Index     int    `json:"index"`
	Name      string `json:"name"`
	Status    string `json:"status"`
	SpeedMbps uint64 `json:"speed_mbps"`
}

// NeighborInfo describes an L2 neighbor learned via LLDP or CDP.
type NeighborInfo struct {
	LocalPort    string `json:"local_port"`
	RemoteDevice string `json:"remote_device"`
	RemotePort   string `json:"remote_port"`
	RemoteIP     string `json:"remote_ip,omitempty"`
	RemoteMAC    string `json:"remote_mac,omitempty"`
	Protocol     string `json:"protocol"` // "lldp" or "cdp"
}

// Device represents a discovered network device stored in SQLite and returned by the API.
type Device struct {
	ID          string          `json:"id"`
	IP          string          `json:"ip"`
	MAC         string          `json:"mac"`
	Vendor      string          `json:"vendor"`
	Hostname    string          `json:"hostname"`
	DeviceType  DeviceType      `json:"device_type"`
	Status      DeviceStatus    `json:"status"`
	OpenPorts   []int           `json:"open_ports"`
	LatencyMs   float64         `json:"latency_ms"`
	SNMPEnabled bool            `json:"snmp_enabled"`
	SysName     string          `json:"sys_name,omitempty"`
	SysDescr    string          `json:"sys_descr,omitempty"`
	SysObjectID string          `json:"sys_object_id,omitempty"`
	Interfaces  []InterfaceInfo `json:"interfaces"`
	Neighbors   []NeighborInfo  `json:"neighbors"`
	LastSeen    time.Time       `json:"last_seen"`
}

// Link represents a directed/undirected topology connection between two devices.
type Link struct {
	ID         string   `json:"id"`
	SourceID   string   `json:"source_id"`
	TargetID   string   `json:"target_id"`
	SourcePort string   `json:"source_port"`
	TargetPort string   `json:"target_port"`
	LinkType   LinkType `json:"link_type"`
}

// Scan represents a network discovery job execution.
type Scan struct {
	ID              string     `json:"id"`
	CIDRs           []string   `json:"cidrs"`
	Status          string     `json:"status"` // "running", "completed", "failed"
	SNMPEnabled     bool       `json:"snmp_enabled"`
	TotalHosts      int        `json:"total_hosts"`
	ScannedHosts    int        `json:"scanned_hosts"`
	DiscoveredCount int        `json:"discovered_count"`
	ErrorMessage    string     `json:"error_message,omitempty"`
	StartedAt       time.Time  `json:"started_at"`
	FinishedAt      *time.Time `json:"finished_at,omitempty"`
}

// SNMPConfig contains optional SNMPv2c or SNMPv3 credentials for deep switch discovery.
type SNMPConfig struct {
	Enabled        bool   `json:"enabled"`
	Version        string `json:"version"` // "2c" or "3"
	Port           uint16 `json:"port"`
	Community      string `json:"community,omitempty"`
	Username       string `json:"username,omitempty"`
	SecLevel       string `json:"sec_level,omitempty"`       // "noAuthNoPriv", "authNoPriv", "authPriv"
	AuthProtocol   string `json:"auth_protocol,omitempty"`   // "MD5", "SHA", "SHA256"
	AuthPassphrase string `json:"auth_passphrase,omitempty"`
	PrivProtocol   string `json:"priv_protocol,omitempty"`   // "DES", "AES", "AES256"
	PrivPassphrase string `json:"priv_passphrase,omitempty"`
}

// ScanRequest is the payload accepted by POST /api/scans.
type ScanRequest struct {
	CIDRs []string   `json:"cidrs"`
	SNMP  SNMPConfig `json:"snmp"`
}

// TopologyNode is formatted for direct consumption by React Flow.
type TopologyNode struct {
	ID       string         `json:"id"`
	Type     string         `json:"type"`
	Position map[string]int `json:"position"`
	Data     Device         `json:"data"`
}

// TopologyEdge is formatted for direct consumption by React Flow.
type TopologyEdge struct {
	ID     string   `json:"id"`
	Source string   `json:"source"`
	Target string   `json:"target"`
	Type   string   `json:"type"`
	Data   LinkData `json:"data"`
}

// LinkData carries port and discovery-method metadata on a React Flow edge.
type LinkData struct {
	SourcePort string   `json:"source_port"`
	TargetPort string   `json:"target_port"`
	LinkType   LinkType `json:"link_type"`
}

// TopologyMeta provides summary metadata for the topology payload.
type TopologyMeta struct {
	MockMode       bool     `json:"mock_mode"`
	DeviceCount    int      `json:"device_count"`
	LinkCount      int      `json:"link_count"`
	ScanRunning    bool     `json:"scan_running"`
	SuggestedCIDRs []string `json:"suggested_cidrs,omitempty"`
}

// TopologyResponse is returned by GET /api/topology.
type TopologyResponse struct {
	Nodes []TopologyNode `json:"nodes"`
	Edges []TopologyEdge `json:"edges"`
	Meta  TopologyMeta   `json:"meta"`
}

// DeviceDetailResponse is returned by GET /api/devices/:id.
type DeviceDetailResponse struct {
	Device Device `json:"device"`
	Links  []Link `json:"links"`
}

// SSEEvent is broadcast to connected clients via GET /api/events.
type SSEEvent struct {
	Type    string `json:"type"`
	Payload any    `json:"payload"`
}
