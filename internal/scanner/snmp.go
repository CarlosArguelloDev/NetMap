package scanner

import (
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"netmap/internal/model"

	"github.com/gosnmp/gosnmp"
)

const (
	oidSysDescr    = "1.3.6.1.2.1.1.1.0"
	oidSysObjectID = "1.3.6.1.2.1.1.2.0"
	oidSysName     = "1.3.6.1.2.1.1.5.0"

	oidIfDescr      = "1.3.6.1.2.1.2.2.1.2"
	oidIfSpeed      = "1.3.6.1.2.1.2.2.1.5"
	oidIfOperStatus = "1.3.6.1.2.1.2.2.1.8"
	oidIfName       = "1.3.6.1.2.1.31.1.1.1.1"
	oidIfHighSpeed  = "1.3.6.1.2.1.31.1.1.1.15"

	oidLLDPLocPortID      = "1.0.8802.1.1.2.1.3.7.1.3"
	oidLLDPLocPortDesc    = "1.0.8802.1.1.2.1.3.7.1.4"
	oidLLDPRemChassisID   = "1.0.8802.1.1.2.1.4.1.1.5"
	oidLLDPRemPortID      = "1.0.8802.1.1.2.1.4.1.1.7"
	oidLLDPRemPortDesc    = "1.0.8802.1.1.2.1.4.1.1.8"
	oidLLDPRemSysName     = "1.0.8802.1.1.2.1.4.1.1.9"
	oidLLDPRemManAddrIfId = "1.0.8802.1.1.2.1.4.2.1.4"

	oidCDPAddress    = "1.3.6.1.4.1.9.9.23.1.2.1.1.4"
	oidCDPDeviceID   = "1.3.6.1.4.1.9.9.23.1.2.1.1.6"
	oidCDPDevicePort = "1.3.6.1.4.1.9.9.23.1.2.1.1.7"

	oidDot1dBasePortIfIndex = "1.3.6.1.2.1.17.1.4.1.2"
	oidDot1dTpFdbAddress    = "1.3.6.1.2.1.17.4.3.1.1"
	oidDot1dTpFdbPort       = "1.3.6.1.2.1.17.4.3.1.2"
	oidDot1qTpFdbPort       = "1.3.6.1.2.1.17.7.1.2.2.1.2"
)

// SNMPResult holds deep discovery data extracted from a managed device via SNMP.
type SNMPResult struct {
	SysName     string
	SysDescr    string
	SysObjectID string
	Interfaces  []model.InterfaceInfo
	Neighbors   []model.NeighborInfo
	MACTable    map[string]string // Normalized MAC -> local interface name
}

// QuerySNMP connects to ip using SNMPv2c or SNMPv3 and collects system, IF-MIB, LLDP, CDP, and BRIDGE-MIB tables.
func QuerySNMP(ctx context.Context, ip string, cfg model.SNMPConfig) (*SNMPResult, error) {
	if !cfg.Enabled {
		return nil, fmt.Errorf("snmp disabled")
	}

	client := buildGoSNMP(ctx, ip, cfg)
	if err := client.Connect(); err != nil {
		return nil, err
	}
	defer client.Conn.Close()

	pkt, err := client.Get([]string{oidSysDescr, oidSysObjectID, oidSysName})
	if err != nil {
		return nil, err
	}

	res := &SNMPResult{
		Interfaces: []model.InterfaceInfo{},
		Neighbors:  []model.NeighborInfo{},
		MACTable:   make(map[string]string),
	}

	for _, v := range pkt.Variables {
		switch strings.TrimPrefix(v.Name, ".") {
		case oidSysDescr:
			res.SysDescr = pduString(v)
		case oidSysObjectID:
			res.SysObjectID = pduString(v)
		case oidSysName:
			res.SysName = pduString(v)
		}
	}

	// IF-MIB: Interfaces, operational status, speed
	ifMap := make(map[int]*model.InterfaceInfo)
	ensureIf := func(idx int) *model.InterfaceInfo {
		if info, ok := ifMap[idx]; ok {
			return info
		}
		info := &model.InterfaceInfo{Index: idx, Name: fmt.Sprintf("if%d", idx), Status: "unknown"}
		ifMap[idx] = info
		return info
	}

	_ = walkTable(client, oidIfDescr, func(pdu gosnmp.SnmpPDU) {
		if idx, ok := lastOIDInt(pdu.Name); ok {
			if name := pduString(pdu); name != "" {
				ensureIf(idx).Name = name
			}
		}
	})
	_ = walkTable(client, oidIfName, func(pdu gosnmp.SnmpPDU) {
		if idx, ok := lastOIDInt(pdu.Name); ok {
			if name := pduString(pdu); name != "" {
				ensureIf(idx).Name = name
			}
		}
	})
	_ = walkTable(client, oidIfOperStatus, func(pdu gosnmp.SnmpPDU) {
		if idx, ok := lastOIDInt(pdu.Name); ok {
			switch gosnmp.ToBigInt(pdu.Value).Int64() {
			case 1:
				ensureIf(idx).Status = "up"
			case 2:
				ensureIf(idx).Status = "down"
			default:
				ensureIf(idx).Status = "testing"
			}
		}
	})
	_ = walkTable(client, oidIfSpeed, func(pdu gosnmp.SnmpPDU) {
		if idx, ok := lastOIDInt(pdu.Name); ok {
			bps := gosnmp.ToBigInt(pdu.Value).Uint64()
			if bps > 0 {
				ensureIf(idx).SpeedMbps = bps / 1_000_000
			}
		}
	})
	_ = walkTable(client, oidIfHighSpeed, func(pdu gosnmp.SnmpPDU) {
		if idx, ok := lastOIDInt(pdu.Name); ok {
			mbps := gosnmp.ToBigInt(pdu.Value).Uint64()
			if mbps > 0 {
				ensureIf(idx).SpeedMbps = mbps
			}
		}
	})

	for idx := 1; idx <= len(ifMap)+64; idx++ {
		if info, ok := ifMap[idx]; ok {
			res.Interfaces = append(res.Interfaces, *info)
		}
	}
	if len(res.Interfaces) < len(ifMap) {
		// Append any sparse high interface indices (e.g. VLAN/SVI indices)
		seen := make(map[int]bool, len(res.Interfaces))
		for _, iface := range res.Interfaces {
			seen[iface.Index] = true
		}
		for idx, info := range ifMap {
			if !seen[idx] {
				res.Interfaces = append(res.Interfaces, *info)
			}
		}
	}

	// LLDP-MIB
	localPorts := make(map[int]string)
	_ = walkTable(client, oidLLDPLocPortID, func(pdu gosnmp.SnmpPDU) {
		if portNum, ok := lastOIDInt(pdu.Name); ok {
			localPorts[portNum] = pduString(pdu)
		}
	})
	_ = walkTable(client, oidLLDPLocPortDesc, func(pdu gosnmp.SnmpPDU) {
		if portNum, ok := lastOIDInt(pdu.Name); ok && localPorts[portNum] == "" {
			localPorts[portNum] = pduString(pdu)
		}
	})

	type lldpEntry struct {
		localPortNum int
		remoteName   string
		remotePort   string
		remoteMAC    string
		remoteIP     string
	}
	lldpNeighbors := make(map[string]*lldpEntry) // keyed by "<localPortNum>.<remIndex>"
	getLLDPEntry := func(oid string) (*lldpEntry, bool) {
		parts := strings.Split(strings.TrimPrefix(oid, "."), ".")
		if len(parts) < 3 {
			return nil, false
		}
		locNum, err1 := strconv.Atoi(parts[len(parts)-2])
		remIdx := parts[len(parts)-1]
		if err1 != nil {
			return nil, false
		}
		key := fmt.Sprintf("%d.%s", locNum, remIdx)
		e, ok := lldpNeighbors[key]
		if !ok {
			e = &lldpEntry{localPortNum: locNum}
			lldpNeighbors[key] = e
		}
		return e, true
	}

	_ = walkTable(client, oidLLDPRemSysName, func(pdu gosnmp.SnmpPDU) {
		if e, ok := getLLDPEntry(pdu.Name); ok {
			e.remoteName = pduString(pdu)
		}
	})
	_ = walkTable(client, oidLLDPRemPortID, func(pdu gosnmp.SnmpPDU) {
		if e, ok := getLLDPEntry(pdu.Name); ok {
			e.remotePort = pduString(pdu)
		}
	})
	_ = walkTable(client, oidLLDPRemPortDesc, func(pdu gosnmp.SnmpPDU) {
		if e, ok := getLLDPEntry(pdu.Name); ok && e.remotePort == "" {
			e.remotePort = pduString(pdu)
		}
	})
	_ = walkTable(client, oidLLDPRemChassisID, func(pdu gosnmp.SnmpPDU) {
		if e, ok := getLLDPEntry(pdu.Name); ok {
			if b, isBytes := pdu.Value.([]byte); isBytes && len(b) == 6 {
				e.remoteMAC = NormalizeMAC(hex.EncodeToString(b))
			}
		}
	})
	_ = walkTable(client, oidLLDPRemManAddrIfId, func(pdu gosnmp.SnmpPDU) {
		// OID suffix typically ends with ...<timeMark>.<locPort>.<remIdx>.<addrSubType>.<addrLen>.<a.b.c.d>
		parts := strings.Split(strings.TrimPrefix(pdu.Name, "."), ".")
		if len(parts) >= 9 {
			n := len(parts)
			if parts[n-5] == "4" {
				ipStr := strings.Join(parts[n-4:n], ".")
				if parsed := net.ParseIP(ipStr); parsed != nil {
					key := fmt.Sprintf("%s.%s", parts[n-8], parts[n-7])
					if e, ok := lldpNeighbors[key]; ok {
						e.remoteIP = ipStr
					}
				}
			}
		}
	})

	for _, e := range lldpNeighbors {
		locPort := localPorts[e.localPortNum]
		if locPort == "" {
			if iface, ok := ifMap[e.localPortNum]; ok {
				locPort = iface.Name
			} else {
				locPort = fmt.Sprintf("port-%d", e.localPortNum)
			}
		}
		if e.remoteName == "" && e.remoteIP == "" && e.remoteMAC == "" {
			continue
		}
		res.Neighbors = append(res.Neighbors, model.NeighborInfo{
			LocalPort:    locPort,
			RemoteDevice: e.remoteName,
			RemotePort:   e.remotePort,
			RemoteIP:     e.remoteIP,
			RemoteMAC:    e.remoteMAC,
			Protocol:     "lldp",
		})
	}

	// CISCO-CDP-MIB
	type cdpEntry struct {
		ifIndex    int
		remoteName string
		remotePort string
		remoteIP   string
	}
	cdpNeighbors := make(map[string]*cdpEntry)
	getCDPEntry := func(oid string) (*cdpEntry, bool) {
		parts := strings.Split(strings.TrimPrefix(oid, "."), ".")
		if len(parts) < 2 {
			return nil, false
		}
		ifIdx, err := strconv.Atoi(parts[len(parts)-2])
		devIdx := parts[len(parts)-1]
		if err != nil {
			return nil, false
		}
		key := fmt.Sprintf("%d.%s", ifIdx, devIdx)
		e, ok := cdpNeighbors[key]
		if !ok {
			e = &cdpEntry{ifIndex: ifIdx}
			cdpNeighbors[key] = e
		}
		return e, true
	}

	_ = walkTable(client, oidCDPDeviceID, func(pdu gosnmp.SnmpPDU) {
		if e, ok := getCDPEntry(pdu.Name); ok {
			e.remoteName = pduString(pdu)
		}
	})
	_ = walkTable(client, oidCDPDevicePort, func(pdu gosnmp.SnmpPDU) {
		if e, ok := getCDPEntry(pdu.Name); ok {
			e.remotePort = pduString(pdu)
		}
	})
	_ = walkTable(client, oidCDPAddress, func(pdu gosnmp.SnmpPDU) {
		if e, ok := getCDPEntry(pdu.Name); ok {
			if b, isBytes := pdu.Value.([]byte); isBytes && len(b) == 4 {
				e.remoteIP = net.IPv4(b[0], b[1], b[2], b[3]).String()
			}
		}
	})

	for _, e := range cdpNeighbors {
		locPort := fmt.Sprintf("if%d", e.ifIndex)
		if iface, ok := ifMap[e.ifIndex]; ok {
			locPort = iface.Name
		}
		if e.remoteName == "" && e.remoteIP == "" {
			continue
		}
		res.Neighbors = append(res.Neighbors, model.NeighborInfo{
			LocalPort:    locPort,
			RemoteDevice: e.remoteName,
			RemotePort:   e.remotePort,
			RemoteIP:     e.remoteIP,
			Protocol:     "cdp",
		})
	}

	// BRIDGE-MIB & Q-BRIDGE-MIB MAC forwarding table
	bridgePortToIf := make(map[int]int)
	_ = walkTable(client, oidDot1dBasePortIfIndex, func(pdu gosnmp.SnmpPDU) {
		if bp, ok := lastOIDInt(pdu.Name); ok {
			bridgePortToIf[bp] = int(gosnmp.ToBigInt(pdu.Value).Int64())
		}
	})

	fdbAddrBySuffix := make(map[string]string)
	_ = walkTable(client, oidDot1dTpFdbAddress, func(pdu gosnmp.SnmpPDU) {
		suffix := strings.TrimPrefix(strings.TrimPrefix(pdu.Name, "."), oidDot1dTpFdbAddress+".")
		if b, isBytes := pdu.Value.([]byte); isBytes && len(b) == 6 {
			fdbAddrBySuffix[suffix] = NormalizeMAC(hex.EncodeToString(b))
		}
	})

	mapBridgePort := func(mac string, bp int) {
		if mac == "" {
			return
		}
		ifIdx := bp
		if mapped, ok := bridgePortToIf[bp]; ok {
			ifIdx = mapped
		}
		if iface, ok := ifMap[ifIdx]; ok {
			res.MACTable[mac] = iface.Name
		} else if lp, ok := localPorts[bp]; ok {
			res.MACTable[mac] = lp
		} else {
			res.MACTable[mac] = fmt.Sprintf("port-%d", bp)
		}
	}

	_ = walkTable(client, oidDot1dTpFdbPort, func(pdu gosnmp.SnmpPDU) {
		suffix := strings.TrimPrefix(strings.TrimPrefix(pdu.Name, "."), oidDot1dTpFdbPort+".")
		mac := fdbAddrBySuffix[suffix]
		if mac == "" {
			mac = macFromOIDSuffix(suffix)
		}
		bp := int(gosnmp.ToBigInt(pdu.Value).Int64())
		if bp > 0 {
			mapBridgePort(mac, bp)
		}
	})

	// Q-BRIDGE-MIB fallback (dot1qTpFdbPort: suffix ends with <vlan>.<6 MAC octets>)
	_ = walkTable(client, oidDot1qTpFdbPort, func(pdu gosnmp.SnmpPDU) {
		suffix := strings.TrimPrefix(strings.TrimPrefix(pdu.Name, "."), oidDot1qTpFdbPort+".")
		mac := macFromOIDSuffix(suffix)
		bp := int(gosnmp.ToBigInt(pdu.Value).Int64())
		if mac != "" && bp > 0 {
			if _, exists := res.MACTable[mac]; !exists {
				mapBridgePort(mac, bp)
			}
		}
	})

	return res, nil
}

// buildGoSNMP configures a gosnmp.GoSNMP client for SNMPv2c or SNMPv3 USM credentials.
func buildGoSNMP(ctx context.Context, ip string, cfg model.SNMPConfig) *gosnmp.GoSNMP {
	port := cfg.Port
	if port == 0 {
		port = 161
	}
	client := &gosnmp.GoSNMP{
		Target:  ip,
		Port:    port,
		Timeout: 1500 * time.Millisecond,
		Retries: 1,
		Context: ctx,
	}

	if cfg.Version == "3" {
		client.Version = gosnmp.Version3
		client.SecurityModel = gosnmp.UserSecurityModel
		secLevel := gosnmp.NoAuthNoPriv
		switch cfg.SecLevel {
		case "authNoPriv":
			secLevel = gosnmp.AuthNoPriv
		case "authPriv":
			secLevel = gosnmp.AuthPriv
		}
		client.MsgFlags = secLevel

		authProto := gosnmp.NoAuth
		switch strings.ToUpper(cfg.AuthProtocol) {
		case "MD5":
			authProto = gosnmp.MD5
		case "SHA":
			authProto = gosnmp.SHA
		case "SHA256":
			authProto = gosnmp.SHA256
		}

		privProto := gosnmp.NoPriv
		switch strings.ToUpper(cfg.PrivProtocol) {
		case "DES":
			privProto = gosnmp.DES
		case "AES":
			privProto = gosnmp.AES
		case "AES256":
			privProto = gosnmp.AES256
		}

		client.SecurityParameters = &gosnmp.UsmSecurityParameters{
			UserName:                 cfg.Username,
			AuthenticationProtocol:   authProto,
			AuthenticationPassphrase: cfg.AuthPassphrase,
			PrivacyProtocol:          privProto,
			PrivacyPassphrase:        cfg.PrivPassphrase,
		}
	} else {
		client.Version = gosnmp.Version2c
		community := cfg.Community
		if community == "" {
			community = "public"
		}
		client.Community = community
	}
	return client
}

// walkTable performs an SNMP GETBULK walk rooted at rootOID, invoking fn for each variable binding.
func walkTable(client *gosnmp.GoSNMP, rootOID string, fn func(gosnmp.SnmpPDU)) error {
	return client.BulkWalk(rootOID, func(pdu gosnmp.SnmpPDU) error {
		fn(pdu)
		return nil
	})
}

// pduString converts an SNMP PDU value into a trimmed string representation.
func pduString(pdu gosnmp.SnmpPDU) string {
	switch v := pdu.Value.(type) {
	case []byte:
		return strings.TrimSpace(string(v))
	case string:
		return strings.TrimSpace(v)
	default:
		if pdu.Value == nil {
			return ""
		}
		return strings.TrimSpace(fmt.Sprint(v))
	}
}

// lastOIDInt parses the final numeric arc of a dotted OID string.
func lastOIDInt(oid string) (int, bool) {
	parts := strings.Split(strings.TrimPrefix(oid, "."), ".")
	if len(parts) == 0 {
		return 0, false
	}
	n, err := strconv.Atoi(parts[len(parts)-1])
	return n, err == nil
}

// macFromOIDSuffix extracts a normalized MAC address from the last 6 decimal octets of an OID suffix.
func macFromOIDSuffix(suffix string) string {
	parts := strings.Split(suffix, ".")
	if len(parts) < 6 {
		return ""
	}
	last6 := parts[len(parts)-6:]
	var b [6]byte
	for i, p := range last6 {
		v, err := strconv.Atoi(p)
		if err != nil || v < 0 || v > 255 {
			return ""
		}
		b[i] = byte(v)
	}
	return NormalizeMAC(hex.EncodeToString(b[:]))
}
