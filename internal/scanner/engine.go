// Package scanner implements two-tier network discovery (ICMP/TCP, ARP/OUI, DNS/NetBIOS/mDNS,
// HTTP/RTSP fingerprinting, and optional SNMPv2c/v3 L2 mapping) plus a mock mode simulator.
package scanner

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os/exec"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"netmap/internal/db"
	"netmap/internal/model"
)

const maxExpandedHosts = 4096

// EmitFunc publishes real-time discovery events (used by SSE).
type EmitFunc func(eventType string, payload any)

// ExpandCIDRs expands one or more IPv4 CIDRs (or single IPs) into a deduplicated slice of host IP strings.
func ExpandCIDRs(cidrs []string) ([]string, error) {
	if len(cidrs) == 0 {
		return nil, fmt.Errorf("at least one CIDR is required")
	}

	seen := make(map[string]struct{})
	hosts := make([]string, 0)

	for _, raw := range cidrs {
		c := strings.TrimSpace(raw)
		if c == "" {
			continue
		}
		if ip := net.ParseIP(c); ip != nil && ip.To4() != nil {
			ipStr := ip.To4().String()
			if _, ok := seen[ipStr]; !ok {
				seen[ipStr] = struct{}{}
				hosts = append(hosts, ipStr)
			}
			continue
		}

		_, ipNet, err := net.ParseCIDR(c)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR %q: %w", c, err)
		}
		ipv4 := ipNet.IP.To4()
		if ipv4 == nil {
			return nil, fmt.Errorf("only IPv4 CIDRs are supported: %q", c)
		}

		ones, bits := ipNet.Mask.Size()
		if bits != 32 {
			continue
		}
		count := uint32(1) << (32 - ones)
		start := binary.BigEndian.Uint32(ipv4)

		var first, last uint32
		if ones >= 31 {
			first = start
			last = start + count - 1
		} else {
			// Skip network and broadcast addresses
			first = start + 1
			last = start + count - 2
		}

		for addr := first; addr <= last; addr++ {
			if len(hosts) >= maxExpandedHosts {
				return nil, fmt.Errorf("CIDR expansion exceeds maximum of %d hosts", maxExpandedHosts)
			}
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], addr)
			ipStr := net.IPv4(b[0], b[1], b[2], b[3]).String()
			if _, ok := seen[ipStr]; !ok {
				seen[ipStr] = struct{}{}
				hosts = append(hosts, ipStr)
			}
		}
	}

	if len(hosts) == 0 {
		return nil, fmt.Errorf("no scannable hosts in provided CIDRs")
	}
	return hosts, nil
}

// PingHost checks host reachability via OS ICMP ping with fast TCP fallback for firewalled hosts.
func PingHost(ctx context.Context, ip string) (bool, float64) {
	start := time.Now()
	if icmpPing(ctx, ip) {
		ms := float64(time.Since(start).Microseconds()) / 1000.0
		return true, roundMs(ms)
	}

	// Fallback: probe common TCP ports in case ICMP echo is filtered.
	fallbackPorts := []int{80, 443, 22, 445, 3389}
	for _, p := range fallbackPorts {
		if ctx.Err() != nil {
			return false, 0
		}
		t0 := time.Now()
		d := net.Dialer{Timeout: 220 * time.Millisecond}
		conn, err := d.DialContext(ctx, "tcp", fmt.Sprintf("%s:%d", ip, p))
		if err == nil {
			_ = conn.Close()
			ms := float64(time.Since(t0).Microseconds()) / 1000.0
			return true, roundMs(ms)
		}
	}
	return false, 0
}

// icmpPing runs a single OS ICMP echo request and verifies an actual TTL= reply line.
func icmpPing(ctx context.Context, ip string) bool {
	pingCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()

	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.CommandContext(pingCtx, "ping", "-n", "1", "-w", "800", ip)
	} else {
		cmd = exec.CommandContext(pingCtx, "ping", "-c", "1", "-W", "1", ip)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return false
	}
	// Windows ping.exe exits 0 on "Destination host unreachable" without any TTL= echo reply.
	return strings.Contains(strings.ToUpper(string(out)), "TTL=")
}

// roundMs rounds latency in milliseconds to one decimal place.
func roundMs(ms float64) float64 {
	return float64(int(ms*10+0.5)) / 10.0
}

// RunScan executes the two-tier discovery pipeline (base sweep + optional SNMP deep discovery)
// and persists devices and topology links to SQLite.
func RunScan(ctx context.Context, store *db.Store, scan model.Scan, snmpCfg model.SNMPConfig, emit EmitFunc) {
	hosts, err := ExpandCIDRs(scan.CIDRs)
	if err != nil {
		failScan(store, scan, err.Error(), emit)
		return
	}

	gatewayIP := DetectDefaultGateway()
	if gatewayIP != "" {
		hasGW := false
		for _, ip := range hosts {
			if ip == gatewayIP {
				hasGW = true
				break
			}
		}
		if !hasGW {
			hosts = append([]string{gatewayIP}, hosts...)
		}
	}

	scan.TotalHosts = len(hosts)
	_ = store.UpdateScan(scan)
	if emit != nil {
		emit("scan_started", scan)
	}

	type aliveHost struct {
		ip        string
		latencyMs float64
	}

	// Stage 1: Concurrent host reachability sweep
	const workers = 32
	jobs := make(chan string, len(hosts))
	for _, ip := range hosts {
		jobs <- ip
	}
	close(jobs)

	var (
		mu          sync.Mutex
		wg          sync.WaitGroup
		aliveList   []aliveHost
		scannedAtom atomic.Int64
	)

	workerCount := workers
	if len(hosts) < workerCount {
		workerCount = len(hosts)
	}

	for i := 0; i < workerCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ip := range jobs {
				if ctx.Err() != nil {
					return
				}
				alive, latency := PingHost(ctx, ip)
				if alive {
					mu.Lock()
					aliveList = append(aliveList, aliveHost{ip: ip, latencyMs: latency})
					mu.Unlock()
				}
				done := int(scannedAtom.Add(1))
				if done%16 == 0 || done == len(hosts) {
					scan.ScannedHosts = done
					_ = store.UpdateScan(scan)
					if emit != nil {
						emit("scan_progress", map[string]any{
							"scan_id":       scan.ID,
							"scanned_hosts": done,
							"total_hosts":   len(hosts),
							"alive_hosts":   len(aliveList),
						})
					}
				}
			}
		}()
	}
	wg.Wait()

	// Refresh ARP cache immediately after sweep
	arpTable, _ := ReadARPTable()

	// Stage 2: Enrich alive hosts (ARP/OUI, hostname, port probe, optional SNMP)
	snmpResults := make(map[string]*SNMPResult)
	discovered := make([]model.Device, 0, len(aliveList))

	var enrichWg sync.WaitGroup
	var enrichMu sync.Mutex
	sem := make(chan struct{}, 24)

	for _, h := range aliveList {
		enrichWg.Add(1)
		go func(host aliveHost) {
			defer enrichWg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			mac := arpTable[host.ip]
			vendor := LookupVendor(mac)
			hostname := ResolveHostname(ctx, host.ip)

			var snmpRes *SNMPResult
			snmpOK := false
			if snmpCfg.Enabled {
				if res, snmpErr := QuerySNMP(ctx, host.ip, snmpCfg); snmpErr == nil {
					snmpRes = res
					snmpOK = true
					if hostname == "" && res.SysName != "" {
						hostname = res.SysName
					}
				}
			}

			openPorts := ProbePorts(ctx, host.ip, snmpOK)
			httpFP := ProbeHTTPFingerprint(ctx, host.ip, openPorts)
			if vendor == "" && httpFP.Vendor != "" {
				vendor = httpFP.Vendor
			}

			sysDescr := ""
			sysName := ""
			sysObjID := ""
			var ifaces []model.InterfaceInfo
			var neighbors []model.NeighborInfo
			hasL2 := false

			if snmpRes != nil {
				sysDescr = snmpRes.SysDescr
				sysName = snmpRes.SysName
				sysObjID = snmpRes.SysObjectID
				ifaces = snmpRes.Interfaces
				neighbors = snmpRes.Neighbors
				hasL2 = len(snmpRes.Neighbors) > 0 || len(snmpRes.MACTable) > 0
			} else if httpFP.Title != "" || httpFP.Server != "" {
				parts := make([]string, 0, 2)
				if httpFP.Title != "" {
					parts = append(parts, httpFP.Title)
				}
				if httpFP.Server != "" && httpFP.Server != httpFP.Title {
					parts = append(parts, "HTTP "+httpFP.Server)
				}
				sysDescr = strings.Join(parts, " · ")
			}

			devType := InferDeviceType(host.ip, gatewayIP, vendor, hostname, sysDescr, openPorts, hasL2)
			if (devType == model.DeviceUnknown || devType == model.DeviceServer) && httpFP.HintType != "" {
				devType = httpFP.HintType
			}
			status := model.StatusOnline
			if host.latencyMs > 150 {
				status = model.StatusDegraded
			}

			dev := model.Device{
				ID:          deviceIDFromIP(host.ip),
				IP:          host.ip,
				MAC:         mac,
				Vendor:      vendor,
				Hostname:    hostname,
				DeviceType:  devType,
				Status:      status,
				OpenPorts:   openPorts,
				LatencyMs:   host.latencyMs,
				SNMPEnabled: snmpOK,
				SysName:     sysName,
				SysDescr:    sysDescr,
				SysObjectID: sysObjID,
				Interfaces:  ifaces,
				Neighbors:   neighbors,
				LastSeen:    time.Now().UTC(),
			}

			saved, err := store.UpsertDevice(dev)
			if err == nil {
				dev = saved
			}

			enrichMu.Lock()
			discovered = append(discovered, dev)
			if snmpRes != nil {
				snmpResults[dev.ID] = snmpRes
			}
			enrichMu.Unlock()

			if emit != nil {
				emit("device_discovered", dev)
			}
		}(h)
	}
	enrichWg.Wait()

	// Stage 3: Build topology links from L2 LLDP/CDP -> L2 MAC -> L3 inferred
	allDevices, err := store.ListDevices()
	if err != nil {
		allDevices = discovered
	}
	links := BuildTopologyLinks(allDevices, snmpResults, gatewayIP)
	_ = store.ReplaceLinks(links)

	finished := time.Now().UTC()
	scan.Status = "completed"
	scan.ScannedHosts = len(hosts)
	scan.DiscoveredCount = len(discovered)
	scan.FinishedAt = &finished
	_ = store.UpdateScan(scan)

	if emit != nil {
		emit("topology_updated", map[string]any{
			"device_count": len(allDevices),
			"link_count":   len(links),
		})
		emit("scan_completed", scan)
	}
}

// failScan marks scan as failed in SQLite and emits a scan_failed SSE event.
func failScan(store *db.Store, scan model.Scan, msg string, emit EmitFunc) {
	finished := time.Now().UTC()
	scan.Status = "failed"
	scan.ErrorMessage = msg
	scan.FinishedAt = &finished
	_ = store.UpdateScan(scan)
	if emit != nil {
		emit("scan_failed", scan)
	}
}

// BuildTopologyLinks constructs deduplicated links prioritizing L2 LLDP/CDP, then L2 MAC tables, then L3 gateway inference.
func BuildTopologyLinks(devices []model.Device, snmpResults map[string]*SNMPResult, gatewayIP string) []model.Link {
	byID := make(map[string]model.Device, len(devices))
	byIP := make(map[string]model.Device, len(devices))
	byMAC := make(map[string]model.Device, len(devices))
	byName := make(map[string]model.Device, len(devices))

	for _, d := range devices {
		byID[d.ID] = d
		if d.IP != "" {
			byIP[d.IP] = d
		}
		if d.MAC != "" {
			byMAC[NormalizeMAC(d.MAC)] = d
		}
		if d.Hostname != "" {
			byName[strings.ToLower(d.Hostname)] = d
		}
		if d.SysName != "" {
			byName[strings.ToLower(d.SysName)] = d
		}
	}

	links := make([]model.Link, 0)
	seenPairs := make(map[string]bool)
	linkedDevices := make(map[string]bool)
	uplinkPorts := make(map[string]map[string]bool) // deviceID -> portName -> true (ports carrying L2 switch/router neighbors)

	markUplink := func(devID, port string) {
		if port == "" {
			return
		}
		if uplinkPorts[devID] == nil {
			uplinkPorts[devID] = make(map[string]bool)
		}
		uplinkPorts[devID][port] = true
	}

	pairKey := func(a, b string) string {
		if a < b {
			return a + "|" + b
		}
		return b + "|" + a
	}

	addLink := func(srcID, dstID, srcPort, dstPort string, lt model.LinkType) {
		if srcID == "" || dstID == "" || srcID == dstID {
			return
		}
		k := pairKey(srcID, dstID)
		if seenPairs[k] {
			return
		}
		seenPairs[k] = true
		linkedDevices[srcID] = true
		linkedDevices[dstID] = true
		links = append(links, model.Link{
			ID:         fmt.Sprintf("link-%s-%s", srcID, dstID),
			SourceID:   srcID,
			TargetID:   dstID,
			SourcePort: srcPort,
			TargetPort: dstPort,
			LinkType:   lt,
		})
	}

	// 1. L2 LLDP / CDP neighbor links
	for _, src := range devices {
		neighbors := src.Neighbors
		if res, ok := snmpResults[src.ID]; ok && len(res.Neighbors) > 0 {
			neighbors = res.Neighbors
		}
		for _, n := range neighbors {
			var target model.Device
			var found bool
			if n.RemoteIP != "" {
				target, found = byIP[n.RemoteIP]
			}
			if !found && n.RemoteMAC != "" {
				target, found = byMAC[NormalizeMAC(n.RemoteMAC)]
			}
			if !found && n.RemoteDevice != "" {
				target, found = byName[strings.ToLower(n.RemoteDevice)]
			}
			if found {
				markUplink(src.ID, n.LocalPort)
				markUplink(target.ID, n.RemotePort)
				addLink(src.ID, target.ID, n.LocalPort, n.RemotePort, model.LinkL2LLDP)
			}
		}
	}

	// 2. L2 MAC forwarding table links (switches -> attached endpoints)
	for _, sw := range devices {
		res, ok := snmpResults[sw.ID]
		if !ok || len(res.MACTable) == 0 {
			continue
		}
		for mac, port := range res.MACTable {
			if uplinkPorts[sw.ID] != nil && uplinkPorts[sw.ID][port] {
				// Skip trunk/uplink ports to avoid attaching downstream endpoints to upstream switches.
				continue
			}
			target, found := byMAC[NormalizeMAC(mac)]
			if !found || target.ID == sw.ID || linkedDevices[target.ID] {
				continue
			}
			addLink(sw.ID, target.ID, port, "eth0", model.LinkL2MAC)
		}
	}

	// 3. L3 inferred links to the core gateway and per-subnet/VLAN gateways
	var root model.Device
	var hasRoot bool
	if gatewayIP != "" {
		root, hasRoot = byIP[gatewayIP]
	}
	if !hasRoot {
		for _, d := range devices {
			if d.DeviceType == model.DeviceRouter {
				root = d
				hasRoot = true
				break
			}
		}
	}
	if !hasRoot {
		for _, d := range devices {
			if d.DeviceType == model.DeviceSwitch {
				root = d
				hasRoot = true
				break
			}
		}
	}
	if !hasRoot && len(devices) >= 2 {
		sorted := make([]model.Device, len(devices))
		copy(sorted, devices)
		sort.Slice(sorted, func(i, j int) bool {
			return sorted[i].IP < sorted[j].IP
		})
		for _, d := range sorted {
			if strings.HasSuffix(d.IP, ".1") || strings.HasSuffix(d.IP, ".254") {
				root = d
				hasRoot = true
				break
			}
		}
		if !hasRoot {
			root = sorted[0]
			hasRoot = true
		}
	}

	if hasRoot {
		coreSubnet := subnet24(root.IP)
		sorted := make([]model.Device, len(devices))
		copy(sorted, devices)
		sort.Slice(sorted, func(i, j int) bool {
			return sorted[i].IP < sorted[j].IP
		})

		// Group unlinked devices by /24 subnet to elect a local gateway for remote VLANs when present.
		subnetGroups := make(map[string][]model.Device)
		for _, d := range sorted {
			if d.ID == root.ID || linkedDevices[d.ID] {
				continue
			}
			sn := subnet24(d.IP)
			subnetGroups[sn] = append(subnetGroups[sn], d)
		}

		for sn, group := range subnetGroups {
			if sn == "" || sn == coreSubnet {
				for _, d := range group {
					addLink(root.ID, d.ID, "", "", model.LinkL3Inferred)
				}
				continue
			}

			var subGW model.Device
			var hasSubGW bool
			for _, d := range group {
				if strings.HasSuffix(d.IP, ".1") || strings.HasSuffix(d.IP, ".254") {
					subGW = d
					hasSubGW = true
					break
				}
			}
			if !hasSubGW {
				for _, d := range group {
					if d.DeviceType == model.DeviceRouter || d.DeviceType == model.DeviceSwitch {
						subGW = d
						hasSubGW = true
						break
					}
				}
			}

			if hasSubGW {
				addLink(root.ID, subGW.ID, "", "", model.LinkL3Inferred)
				for _, d := range group {
					if d.ID != subGW.ID {
						addLink(subGW.ID, d.ID, "", "", model.LinkL3Inferred)
					}
				}
			} else {
				for _, d := range group {
					addLink(root.ID, d.ID, "", "", model.LinkL3Inferred)
				}
			}
		}
	}

	return links
}

// subnet24 returns the canonical /24 CIDR string containing ip (or empty string if not IPv4).
func subnet24(ip string) string {
	parsed := net.ParseIP(ip).To4()
	if parsed == nil {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d.0/24", parsed[0], parsed[1], parsed[2])
}

// deviceIDFromIP builds a deterministic device primary key from an IPv4 address.
func deviceIDFromIP(ip string) string {
	return "dev-" + strings.ReplaceAll(ip, ".", "-")
}
