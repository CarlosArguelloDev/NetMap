package scanner

import (
	"context"
	"time"

	"netmap/internal/db"
	"netmap/internal/model"
)

// MockTopology returns a realistic enterprise/office L2+L3 dataset for `--mock` mode.
func MockTopology() ([]model.Device, []model.Link) {
	now := time.Now().UTC()

	devices := []model.Device{
		{
			ID:          "dev-192-168-1-1",
			IP:          "192.168.1.1",
			MAC:         "18:E8:29:4A:10:01",
			Vendor:      "Ubiquiti",
			Hostname:    "gw-core-01",
			DeviceType:  model.DeviceRouter,
			Status:      model.StatusOnline,
			OpenPorts:   []int{22, 53, 80, 161, 443},
			LatencyMs:   0.8,
			SNMPEnabled: true,
			SysName:     "gw-core-01",
			SysDescr:    "EdgeRouter Pro 8-Port v2.0.9-hotfix.7",
			SysObjectID: "1.3.6.1.4.1.41112.1.5",
			Interfaces: []model.InterfaceInfo{
				{Index: 1, Name: "eth0", Status: "up", SpeedMbps: 1000},
				{Index: 2, Name: "eth1", Status: "up", SpeedMbps: 10000},
				{Index: 3, Name: "eth2", Status: "down", SpeedMbps: 1000},
			},
			Neighbors: []model.NeighborInfo{
				{LocalPort: "eth1", RemoteDevice: "sw-dist-01", RemotePort: "Gi0/24", RemoteIP: "192.168.1.2", Protocol: "lldp"},
			},
			LastSeen: now,
		},
		{
			ID:          "dev-192-168-1-2",
			IP:          "192.168.1.2",
			MAC:         "00:1A:2B:88:22:10",
			Vendor:      "Cisco",
			Hostname:    "sw-dist-01",
			DeviceType:  model.DeviceSwitch,
			Status:      model.StatusOnline,
			OpenPorts:   []int{22, 80, 161, 443},
			LatencyMs:   1.4,
			SNMPEnabled: true,
			SysName:     "sw-dist-01",
			SysDescr:    "Cisco IOS Software, C2960X-24PS-L, Version 15.2(7)E",
			SysObjectID: "1.3.6.1.4.1.9.1.1745",
			Interfaces: []model.InterfaceInfo{
				{Index: 1, Name: "Gi0/1", Status: "up", SpeedMbps: 1000},
				{Index: 2, Name: "Gi0/2", Status: "up", SpeedMbps: 1000},
				{Index: 3, Name: "Gi0/3", Status: "up", SpeedMbps: 1000},
				{Index: 23, Name: "Gi0/23", Status: "up", SpeedMbps: 10000},
				{Index: 24, Name: "Gi0/24", Status: "up", SpeedMbps: 10000},
			},
			Neighbors: []model.NeighborInfo{
				{LocalPort: "Gi0/24", RemoteDevice: "gw-core-01", RemotePort: "eth1", RemoteIP: "192.168.1.1", Protocol: "lldp"},
				{LocalPort: "Gi0/23", RemoteDevice: "sw-access-02", RemotePort: "Gi0/1", RemoteIP: "192.168.1.3", Protocol: "lldp"},
			},
			LastSeen: now,
		},
		{
			ID:          "dev-192-168-1-3",
			IP:          "192.168.1.3",
			MAC:         "00:0B:86:91:33:02",
			Vendor:      "Aruba / HPE",
			Hostname:    "sw-access-02",
			DeviceType:  model.DeviceSwitch,
			Status:      model.StatusOnline,
			OpenPorts:   []int{22, 161, 443},
			LatencyMs:   2.1,
			SNMPEnabled: true,
			SysName:     "sw-access-02",
			SysDescr:    "ArubaOS-Switch 2530-24G-PoEP (YA.16.10)",
			SysObjectID: "1.3.6.1.4.1.11.2.3.7.11.139",
			Interfaces: []model.InterfaceInfo{
				{Index: 1, Name: "Gi0/1", Status: "up", SpeedMbps: 10000},
				{Index: 4, Name: "Gi0/4", Status: "up", SpeedMbps: 1000},
				{Index: 5, Name: "Gi0/5", Status: "up", SpeedMbps: 1000},
				{Index: 8, Name: "Gi0/8", Status: "down", SpeedMbps: 1000},
				{Index: 12, Name: "Gi0/12", Status: "up", SpeedMbps: 1000},
				{Index: 15, Name: "Gi0/15", Status: "up", SpeedMbps: 100},
				{Index: 16, Name: "Gi0/16", Status: "up", SpeedMbps: 100},
			},
			Neighbors: []model.NeighborInfo{
				{LocalPort: "Gi0/1", RemoteDevice: "sw-dist-01", RemotePort: "Gi0/23", RemoteIP: "192.168.1.2", Protocol: "lldp"},
			},
			LastSeen: now,
		},
		{
			ID:         "dev-192-168-1-10",
			IP:         "192.168.1.10",
			MAC:        "BC:24:11:77:01:10",
			Vendor:     "Proxmox",
			Hostname:   "pve-node-01",
			DeviceType: model.DeviceServer,
			Status:     model.StatusOnline,
			OpenPorts:  []int{22, 80, 443, 8080},
			LatencyMs:  1.9,
			LastSeen:   now,
		},
		{
			ID:         "dev-192-168-1-11",
			IP:         "192.168.1.11",
			MAC:        "00:11:32:55:90:11",
			Vendor:     "Synology",
			Hostname:   "nas-backup-01",
			DeviceType: model.DeviceServer,
			Status:     model.StatusOnline,
			OpenPorts:  []int{22, 80, 443, 445},
			LatencyMs:  2.4,
			LastSeen:   now,
		},
		{
			ID:         "dev-192-168-1-50",
			IP:         "192.168.1.50",
			MAC:        "18:A9:9B:12:44:50",
			Vendor:     "Dell",
			Hostname:   "ws-eng-01",
			DeviceType: model.DeviceWorkstation,
			Status:     model.StatusOnline,
			OpenPorts:  []int{445, 3389},
			LatencyMs:  3.2,
			LastSeen:   now,
		},
		{
			ID:         "dev-192-168-1-51",
			IP:         "192.168.1.51",
			MAC:        "A4:83:E7:29:10:51",
			Vendor:     "Apple",
			Hostname:   "macbook-design",
			DeviceType: model.DeviceWorkstation,
			Status:     model.StatusDegraded,
			OpenPorts:  []int{22},
			LatencyMs:  168.4,
			LastSeen:   now,
		},
		{
			ID:         "dev-192-168-1-52",
			IP:         "192.168.1.52",
			MAC:        "50:7B:9D:88:11:52",
			Vendor:     "Lenovo",
			Hostname:   "ws-finance-03",
			DeviceType: model.DeviceWorkstation,
			Status:     model.StatusOffline,
			OpenPorts:  []int{3389},
			LatencyMs:  0,
			LastSeen:   now.Add(-25 * time.Minute),
		},
		{
			ID:         "dev-192-168-1-80",
			IP:         "192.168.1.80",
			MAC:        "00:25:B3:66:20:80",
			Vendor:     "HP",
			Hostname:   "hp-laserjet-floor2",
			DeviceType: model.DevicePrinter,
			Status:     model.StatusOnline,
			OpenPorts:  []int{80, 443, 9100},
			LatencyMs:  4.5,
			LastSeen:   now,
		},
		{
			ID:         "dev-192-168-1-90",
			IP:         "192.168.1.90",
			MAC:        "28:57:BE:10:02:90",
			Vendor:     "Hikvision",
			Hostname:   "cam-lobby-01",
			DeviceType: model.DeviceCamera,
			Status:     model.StatusOnline,
			OpenPorts:  []int{80, 443},
			LatencyMs:  5.1,
			LastSeen:   now,
		},
		{
			ID:         "dev-192-168-1-91",
			IP:         "192.168.1.91",
			MAC:        "28:57:BE:10:02:91",
			Vendor:     "Hikvision",
			Hostname:   "cam-parking-02",
			DeviceType: model.DeviceCamera,
			Status:     model.StatusOnline,
			OpenPorts:  []int{80, 443},
			LatencyMs:  5.7,
			LastSeen:   now,
		},
		{
			ID:         "dev-192-168-1-120",
			IP:         "192.168.1.120",
			MAC:        "B8:27:EB:31:77:20",
			Vendor:     "Raspberry Pi",
			Hostname:   "sensor-rack-01",
			DeviceType: model.DeviceUnknown,
			Status:     model.StatusOnline,
			OpenPorts:  []int{22},
			LatencyMs:  6.3,
			LastSeen:   now,
		},
	}

	links := []model.Link{
		{ID: "link-gw-sw1", SourceID: "dev-192-168-1-1", TargetID: "dev-192-168-1-2", SourcePort: "eth1", TargetPort: "Gi0/24", LinkType: model.LinkL2LLDP},
		{ID: "link-sw1-sw2", SourceID: "dev-192-168-1-2", TargetID: "dev-192-168-1-3", SourcePort: "Gi0/23", TargetPort: "Gi0/1", LinkType: model.LinkL2LLDP},
		{ID: "link-sw1-pve", SourceID: "dev-192-168-1-2", TargetID: "dev-192-168-1-10", SourcePort: "Gi0/1", TargetPort: "eth0", LinkType: model.LinkL2MAC},
		{ID: "link-sw1-nas", SourceID: "dev-192-168-1-2", TargetID: "dev-192-168-1-11", SourcePort: "Gi0/2", TargetPort: "eth0", LinkType: model.LinkL2MAC},
		{ID: "link-sw2-ws1", SourceID: "dev-192-168-1-3", TargetID: "dev-192-168-1-50", SourcePort: "Gi0/4", TargetPort: "eth0", LinkType: model.LinkL2MAC},
		{ID: "link-sw2-ws2", SourceID: "dev-192-168-1-3", TargetID: "dev-192-168-1-51", SourcePort: "Gi0/5", TargetPort: "wlan0", LinkType: model.LinkL2MAC},
		{ID: "link-sw2-ws3", SourceID: "dev-192-168-1-3", TargetID: "dev-192-168-1-52", SourcePort: "Gi0/8", TargetPort: "eth0", LinkType: model.LinkL2MAC},
		{ID: "link-sw2-prt", SourceID: "dev-192-168-1-3", TargetID: "dev-192-168-1-80", SourcePort: "Gi0/12", TargetPort: "eth0", LinkType: model.LinkL2MAC},
		{ID: "link-sw2-cam1", SourceID: "dev-192-168-1-3", TargetID: "dev-192-168-1-90", SourcePort: "Gi0/15", TargetPort: "eth0", LinkType: model.LinkL2MAC},
		{ID: "link-sw2-cam2", SourceID: "dev-192-168-1-3", TargetID: "dev-192-168-1-91", SourcePort: "Gi0/16", TargetPort: "eth0", LinkType: model.LinkL2MAC},
		{ID: "link-gw-iot", SourceID: "dev-192-168-1-1", TargetID: "dev-192-168-1-120", SourcePort: "", TargetPort: "", LinkType: model.LinkL3Inferred},
	}

	return devices, links
}

// SeedMockData populates SQLite with the sample topology if empty.
func SeedMockData(store *db.Store) error {
	existing, err := store.ListDevices()
	if err != nil {
		return err
	}
	if len(existing) > 0 {
		return nil
	}
	devices, links := MockTopology()
	for _, d := range devices {
		if _, err := store.UpsertDevice(d); err != nil {
			return err
		}
	}
	return store.ReplaceLinks(links)
}

// RunMockScan simulates progressive host discovery and topology emission for `--mock` mode.
func RunMockScan(ctx context.Context, store *db.Store, scan model.Scan, snmpCfg model.SNMPConfig, emit EmitFunc) {
	devices, links := MockTopology()
	total := 254
	scan.TotalHosts = total
	_ = store.UpdateScan(scan)
	if emit != nil {
		emit("scan_started", scan)
	}

	_ = store.ClearTopology()

	stepHosts := total / len(devices)
	for idx, dev := range devices {
		select {
		case <-ctx.Done():
			failScan(store, scan, "scan cancelled", emit)
			return
		case <-time.After(140 * time.Millisecond):
		}

		// When SNMP is disabled in the UI during mock mode, omit SNMP deep fields and downgrade L2 links to L3 inferred.
		if !snmpCfg.Enabled && dev.SNMPEnabled {
			dev.SNMPEnabled = false
			dev.Interfaces = nil
			dev.Neighbors = nil
		}

		saved, err := store.UpsertDevice(dev)
		if err == nil {
			dev = saved
		}

		scanned := (idx + 1) * stepHosts
		if idx == len(devices)-1 {
			scanned = total
		}
		scan.ScannedHosts = scanned
		scan.DiscoveredCount = idx + 1
		_ = store.UpdateScan(scan)

		if emit != nil {
			emit("device_discovered", dev)
			emit("scan_progress", map[string]any{
				"scan_id":       scan.ID,
				"scanned_hosts": scanned,
				"total_hosts":   total,
				"alive_hosts":   idx + 1,
			})
		}
	}

	finalLinks := links
	if !snmpCfg.Enabled {
		finalLinks = make([]model.Link, 0, len(devices)-1)
		for _, d := range devices {
			if d.ID == "dev-192-168-1-1" {
				continue
			}
			finalLinks = append(finalLinks, model.Link{
				ID:       "link-l3-" + d.ID,
				SourceID: "dev-192-168-1-1",
				TargetID: d.ID,
				LinkType: model.LinkL3Inferred,
			})
		}
	}

	_ = store.ReplaceLinks(finalLinks)

	finished := time.Now().UTC()
	scan.Status = "completed"
	scan.ScannedHosts = total
	scan.DiscoveredCount = len(devices)
	scan.FinishedAt = &finished
	_ = store.UpdateScan(scan)

	if emit != nil {
		emit("topology_updated", map[string]any{
			"device_count": len(devices),
			"link_count":   len(finalLinks),
		})
		emit("scan_completed", scan)
	}
}
