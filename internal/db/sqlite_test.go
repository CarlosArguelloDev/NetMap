package db

import (
	"testing"
	"time"

	"netmap/internal/model"
)

func TestStoreScanDeviceAndLinks(t *testing.T) {
	store, err := Open(":memory:")
	if err != nil {
		t.Fatalf("open memory sqlite: %v", err)
	}
	defer store.Close()

	now := time.Now().UTC()
	scan := model.Scan{
		ID:          "scan-1",
		CIDRs:       []string{"192.168.1.0/24"},
		Status:      "running",
		SNMPEnabled: true,
		TotalHosts:  254,
		StartedAt:   now,
	}
	if err := store.CreateScan(scan); err != nil {
		t.Fatalf("create scan: %v", err)
	}

	finished := now.Add(2 * time.Second)
	scan.Status = "completed"
	scan.ScannedHosts = 254
	scan.DiscoveredCount = 2
	scan.FinishedAt = &finished
	if err := store.UpdateScan(scan); err != nil {
		t.Fatalf("update scan: %v", err)
	}

	latest, err := store.GetLatestScan()
	if err != nil {
		t.Fatalf("get latest scan: %v", err)
	}
	if latest.ID != "scan-1" || latest.Status != "completed" || latest.DiscoveredCount != 2 {
		t.Fatalf("unexpected latest scan: %+v", latest)
	}

	sw, err := store.UpsertDevice(model.Device{
		ID:          "dev-sw1",
		IP:          "192.168.1.2",
		MAC:         "00:1A:2B:3C:4D:5E",
		Vendor:      "Cisco",
		Hostname:    "sw-core-01",
		DeviceType:  model.DeviceSwitch,
		Status:      model.StatusOnline,
		OpenPorts:   []int{22, 161},
		LatencyMs:   1.8,
		SNMPEnabled: true,
		SysName:     "sw-core-01",
		Interfaces: []model.InterfaceInfo{
			{Index: 1, Name: "Gi0/1", Status: "up", SpeedMbps: 1000},
		},
		Neighbors: []model.NeighborInfo{
			{LocalPort: "Gi0/24", RemoteDevice: "gw-01", RemotePort: "eth0", Protocol: "lldp"},
		},
	})
	if err != nil {
		t.Fatalf("upsert switch: %v", err)
	}

	gw, err := store.UpsertDevice(model.Device{
		ID:         "dev-gw",
		IP:         "192.168.1.1",
		MAC:        "AA:BB:CC:DD:EE:FF",
		Vendor:     "Ubiquiti",
		Hostname:   "gw-01",
		DeviceType: model.DeviceRouter,
		Status:     model.StatusOnline,
		OpenPorts:  []int{53, 80, 443},
		LatencyMs:  0.7,
	})
	if err != nil {
		t.Fatalf("upsert gateway: %v", err)
	}

	// Upsert again with the same IP but a different ID: canonical ID must be preserved.
	swUpdated, err := store.UpsertDevice(model.Device{
		ID:         "dev-different",
		IP:         "192.168.1.2",
		DeviceType: model.DeviceSwitch,
		Status:     model.StatusOnline,
		OpenPorts:  []int{22, 80, 161},
		LatencyMs:  1.4,
	})
	if err != nil {
		t.Fatalf("re-upsert switch: %v", err)
	}
	if swUpdated.ID != sw.ID {
		t.Fatalf("expected canonical ID %q, got %q", sw.ID, swUpdated.ID)
	}
	if swUpdated.Vendor != "Cisco" || len(swUpdated.OpenPorts) != 3 {
		t.Fatalf("unexpected merged device: %+v", swUpdated)
	}

	if err := store.ReplaceLinks([]model.Link{
		{
			ID:         "link-1",
			SourceID:   sw.ID,
			TargetID:   gw.ID,
			SourcePort: "Gi0/24",
			TargetPort: "eth0",
			LinkType:   model.LinkL2LLDP,
		},
	}); err != nil {
		t.Fatalf("replace links: %v", err)
	}

	links, err := store.ListLinksForDevice(sw.ID)
	if err != nil {
		t.Fatalf("list links for device: %v", err)
	}
	if len(links) != 1 || links[0].SourcePort != "Gi0/24" {
		t.Fatalf("unexpected links: %+v", links)
	}

	got, err := store.GetDevice(sw.ID)
	if err != nil {
		t.Fatalf("get device: %v", err)
	}
	if len(got.Interfaces) != 1 || got.Interfaces[0].Name != "Gi0/1" {
		t.Fatalf("unexpected interfaces: %+v", got.Interfaces)
	}
}
