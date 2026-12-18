package scanner

import (
	"testing"

	"netmap/internal/model"
)

func TestExpandCIDRs(t *testing.T) {
	hosts, err := ExpandCIDRs([]string{"192.168.10.0/29"})
	if err != nil {
		t.Fatalf("expand /29: %v", err)
	}
	if len(hosts) != 6 {
		t.Fatalf("expected 6 usable hosts in /29, got %d (%v)", len(hosts), hosts)
	}
	if hosts[0] != "192.168.10.1" || hosts[5] != "192.168.10.6" {
		t.Fatalf("unexpected /29 range: %v", hosts)
	}

	// Deduplication across overlapping inputs
	hosts, err = ExpandCIDRs([]string{"10.0.0.1", "10.0.0.0/30"})
	if err != nil {
		t.Fatalf("expand mixed: %v", err)
	}
	if len(hosts) != 2 {
		t.Fatalf("expected 2 deduplicated hosts, got %d (%v)", len(hosts), hosts)
	}
}

func TestLookupVendorAndNormalizeMAC(t *testing.T) {
	if got := NormalizeMAC("18-e8-29-aa-bb-cc"); got != "18:E8:29:AA:BB:CC" {
		t.Fatalf("unexpected normalized MAC: %q", got)
	}
	if vendor := LookupVendor("18-e8-29-aa-bb-cc"); vendor != "Ubiquiti" {
		t.Fatalf("expected Ubiquiti, got %q", vendor)
	}
	if vendor := LookupVendor("28:57:BE:11:22:33"); vendor != "Hikvision" {
		t.Fatalf("expected Hikvision, got %q", vendor)
	}
}

func TestParseARPOutput(t *testing.T) {
	sample := `
Interface: 192.168.1.50 --- 0x6
  Internet Address      Physical Address      Type
  192.168.1.1           18-e8-29-4a-10-01     dynamic
  192.168.1.255         ff-ff-ff-ff-ff-ff     static

? (192.168.1.2) at 0:1a:2b:88:22:10 on en0 ifscope [ethernet]
192.168.1.80     0x1         0x2         00:25:b3:66:20:80     *        eth0
`
	table := ParseARPOutput(sample)
	if table["192.168.1.1"] != "18:E8:29:4A:10:01" {
		t.Fatalf("missing windows arp entry: %+v", table)
	}
	if _, hasBroadcast := table["192.168.1.255"]; hasBroadcast {
		t.Fatalf("broadcast MAC should be ignored")
	}
	if table["192.168.1.2"] != "00:1A:2B:88:22:10" {
		t.Fatalf("missing unix arp entry with padded octet: %+v", table)
	}
	if table["192.168.1.80"] != "00:25:B3:66:20:80" {
		t.Fatalf("missing /proc/net/arp entry: %+v", table)
	}
}

func TestInferDeviceType(t *testing.T) {
	if dt := InferDeviceType("192.168.1.1", "192.168.1.1", "Ubiquiti", "gw", "", []int{80, 443}, false); dt != model.DeviceRouter {
		t.Fatalf("expected router, got %s", dt)
	}
	if dt := InferDeviceType("192.168.1.80", "192.168.1.1", "HP", "printer01", "", []int{80, 9100}, false); dt != model.DevicePrinter {
		t.Fatalf("expected printer, got %s", dt)
	}
	if dt := InferDeviceType("192.168.1.90", "192.168.1.1", "Hikvision", "cam-01", "", []int{80}, false); dt != model.DeviceCamera {
		t.Fatalf("expected camera, got %s", dt)
	}
	if dt := InferDeviceType("192.168.16.11", "192.168.0.3", "", "DS-2CD1T47G2-L20221009AAWRK67739869", "", []int{80}, false); dt != model.DeviceCamera {
		t.Fatalf("expected Hikvision DS-2CD hostname to be camera even without MAC/OUI, got %s", dt)
	}
	if dt := InferDeviceType("192.168.16.12", "192.168.0.3", "", "", "", []int{80, 554}, false); dt != model.DeviceCamera {
		t.Fatalf("expected RTSP port 554 host to be camera, got %s", dt)
	}
	if dt := InferDeviceType("192.168.1.2", "192.168.1.1", "Cisco", "sw-01", "Cisco IOS", []int{22, 161}, true); dt != model.DeviceSwitch {
		t.Fatalf("expected switch, got %s", dt)
	}
}

func TestMatchHTTPBanner(t *testing.T) {
	fp := MatchHTTPBanner("App-webs/", "", "Login")
	if fp.Vendor != "Hikvision" || fp.HintType != model.DeviceCamera {
		t.Fatalf("expected Hikvision camera from App-webs, got %+v", fp)
	}
	fp2 := MatchHTTPBanner("lighttpd", "", "Pi-hole Admin Console")
	if fp2.Vendor != "Raspberry Pi" || fp2.HintType != model.DeviceServer {
		t.Fatalf("expected Raspberry Pi server from Pi-hole title, got %+v", fp2)
	}
}

func TestBuildTopologyLinks(t *testing.T) {
	gw := model.Device{
		ID: "dev-gw", IP: "192.168.1.1", MAC: "18:E8:29:4A:10:01", DeviceType: model.DeviceRouter,
		Neighbors: []model.NeighborInfo{{LocalPort: "eth1", RemoteDevice: "sw-01", RemotePort: "Gi0/24", RemoteIP: "192.168.1.2", Protocol: "lldp"}},
	}
	sw := model.Device{
		ID: "dev-sw", IP: "192.168.1.2", MAC: "00:1A:2B:88:22:10", Hostname: "sw-01", DeviceType: model.DeviceSwitch,
		Neighbors: []model.NeighborInfo{{LocalPort: "Gi0/24", RemoteDevice: "gw", RemotePort: "eth1", RemoteIP: "192.168.1.1", Protocol: "lldp"}},
	}
	pc := model.Device{
		ID: "dev-pc", IP: "192.168.1.50", MAC: "18:A9:9B:12:44:50", DeviceType: model.DeviceWorkstation,
	}
	iot := model.Device{
		ID: "dev-iot", IP: "192.168.1.120", MAC: "B8:27:EB:31:77:20", DeviceType: model.DeviceUnknown,
	}

	snmpResults := map[string]*SNMPResult{
		"dev-sw": {
			MACTable: map[string]string{
				"18:E8:29:4A:10:01": "Gi0/24", // uplink port -> should be skipped for MAC attachment
				"18:A9:9B:12:44:50": "Gi0/4",  // workstation on access port
			},
		},
	}

	links := BuildTopologyLinks([]model.Device{gw, sw, pc, iot}, snmpResults, "192.168.1.1")
	if len(links) != 3 {
		t.Fatalf("expected 3 deduplicated links (lldp + mac + l3), got %d: %+v", len(links), links)
	}

	var hasLLDP, hasMAC, hasL3 bool
	for _, l := range links {
		switch l.LinkType {
		case model.LinkL2LLDP:
			hasLLDP = true
		case model.LinkL2MAC:
			hasMAC = l.SourceID == "dev-sw" && l.TargetID == "dev-pc" && l.SourcePort == "Gi0/4"
		case model.LinkL3Inferred:
			hasL3 = l.SourceID == "dev-gw" && l.TargetID == "dev-iot"
		}
	}
	if !hasLLDP || !hasMAC || !hasL3 {
		t.Fatalf("expected lldp=%v mac=%v l3=%v in %+v", hasLLDP, hasMAC, hasL3, links)
	}
}

func TestBuildTopologyLinksMultiVLAN(t *testing.T) {
	coreGW := model.Device{ID: "dev-gw", IP: "192.168.0.3", DeviceType: model.DeviceRouter}
	vlan16Router := model.Device{ID: "dev-16-1", IP: "192.168.16.1", DeviceType: model.DeviceRouter}
	vlan16Cam := model.Device{ID: "dev-16-11", IP: "192.168.16.11", DeviceType: model.DeviceCamera}
	vlan20Host := model.Device{ID: "dev-20-50", IP: "192.168.20.50", DeviceType: model.DeviceServer}

	links := BuildTopologyLinks([]model.Device{coreGW, vlan16Router, vlan16Cam, vlan20Host}, nil, "192.168.0.3")
	if len(links) != 3 {
		t.Fatalf("expected 3 multi-VLAN L3 links, got %d: %+v", len(links), links)
	}
	var linkedCamToV16GW, linkedV16ToCore, linkedV20ToCore bool
	for _, l := range links {
		if l.SourceID == "dev-16-1" && l.TargetID == "dev-16-11" {
			linkedCamToV16GW = true
		}
		if l.SourceID == "dev-gw" && l.TargetID == "dev-16-1" {
			linkedV16ToCore = true
		}
		if l.SourceID == "dev-gw" && l.TargetID == "dev-20-50" {
			linkedV20ToCore = true
		}
	}
	if !linkedCamToV16GW || !linkedV16ToCore || !linkedV20ToCore {
		t.Fatalf("unexpected multi-VLAN topology links: %+v", links)
	}
}
