package scanner

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"netmap/internal/model"
)

// CommonPorts lists the lightweight TCP/UDP ports probed during base discovery.
var CommonPorts = []int{22, 53, 80, 161, 443, 445, 3389, 8080, 9100}

// ProbePorts checks common TCP ports concurrently on ip (plus SNMP port 161 if checkSNMP is true).
func ProbePorts(ctx context.Context, ip string, snmpResponsive bool) []int {
	tcpPorts := []int{22, 53, 80, 443, 445, 3389, 8080, 9100}

	var (
		mu   sync.Mutex
		wg   sync.WaitGroup
		open []int
	)
	if snmpResponsive {
		open = append(open, 161)
	}

	for _, port := range tcpPorts {
		wg.Add(1)
		go func(p int) {
			defer wg.Done()
			d := net.Dialer{Timeout: 350 * time.Millisecond}
			conn, err := d.DialContext(ctx, "tcp", fmt.Sprintf("%s:%d", ip, p))
			if err == nil {
				_ = conn.Close()
				mu.Lock()
				open = append(open, p)
				mu.Unlock()
			}
		}(port)
	}
	wg.Wait()

	sort.Ints(open)
	return open
}

// InferDeviceType classifies a device using gateway role, SNMP metadata, OUI vendor, hostname, and open ports.
func InferDeviceType(ip, gatewayIP, vendor, hostname, sysDescr string, openPorts []int, hasL2SwitchData bool) model.DeviceType {
	v := strings.ToLower(vendor)
	h := strings.ToLower(hostname)
	d := strings.ToLower(sysDescr)

	hasPort := func(target int) bool {
		for _, p := range openPorts {
			if p == target {
				return true
			}
		}
		return false
	}

	if ip != "" && ip == gatewayIP {
		return model.DeviceRouter
	}
	if strings.Contains(d, "router") || strings.Contains(d, "mikrotik") || strings.Contains(d, "routeros") ||
		strings.Contains(d, "edgeos") || strings.Contains(d, "fortigate") || strings.Contains(d, "pfsense") {
		return model.DeviceRouter
	}
	if hasL2SwitchData || strings.Contains(d, "switch") || strings.Contains(h, "sw-") || strings.Contains(h, "-sw") {
		return model.DeviceSwitch
	}
	if hasPort(9100) || containsAny(v, "brother", "canon", "epson", "xerox") || containsAny(h, "printer", "print", "mfp") {
		return model.DevicePrinter
	}
	if containsAny(v, "hikvision", "dahua", "axis") || containsAny(h, "cam", "nvr", "ipc") {
		return model.DeviceCamera
	}
	if containsAny(h, "router", "gw", "gateway", "fw", "firewall") || (hasPort(53) && (hasPort(80) || hasPort(443))) {
		return model.DeviceRouter
	}
	if containsAny(v, "ubiquiti", "cisco", "aruba", "juniper", "ruckus", "netgear") && hasPort(161) {
		return model.DeviceSwitch
	}
	if hasPort(3389) || (hasPort(445) && !hasPort(80) && !hasPort(443)) || containsAny(h, "pc", "laptop", "desktop", "workstation", "macbook", "ws-") {
		return model.DeviceWorkstation
	}
	if hasPort(22) || hasPort(80) || hasPort(443) || hasPort(8080) ||
		containsAny(v, "synology", "supermicro", "vmware", "proxmox", "qemu") ||
		containsAny(h, "srv", "server", "nas", "db", "api", "host", "node") {
		return model.DeviceServer
	}
	if containsAny(v, "apple", "dell", "lenovo", "microsoft", "intel", "realtek") {
		return model.DeviceWorkstation
	}
	return model.DeviceUnknown
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}
