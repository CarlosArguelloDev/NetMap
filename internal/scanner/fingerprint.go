package scanner

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"netmap/internal/model"
)

// CommonPorts lists the lightweight TCP/UDP ports probed during base discovery.
var CommonPorts = []int{22, 53, 80, 161, 443, 445, 554, 3389, 8080, 9100}

var htmlTitleRe = regexp.MustCompile(`(?is)<title[^>]*>\s*(.*?)\s*</title>`)

// HTTPFingerprint holds lightweight HTTP banner/title identification extracted from ports 80/443/8080.
type HTTPFingerprint struct {
	Vendor   string
	Title    string
	Server   string
	HintType model.DeviceType
}

// ProbePorts checks common TCP ports concurrently on ip (plus SNMP port 161 if snmpResponsive is true).
func ProbePorts(ctx context.Context, ip string, snmpResponsive bool) []int {
	tcpPorts := []int{22, 53, 80, 443, 445, 554, 3389, 8080, 9100}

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

// ProbeHTTPFingerprint performs a fast single HTTP GET on open web ports (80, 443, 8080)
// to infer vendor, title, and device type when L2 ARP/OUI is unavailable across VLANs.
func ProbeHTTPFingerprint(ctx context.Context, ip string, openPorts []int) HTTPFingerprint {
	type webTarget struct {
		port   int
		scheme string
	}
	var targets []webTarget
	for _, p := range openPorts {
		switch p {
		case 80:
			targets = append(targets, webTarget{port: 80, scheme: "http"})
		case 443:
			targets = append(targets, webTarget{port: 443, scheme: "https"})
		case 8080:
			targets = append(targets, webTarget{port: 8080, scheme: "http"})
		}
	}
	if len(targets) == 0 {
		return HTTPFingerprint{}
	}

	client := &http.Client{
		Timeout: 550 * time.Millisecond,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // local device fingerprinting
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	for _, t := range targets {
		reqCtx, cancel := context.WithTimeout(ctx, 600*time.Millisecond)
		url := fmt.Sprintf("%s://%s:%d/", t.scheme, ip, t.port)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, url, nil)
		if err != nil {
			cancel()
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			continue
		}
		bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		cancel()

		title := ""
		if m := htmlTitleRe.FindSubmatch(bodyBytes); len(m) == 2 {
			title = strings.Join(strings.Fields(string(m[1])), " ")
		}
		fp := MatchHTTPBanner(resp.Header.Get("Server"), resp.Header.Get("WWW-Authenticate"), title)
		if fp.Vendor != "" || fp.Title != "" || fp.Server != "" || fp.HintType != "" {
			return fp
		}
	}
	return HTTPFingerprint{}
}

// MatchHTTPBanner maps HTTP Server, WWW-Authenticate, and HTML <title> values to vendor & device hints.
func MatchHTTPBanner(serverHeader, wwwAuth, title string) HTTPFingerprint {
	fp := HTTPFingerprint{
		Server: strings.TrimSpace(serverHeader),
		Title:  strings.TrimSpace(title),
	}
	combined := strings.ToLower(strings.Join([]string{serverHeader, wwwAuth, title}, " "))

	switch {
	case containsAny(combined, "app-webs", "dnvrs-webs", "hikvision", "ds-2cd", "ip camera"):
		fp.Vendor = "Hikvision"
		fp.HintType = model.DeviceCamera
	case containsAny(combined, "dahua", "dh-sd", "web service"):
		if strings.Contains(combined, "dahua") || strings.Contains(combined, "dh-sd") {
			fp.Vendor = "Dahua"
			fp.HintType = model.DeviceCamera
		}
	case containsAny(combined, "axis"):
		fp.Vendor = "Axis"
		fp.HintType = model.DeviceCamera
	case containsAny(combined, "reolink"):
		fp.Vendor = "Reolink"
		fp.HintType = model.DeviceCamera
	case containsAny(combined, "routeros", "mikrotik"):
		fp.Vendor = "MikroTik"
		fp.HintType = model.DeviceRouter
	case containsAny(combined, "unifi", "edgeos", "edgerouter", "airos", "ubiquiti"):
		fp.Vendor = "Ubiquiti"
		fp.HintType = model.DeviceRouter
	case containsAny(combined, "tp-link", "archer", "omada"):
		fp.Vendor = "TP-Link"
		fp.HintType = model.DeviceRouter
	case containsAny(combined, "openwrt", "luci"):
		fp.Vendor = "OpenWrt"
		fp.HintType = model.DeviceRouter
	case containsAny(combined, "pfsense", "opnsense"):
		fp.Vendor = "Netgate / OPNsense"
		fp.HintType = model.DeviceRouter
	case containsAny(combined, "fortigate", "fortinet"):
		fp.Vendor = "Fortinet"
		fp.HintType = model.DeviceRouter
	case containsAny(combined, "proxmox"):
		fp.Vendor = "Proxmox"
		fp.HintType = model.DeviceServer
	case containsAny(combined, "synology", "diskstation"):
		fp.Vendor = "Synology"
		fp.HintType = model.DeviceServer
	case containsAny(combined, "truenas", "freenas"):
		fp.Vendor = "TrueNAS"
		fp.HintType = model.DeviceServer
	case containsAny(combined, "home assistant"):
		fp.Vendor = "Home Assistant"
		fp.HintType = model.DeviceServer
	case containsAny(combined, "pi-hole", "pihole"):
		fp.Vendor = "Raspberry Pi"
		fp.HintType = model.DeviceServer
	case containsAny(combined, "laserjet", "officejet", "deskjet", "hp "):
		fp.Vendor = "HP"
		fp.HintType = model.DevicePrinter
	case containsAny(combined, "epson"):
		fp.Vendor = "Epson"
		fp.HintType = model.DevicePrinter
	case containsAny(combined, "brother"):
		fp.Vendor = "Brother"
		fp.HintType = model.DevicePrinter
	case containsAny(combined, "canon"):
		fp.Vendor = "Canon"
		fp.HintType = model.DevicePrinter
	case containsAny(combined, "xerox"):
		fp.Vendor = "Xerox"
		fp.HintType = model.DevicePrinter
	}
	return fp
}

// InferDeviceType classifies a device using gateway role, SNMP/HTTP metadata, OUI vendor, hostname, and open ports.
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
	if containsAny(d, "router", "mikrotik", "routeros", "edgeos", "fortigate", "pfsense", "opnsense", "openwrt", "archer") {
		return model.DeviceRouter
	}
	if hasL2SwitchData || strings.Contains(d, "switch") || strings.Contains(h, "sw-") || strings.Contains(h, "-sw") {
		return model.DeviceSwitch
	}
	if hasPort(9100) || containsAny(v, "brother", "canon", "epson", "xerox") ||
		containsAny(h, "printer", "print", "mfp", "laserjet", "officejet", "deskjet", "epson", "brother", "canon", "xerox", "kyocera") ||
		containsAny(d, "laserjet", "officejet", "printer") {
		return model.DevicePrinter
	}
	if hasPort(554) || containsAny(v, "hikvision", "dahua", "axis", "reolink") ||
		containsAny(h, "ds-2cd", "ds-7", "hikvision", "dahua", "reolink", "tapo", "ezviz", "cam", "nvr", "ipc") ||
		containsAny(d, "app-webs", "dnvrs-webs", "hikvision", "dahua", "ip camera") {
		return model.DeviceCamera
	}
	if containsAny(h, "router", "bbrouter", "archer", "mikrotik", "routeros", "openwrt", "unifi", "edgeos", "gw", "gateway", "fw", "firewall") ||
		(hasPort(53) && (hasPort(80) || hasPort(443))) {
		return model.DeviceRouter
	}
	if containsAny(v, "ubiquiti", "cisco", "aruba", "juniper", "ruckus", "netgear") && hasPort(161) {
		return model.DeviceSwitch
	}
	if hasPort(3389) || (hasPort(445) && !hasPort(80) && !hasPort(443)) ||
		containsAny(h, "pc", "laptop", "desktop", "workstation", "macbook", "ws-") {
		return model.DeviceWorkstation
	}
	if hasPort(22) || hasPort(80) || hasPort(443) || hasPort(8080) ||
		containsAny(v, "synology", "supermicro", "vmware", "proxmox", "qemu", "truenas") ||
		containsAny(h, "srv", "server", "nas", "db", "api", "host", "node", "proxmox", "pve", "synology", "truenas", "esxi", "raspberry", "rpi", "pihole") {
		return model.DeviceServer
	}
	if containsAny(v, "apple", "dell", "lenovo", "microsoft", "intel", "realtek") {
		return model.DeviceWorkstation
	}
	return model.DeviceUnknown
}

// containsAny reports whether s contains at least one of the provided substrings.
func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}
