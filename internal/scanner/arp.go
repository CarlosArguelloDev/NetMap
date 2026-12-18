package scanner

import (
	"bufio"
	"bytes"
	"net"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
)

var (
	winARPLineRe  = regexp.MustCompile(`^\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})\s+`)
	unixARPLineRe = regexp.MustCompile(`\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([0-9a-fA-F]{1,2}(?::[0-9a-fA-F]{1,2}){5})`)
)

// ReadARPTable returns a map of IP -> normalized MAC address from the OS ARP cache.
func ReadARPTable() (map[string]string, error) {
	switch runtime.GOOS {
	case "windows":
		out, err := exec.Command("arp", "-a").Output()
		if err != nil {
			return map[string]string{}, err
		}
		return ParseARPOutput(string(out)), nil
	case "linux":
		if raw, err := os.ReadFile("/proc/net/arp"); err == nil {
			parsed := ParseARPOutput(string(raw))
			if len(parsed) > 0 {
				return parsed, nil
			}
		}
		out, err := exec.Command("arp", "-an").Output()
		if err != nil {
			return map[string]string{}, err
		}
		return ParseARPOutput(string(out)), nil
	default:
		out, err := exec.Command("arp", "-an").Output()
		if err != nil {
			return map[string]string{}, err
		}
		return ParseARPOutput(string(out)), nil
	}
}

// ParseARPOutput parses Windows `arp -a`, Linux `/proc/net/arp`, and BSD/macOS `arp -an` outputs.
func ParseARPOutput(output string) map[string]string {
	result := make(map[string]string)
	scanner := bufio.NewScanner(strings.NewReader(output))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		// Windows format: 192.168.1.1           00-11-22-33-44-55     dynamic
		if m := winARPLineRe.FindStringSubmatch(line); len(m) == 3 {
			if mac := validUnicastMAC(m[2]); mac != "" {
				result[m[1]] = mac
			}
			continue
		}

		// macOS / BSD / Linux `arp -an` format: ? (192.168.1.1) at aa:bb:cc:dd:ee:ff ...
		if m := unixARPLineRe.FindStringSubmatch(line); len(m) == 3 {
			if mac := validUnicastMAC(padColonMAC(m[2])); mac != "" {
				result[m[1]] = mac
			}
			continue
		}

		// Linux `/proc/net/arp` format:
		// 192.168.1.1      0x1         0x2         aa:bb:cc:dd:ee:ff     *        eth0
		fields := strings.Fields(line)
		if len(fields) >= 4 && net.ParseIP(fields[0]) != nil {
			if mac := validUnicastMAC(fields[3]); mac != "" {
				result[fields[0]] = mac
			}
		}
	}
	return result
}

// padColonMAC zero-pads single-digit hex octets produced by BSD/macOS arp output (e.g. 0:1a -> 00:1a).
func padColonMAC(mac string) string {
	parts := strings.Split(mac, ":")
	if len(parts) != 6 {
		return mac
	}
	for i, p := range parts {
		if len(p) == 1 {
			parts[i] = "0" + p
		}
	}
	return strings.Join(parts, ":")
}

// validUnicastMAC normalizes raw and rejects empty, zeroed, or broadcast MAC addresses.
func validUnicastMAC(raw string) string {
	norm := NormalizeMAC(raw)
	if norm == "" || norm == "FF:FF:FF:FF:FF:FF" || norm == "00:00:00:00:00:00" {
		return ""
	}
	return norm
}

// DetectDefaultGateway returns the host's default IPv4 gateway if identifiable.
func DetectDefaultGateway() string {
	switch runtime.GOOS {
	case "windows":
		out, err := exec.Command("route", "print", "0.0.0.0").Output()
		if err != nil {
			return ""
		}
		sc := bufio.NewScanner(bytes.NewReader(out))
		for sc.Scan() {
			fields := strings.Fields(sc.Text())
			if len(fields) >= 4 && fields[0] == "0.0.0.0" && fields[1] == "0.0.0.0" {
				if ip := net.ParseIP(fields[2]); ip != nil && ip.To4() != nil {
					return ip.String()
				}
			}
		}
	case "linux":
		if raw, err := os.ReadFile("/proc/net/route"); err == nil {
			sc := bufio.NewScanner(bytes.NewReader(raw))
			for sc.Scan() {
				fields := strings.Fields(sc.Text())
				if len(fields) >= 3 && fields[1] == "00000000" {
					if gw := parseHexIPv4LE(fields[2]); gw != "" {
						return gw
					}
				}
			}
		}
	default:
		out, err := exec.Command("route", "-n", "get", "default").Output()
		if err != nil {
			return ""
		}
		sc := bufio.NewScanner(bytes.NewReader(out))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if strings.HasPrefix(line, "gateway:") {
				gw := strings.TrimSpace(strings.TrimPrefix(line, "gateway:"))
				if net.ParseIP(gw) != nil {
					return gw
				}
			}
		}
	}
	return ""
}

// parseHexIPv4LE decodes an 8-char little-endian hex IPv4 address from /proc/net/route.
func parseHexIPv4LE(hexStr string) string {
	if len(hexStr) != 8 {
		return ""
	}
	var b [4]byte
	for i := 0; i < 4; i++ {
		val := 0
		for j := 0; j < 2; j++ {
			c := hexStr[i*2+j]
			val <<= 4
			switch {
			case c >= '0' && c <= '9':
				val |= int(c - '0')
			case c >= 'a' && c <= 'f':
				val |= int(c-'a') + 10
			case c >= 'A' && c <= 'F':
				val |= int(c-'A') + 10
			default:
				return ""
			}
		}
		b[3-i] = byte(val)
	}
	ip := net.IPv4(b[0], b[1], b[2], b[3])
	if ip.IsUnspecified() {
		return ""
	}
	return ip.String()
}

// DetectLocalCIDRs returns non-loopback, non-link-local IPv4 interface CIDRs on the host.
func DetectLocalCIDRs() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	seen := make(map[string]bool)
	var cidrs []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			ipv4 := ipNet.IP.To4()
			if ipv4 == nil || ipv4.IsLoopback() || ipv4.IsLinkLocalUnicast() {
				continue
			}
			network := &net.IPNet{
				IP:   ipv4.Mask(ipNet.Mask),
				Mask: ipNet.Mask,
			}
			cidr := network.String()
			if !seen[cidr] {
				seen[cidr] = true
				cidrs = append(cidrs, cidr)
			}
		}
	}
	return cidrs
}
