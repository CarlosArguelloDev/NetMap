package scanner

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"time"
)

// ResolveHostname attempts reverse DNS, NetBIOS Node Status (UDP/137), and unicast mDNS PTR (UDP/5353).
func ResolveHostname(ctx context.Context, ip string) string {
	if host := lookupReverseDNS(ctx, ip); host != "" {
		return host
	}
	if host := lookupNetBIOS(ctx, ip); host != "" {
		return host
	}
	if host := lookupMDNS(ctx, ip); host != "" {
		return host
	}
	return ""
}

// lookupReverseDNS resolves an IP address via PTR lookup using the OS DNS resolver.
func lookupReverseDNS(ctx context.Context, ip string) string {
	lookupCtx, cancel := context.WithTimeout(ctx, 400*time.Millisecond)
	defer cancel()

	names, err := net.DefaultResolver.LookupAddr(lookupCtx, ip)
	if err != nil || len(names) == 0 {
		return ""
	}
	return cleanHostname(names[0])
}

// lookupNetBIOS sends a lightweight NBSTAT query to UDP port 137 to read the host's NetBIOS name.
func lookupNetBIOS(ctx context.Context, ip string) string {
	conn, err := net.DialTimeout("udp", net.JoinHostPort(ip, "137"), 300*time.Millisecond)
	if err != nil {
		return ""
	}
	defer conn.Close()

	deadline := time.Now().Add(350 * time.Millisecond)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)

	// RFC 1002 NBSTAT query for wildcard "*" (encoded as CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA)
	pkt := []byte{
		0xA2, 0x48, // Transaction ID
		0x00, 0x00, // Flags
		0x00, 0x01, // Questions: 1
		0x00, 0x00, // Answer RRs
		0x00, 0x00, // Authority RRs
		0x00, 0x00, // Additional RRs
		0x20, // Label length 32
		'C', 'K', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A',
		'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A',
		0x00,       // Root label
		0x00, 0x21, // Type: NBSTAT
		0x00, 0x01, // Class: IN
	}

	if _, err := conn.Write(pkt); err != nil {
		return ""
	}

	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil || n < 57 {
		return ""
	}

	// Skip header (12) + query echo (38) + answer header up to RDLENGTH/num_names.
	// Standard NBSTAT response places NUMBER_OF_NAMES at offset 56.
	numNames := int(buf[56])
	offset := 57
	for i := 0; i < numNames && offset+18 <= n; i++ {
		rawName := string(buf[offset : offset+15])
		nameType := buf[offset+15]
		flags := binary.BigEndian.Uint16(buf[offset+16 : offset+18])
		offset += 18

		isGroup := (flags & 0x8000) != 0
		if !isGroup && (nameType == 0x00 || nameType == 0x20) {
			name := strings.TrimSpace(rawName)
			if name != "" && !strings.HasPrefix(name, "__MSBROWSE__") {
				return name
			}
		}
	}
	return ""
}

// lookupMDNS sends a unicast PTR query for <reversed-ip>.in-addr.arpa to UDP 5353.
func lookupMDNS(ctx context.Context, ip string) string {
	parsed := net.ParseIP(ip).To4()
	if parsed == nil {
		return ""
	}
	conn, err := net.DialTimeout("udp", net.JoinHostPort(ip, "5353"), 300*time.Millisecond)
	if err != nil {
		return ""
	}
	defer conn.Close()

	deadline := time.Now().Add(350 * time.Millisecond)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)

	qname := fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa", parsed[3], parsed[2], parsed[1], parsed[0])
	pkt := buildDNSPTRQuery(qname)
	if _, err := conn.Write(pkt); err != nil {
		return ""
	}

	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil || n < 12 {
		return ""
	}
	ancount := binary.BigEndian.Uint16(buf[6:8])
	if ancount == 0 {
		return ""
	}

	// Walk past question section to first answer RR
	pos := 12
	pos = skipDNSName(buf[:n], pos)
	if pos < 0 || pos+4 > n {
		return ""
	}
	pos += 4 // QTYPE + QCLASS

	if pos+12 > n {
		return ""
	}
	pos = skipDNSName(buf[:n], pos)
	if pos < 0 || pos+10 > n {
		return ""
	}
	rtype := binary.BigEndian.Uint16(buf[pos : pos+2])
	rdlen := int(binary.BigEndian.Uint16(buf[pos+8 : pos+10]))
	pos += 10
	if rtype != 12 || pos+rdlen > n {
		return ""
	}
	name := readDNSName(buf[:n], pos)
	return cleanHostname(name)
}

// buildDNSPTRQuery encodes a standard DNS PTR query packet (ID=0) for unicast mDNS probing.
func buildDNSPTRQuery(qname string) []byte {
	pkt := []byte{
		0x00, 0x00, // ID = 0 for mDNS
		0x00, 0x00, // Flags
		0x00, 0x01, // QDCOUNT
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	}
	for _, label := range strings.Split(qname, ".") {
		pkt = append(pkt, byte(len(label)))
		pkt = append(pkt, label...)
	}
	pkt = append(pkt, 0x00, 0x00, 0x0C, 0x00, 0x01) // PTR IN
	return pkt
}

// skipDNSName advances pos past an uncompressed or pointer-compressed DNS domain name.
func skipDNSName(msg []byte, pos int) int {
	for pos < len(msg) {
		l := int(msg[pos])
		if l == 0 {
			return pos + 1
		}
		if (l & 0xC0) == 0xC0 {
			return pos + 2
		}
		pos += 1 + l
	}
	return -1
}

// readDNSName decodes a DNS domain name starting at pos, following RFC 1035 compression pointers.
func readDNSName(msg []byte, pos int) string {
	var labels []string
	visited := 0
	for pos < len(msg) && visited < 16 {
		l := int(msg[pos])
		if l == 0 {
			break
		}
		if (l & 0xC0) == 0xC0 {
			if pos+1 >= len(msg) {
				break
			}
			ptr := int(binary.BigEndian.Uint16(msg[pos:pos+2]) & 0x3FFF)
			pos = ptr
			visited++
			continue
		}
		pos++
		if pos+l > len(msg) {
			break
		}
		labels = append(labels, string(msg[pos:pos+l]))
		pos += l
	}
	return strings.Join(labels, ".")
}

// cleanHostname trims trailing dots and .local suffixes from resolved hostnames.
func cleanHostname(name string) string {
	name = strings.TrimSpace(strings.TrimSuffix(name, "."))
	name = strings.TrimSuffix(name, ".local")
	return name
}
