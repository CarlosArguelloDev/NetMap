package scanner

import (
	"strings"
)

// ouiTable maps uppercase 6-hex-char MAC prefixes (without separators) to vendor names.
var ouiTable = map[string]string{
	// Cisco & Meraki
	"00000C": "Cisco",
	"000142": "Cisco",
	"000C29": "VMware",
	"001A2B": "Cisco",
	"001B54": "Cisco",
	"0023AC": "Cisco",
	"002699": "Cisco",
	"005056": "VMware",
	"009027": "Intel",
	"00D0BA": "Cisco",
	"18E829": "Ubiquiti",
	"245EBE": "Ubiquiti",
	"44D9E7": "Ubiquiti",
	"687251": "Ubiquiti",
	"7483C2": "Ubiquiti",
	"784558": "Ubiquiti",
	"802AA8": "Ubiquiti",
	"B4FBE4": "Ubiquiti",
	"DC9FDB": "Ubiquiti",
	"E063DA": "Ubiquiti",
	"F09FC2": "Ubiquiti",
	"FC9FDB": "Ubiquiti",
	"00180A": "Cisco Meraki",
	"AC17C8": "Cisco Meraki",
	"E0CBBC": "Cisco Meraki",

	// MikroTik
	"000C42": "MikroTik",
	"18FD74": "MikroTik",
	"2CC81B": "MikroTik",
	"488F5A": "MikroTik",
	"4C5E0C": "MikroTik",
	"64D154": "MikroTik",
	"6C3B6B": "MikroTik",
	"744D28": "MikroTik",
	"B869F4": "MikroTik",
	"CC2DE0": "MikroTik",
	"D4CA6D": "MikroTik",
	"DC2C6E": "MikroTik",
	"E48D8C": "MikroTik",

	// Aruba / HPE / Juniper / Ruckus / Fortinet / Palo Alto
	"000B86": "Aruba / HPE",
	"001A1E": "Aruba / HPE",
	"204C03": "Aruba / HPE",
	"24DE7C": "Aruba / HPE",
	"480FCF": "HPE",
	"94F128": "Aruba / HPE",
	"000585": "Juniper",
	"2C6BF5": "Juniper",
	"40B4F0": "Juniper",
	"5C5EAB": "Juniper",
	"0010DB": "Juniper",
	"002275": "Ruckus",
	"58B633": "Ruckus",
	"C4108A": "Ruckus",
	"00090F": "Fortinet",
	"704CA5": "Fortinet",
	"906CAC": "Fortinet",
	"001B17": "Palo Alto",
	"B40C25": "Palo Alto",

	// TP-Link / Netgear / D-Link / ASUS
	"14CC20": "TP-Link",
	"50C7BF": "TP-Link",
	"54AF97": "TP-Link",
	"60E327": "TP-Link",
	"8416F9": "TP-Link",
	"98DAC4": "TP-Link",
	"B04E26": "TP-Link",
	"C025E9": "TP-Link",
	"D807B6": "TP-Link",
	"00146C": "Netgear",
	"001E2A": "Netgear",
	"204E7F": "Netgear",
	"28C68E": "Netgear",
	"6CB0CE": "Netgear",
	"A42B8C": "Netgear",
	"00055D": "D-Link",
	"1C7EE5": "D-Link",
	"28107B": "D-Link",
	"B8A386": "D-Link",
	"04D4C4": "ASUS",
	"10BF48": "ASUS",
	"2CFDA1": "ASUS",
	"50465D": "ASUS",
	"AC9E17": "ASUS",

	// Servers, PCs, Virtualization
	"00155D": "Microsoft Hyper-V",
	"0003FF": "Microsoft",
	"281878": "Microsoft",
	"525400": "QEMU / KVM",
	"080027": "VirtualBox",
	"001C42": "Parallels",
	"BC2411": "Proxmox",
	"001422": "Dell",
	"18A99B": "Dell",
	"246E96": "Dell",
	"549F35": "Dell",
	"B083FE": "Dell",
	"D4BE53": "Dell",
	"F8BC12": "Dell",
	"00215A": "HP",
	"3C4A92": "HP",
	"6C3BE5": "HP",
	"9457A5": "HP",
	"A0B3CC": "HP",
	"0021CC": "Lenovo",
	"28D244": "Lenovo",
	"507B9D": "Lenovo",
	"98FA9B": "Lenovo",
	"002590": "Supermicro",
	"AC1F6B": "Supermicro",
	"3CECEF": "Supermicro",
	"001B21": "Intel",
	"3C970E": "Intel",
	"6805CA": "Intel",
	"8C8D28": "Intel",
	"A4C3F0": "Intel",
	"00E04C": "Realtek",
	"52544C": "Realtek",

	// Apple / Samsung / Raspberry Pi / Synology
	"000393": "Apple",
	"28CFE9": "Apple",
	"3C0754": "Apple",
	"60F81D": "Apple",
	"88665A": "Apple",
	"A483E7": "Apple",
	"DC2B2A": "Apple",
	"F01898": "Apple",
	"001632": "Samsung",
	"508569": "Samsung",
	"8C7712": "Samsung",
	"B827EB": "Raspberry Pi",
	"DC4632": "Raspberry Pi",
	"E45F01": "Raspberry Pi",
	"2CCF67": "Raspberry Pi",
	"001132": "Synology",
	"9009D0": "Synology",

	// Cameras & Printers
	"2857BE": "Hikvision",
	"4419B6": "Hikvision",
	"54C415": "Hikvision",
	"8CC7AA": "Hikvision",
	"A41437": "Hikvision",
	"BCAD28": "Hikvision",
	"C056E3": "Hikvision",
	"14A78B": "Dahua",
	"3CE36B": "Dahua",
	"9002A9": "Dahua",
	"A0BD1D": "Dahua",
	"00408C": "Axis",
	"ACCC8E": "Axis",
	"B8A44F": "Axis",
	"001BA9": "Brother",
	"30055C": "Brother",
	"001E8F": "Canon",
	"180C77": "Canon",
	"0026AB": "Epson",
	"4437E6": "Epson",
	"0000AA": "Xerox",
	"9C934E": "Xerox",
	"0025B3": "HP",
}

// NormalizeMAC converts any standard MAC format (colon, dash, dot) to uppercase AA:BB:CC:DD:EE:FF.
// Returns empty string if the input does not contain 12 hexadecimal digits.
func NormalizeMAC(mac string) string {
	var hex strings.Builder
	for _, r := range strings.ToUpper(mac) {
		if (r >= '0' && r <= '9') || (r >= 'A' && r <= 'F') {
			hex.WriteRune(r)
		}
	}
	s := hex.String()
	if len(s) != 12 {
		return ""
	}
	return s[0:2] + ":" + s[2:4] + ":" + s[4:6] + ":" + s[6:8] + ":" + s[8:10] + ":" + s[10:12]
}

// LookupVendor resolves the manufacturer OUI from the first 3 bytes of a MAC address.
func LookupVendor(mac string) string {
	norm := NormalizeMAC(mac)
	if norm == "" {
		return ""
	}
	prefix := strings.ReplaceAll(norm[:8], ":", "")
	if vendor, ok := ouiTable[prefix]; ok {
		return vendor
	}
	return ""
}
