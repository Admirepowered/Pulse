package pulse

import (
	"strings"
	"testing"
)

func TestMergeRuntimeConfigWritesTunSettings(t *testing.T) {
	settings := defaultSettings()
	settings.Secret = "secret"
	settings.TunEnabled = true
	settings.TunDriver = "tap"
	settings.TunDevice = "Clash"
	settings.TunMTU = 9000
	settings.TunInet4Address = "198.18.0.1/30"
	settings.TunInterface = "Ethernet"
	settings.TunDNSHijack = []string{"any:53"}

	output, err := mergeRuntimeConfig([]byte("proxies: []\nproxy-groups: []\nrules: []\n"), settings, "127.0.0.1:9090", nil, CustomNodeEntry{})
	if err != nil {
		t.Fatal(err)
	}
	text := string(output)
	for _, want := range []string{
		"interface-name: Ethernet",
		"tun:",
		"enable: true",
		"driver: tap",
		"device: Clash",
		"mtu: 9000",
		"inet4-address: 198.18.0.1/30",
		"auto-route: true",
		"auto-detect-interface: true",
		"dns-hijack:",
		"- any:53",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("runtime config missing %q:\n%s", want, text)
		}
	}
}

func TestNormalizedTunDriver(t *testing.T) {
	if got := normalizedTunDriver(""); got != "wintun" {
		t.Fatalf("empty driver = %q, want wintun", got)
	}
	if got := normalizedTunDriver("wintun"); got != "wintun" {
		t.Fatalf("wintun driver = %q, want wintun", got)
	}
	if got := normalizedTunDriver("tap"); got != "tap" {
		t.Fatalf("tap driver = %q, want tap", got)
	}
	if got := normalizedTunDriver("tap-windows6"); got != "tap" {
		t.Fatalf("tap-windows6 driver = %q, want tap", got)
	}
}
