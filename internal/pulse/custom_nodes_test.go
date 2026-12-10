package pulse

import (
	"testing"

	"github.com/metacubex/mihomo/adapter"
	"gopkg.in/yaml.v3"
)

func TestProxyNodeConfigToYAMLValidInMihomo(t *testing.T) {
	nodes := []ProxyNodeConfig{
		{
			Name:     "ss-node",
			Type:     "ss",
			Server:   "1.2.3.4",
			Port:     8388,
			Cipher:   "auto", // should normalize to valid SS cipher
			Password: "secret-password",
			UDP:      true,
		},
		{
			Name:    "vmess-ws",
			Type:    "vmess",
			Server:  "example.com",
			Port:    443,
			UUID:    "11111111-1111-1111-1111-111111111111",
			AlterID: 0,
			Network: "ws",
			WSPath:  "/ws",
			TLS:     true,
			SNI:     "sni.example.com",
		},
		{
			Name:    "vless-grpc",
			Type:    "vless",
			Server:  "example.com",
			Port:    443,
			UUID:    "22222222-2222-2222-2222-222222222222",
			Network: "grpc",
			WSPath:  "my-grpc",
			SNI:     "vless.example.com",
		},
		{
			Name:     "trojan-node",
			Type:     "trojan",
			Server:   "trojan.example.com",
			Port:     443,
			Password: "trojan-password",
			SNI:      "trojan.example.com",
		},
		{
			Name:     "socks5-landing",
			Type:     "socks5",
			Server:   "5.6.7.8",
			Port:     1080,
			Username: "user1",
			Password: "pass1",
			UDP:      true,
		},
		{
			Name:     "http-landing",
			Type:     "http",
			Server:   "5.6.7.8",
			Port:     8080,
			Username: "user1",
			Password: "pass1",
		},
	}

	for _, cfg := range nodes {
		t.Run(cfg.Name, func(t *testing.T) {
			yamlNode := proxyNodeConfigToYAML(cfg)
			raw, err := yaml.Marshal(yamlNode)
			if err != nil {
				t.Fatalf("marshal yaml: %v", err)
			}
			var mapping map[string]any
			if err := yaml.Unmarshal(raw, &mapping); err != nil {
				t.Fatalf("unmarshal mapping: %v", err)
			}
			if _, err := adapter.ParseProxy(mapping); err != nil {
				t.Fatalf("mihomo rejected generated proxy YAML:\n%s\nerror: %v", string(raw), err)
			}
		})
	}
}

func TestMergeCustomNodesAndRelayChains(t *testing.T) {
	baseYAML := `
proxies:
  - name: Airport-HK
    type: ss
    server: hk.example.com
    port: 8388
    cipher: aes-256-gcm
    password: pass
proxy-groups:
  - name: Proxy
    type: select
    proxies:
      - Airport-HK
  - name: Auto
    type: url-test
    proxies:
      - Airport-HK
rules:
  - MATCH,Proxy
`
	entry := CustomNodeEntry{
		Nodes: []ProxyNodeConfig{
			{
				Name:     "Res-Socks5",
				Type:     "socks5",
				Server:   "9.9.9.9",
				Port:     1080,
				Username: "u",
				Password: "p",
				UDP:      true,
			},
		},
		RelayChains: []RelayChainConfig{
			{
				Name:  "HK-To-Res",
				Node1: "Airport-HK",
				Node2: "Res-Socks5",
			},
			{
				Name:  "Broken-Chain",
				Node1: "Missing-Node",
				Node2: "Res-Socks5",
			},
		},
	}

	merged, err := mergeRuntimeConfig([]byte(baseYAML), defaultSettings(), "127.0.0.1:9090", nil, entry)
	if err != nil {
		t.Fatalf("mergeRuntimeConfig failed: %v", err)
	}

	var parsed struct {
		Proxies     []map[string]any `yaml:"proxies"`
		ProxyGroups []struct {
			Name    string   `yaml:"name"`
			Type    string   `yaml:"type"`
			Proxies []string `yaml:"proxies"`
		} `yaml:"proxy-groups"`
	}
	if err := yaml.Unmarshal(merged, &parsed); err != nil {
		t.Fatalf("unmarshal merged YAML: %v", err)
	}

	var foundChain map[string]any
	for _, p := range parsed.Proxies {
		if _, err := adapter.ParseProxy(p); err != nil {
			t.Fatalf("proxy %v invalid in mihomo: %v", p["name"], err)
		}
		if p["name"] == "HK-To-Res-chain" {
			foundChain = p
		}
		if p["name"] == "Broken-Chain-chain" {
			t.Fatalf("broken chain should not have been emitted")
		}
	}
	if foundChain == nil {
		t.Fatalf("expected HK-To-Res-chain proxy in merged config:\n%s", string(merged))
	}
	if foundChain["dialer-proxy"] != "Airport-HK" {
		t.Fatalf("expected dialer-proxy=Airport-HK, got %v", foundChain["dialer-proxy"])
	}

	var proxyGroupProxies []string
	var autoGroupProxies []string
	for _, g := range parsed.ProxyGroups {
		if g.Name == "Proxy" {
			proxyGroupProxies = g.Proxies
		}
		if g.Name == "Auto" {
			autoGroupProxies = g.Proxies
		}
	}
	contains := func(list []string, want string) bool {
		for _, v := range list {
			if v == want {
				return true
			}
		}
		return false
	}
	if !contains(proxyGroupProxies, "HK-To-Res-chain") || !contains(proxyGroupProxies, "Res-Socks5") {
		t.Fatalf("select group Proxy should include relay chain and custom node, got %v", proxyGroupProxies)
	}
	if contains(autoGroupProxies, "HK-To-Res-chain") {
		t.Fatalf("url-test group Auto should not be mutated with relay chain, got %v", autoGroupProxies)
	}
}
