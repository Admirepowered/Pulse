package pulse

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newTestAppWithProfiles(t *testing.T, profiles map[string]string, activeName string) (*App, map[string]string) {
	t.Helper()
	dir := t.TempDir()
	profilesDir := filepath.Join(dir, "profiles")
	if err := os.MkdirAll(profilesDir, 0o755); err != nil {
		t.Fatalf("mkdir profiles: %v", err)
	}

	app := &App{
		dataDir:   dir,
		storePath: filepath.Join(dir, "store.json"),
		store: Store{
			Settings: defaultSettings(),
		},
	}

	ids := map[string]string{}
	for name, content := range profiles {
		id := "id-" + name
		path := filepath.Join(profilesDir, id+".yaml")
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatalf("write profile %s: %v", name, err)
		}
		app.store.Profiles = append(app.store.Profiles, Profile{
			ID:      id,
			Name:    name,
			Type:    "local",
			Path:    path,
			Enabled: true,
		})
		ids[name] = id
	}
	app.store.ActiveProfileID = ids[activeName]
	if err := app.saveStoreLocked(); err != nil {
		t.Fatalf("save store: %v", err)
	}
	return app, ids
}

const validProfileYAML = `
mixed-port: 7890
mode: rule
proxies:
  - name: good-socks
    type: socks5
    server: 127.0.0.1
    port: 1080
proxy-groups:
  - name: Proxy
    type: select
    proxies:
      - good-socks
      - DIRECT
rules:
  - MATCH,Proxy
`

const mixedUnsupportedProfileYAML = `
mixed-port: 7890
mode: rule
proxies:
  - name: good-socks
    type: socks5
    server: 127.0.0.1
    port: 1080
  - name: unsupported-node
    type: future-proto
    server: 1.2.3.4
    port: 443
proxy-groups:
  - name: Proxy
    type: select
    proxies:
      - good-socks
      - unsupported-node
      - DIRECT
rules:
  - MATCH,Proxy
`

const allUnsupportedProfileYAML = `
mixed-port: 7890
mode: rule
proxies:
  - name: only-unsupported
    type: future-proto
    server: 1.2.3.4
    port: 443
proxy-groups:
  - name: Proxy
    type: select
    proxies:
      - only-unsupported
rules:
  - MATCH,Proxy
`

const xhttpProfileYAML = `
mixed-port: 7890
mode: rule
proxies:
  - name: besnow-xhttp
    type: vless
    server: hk-river.besnow.xyz
    port: 443
    uuid: 0941d896-7835-4d4d-bcae-087ebd0fd1dd
    udp: true
    tls: true
    skip-cert-verify: true
    client-fingerprint: firefox
    servername: www.bing.com
    network: xhttp
    xhttp-opts:
      path: hk-river
      mode: stream-one
proxy-groups:
  - name: Proxy
    type: select
    proxies:
      - besnow-xhttp
      - DIRECT
rules:
  - MATCH,Proxy
`

func TestSetActiveProfileKeepsPreviousOnUnsupportedProfile(t *testing.T) {
	app, ids := newTestAppWithProfiles(t, map[string]string{
		"good": validProfileYAML,
		"bad":  allUnsupportedProfileYAML,
	}, "good")

	runtimePath := filepath.Join(app.dataDir, "pulse-runtime.yaml")
	if err := os.WriteFile(runtimePath, []byte("original-runtime-sentinel"), 0o644); err != nil {
		t.Fatalf("write runtime sentinel: %v", err)
	}

	err := app.SetActiveProfile(ids["bad"])
	if err == nil {
		t.Fatalf("expected error switching to all-unsupported profile, got nil")
	}
	if !strings.Contains(err.Error(), "已保留原订阅") {
		t.Fatalf("expected rollback message, got: %v", err)
	}
	if app.store.ActiveProfileID != ids["good"] {
		t.Fatalf("expected ActiveProfileID to remain %s, got %s", ids["good"], app.store.ActiveProfileID)
	}
	gotRuntime, err := os.ReadFile(runtimePath)
	if err != nil {
		t.Fatalf("read runtime sentinel: %v", err)
	}
	if string(gotRuntime) != "original-runtime-sentinel" {
		t.Fatalf("expected pulse-runtime.yaml to remain untouched on rejected switch")
	}
}

func TestSetActiveProfileSkipsPartialUnsupportedNodesAndLoadsXHTTP(t *testing.T) {
	app, ids := newTestAppWithProfiles(t, map[string]string{
		"good":  validProfileYAML,
		"mixed": mixedUnsupportedProfileYAML,
		"xhttp": xhttpProfileYAML,
	}, "good")

	if err := app.SetActiveProfile(ids["mixed"]); err != nil {
		t.Fatalf("expected mixed profile with unsupported node to skip and succeed, got: %v", err)
	}
	if app.store.ActiveProfileID != ids["mixed"] {
		t.Fatalf("expected ActiveProfileID=%s, got %s", ids["mixed"], app.store.ActiveProfileID)
	}

	if err := app.SetActiveProfile(ids["xhttp"]); err != nil {
		t.Fatalf("expected vless xhttp profile to succeed, got: %v", err)
	}
	if app.store.ActiveProfileID != ids["xhttp"] {
		t.Fatalf("expected ActiveProfileID=%s, got %s", ids["xhttp"], app.store.ActiveProfileID)
	}
}

func TestResolveStartableRuntimeConfigFallsBackToWorkingProfile(t *testing.T) {
	app, ids := newTestAppWithProfiles(t, map[string]string{
		"good": validProfileYAML,
		"bad":  allUnsupportedProfileYAML,
	}, "bad")
	app.lastWorkingProfileID = ids["good"]

	badProfile, _ := app.profileByIDLocked(ids["bad"])
	selected, runtimePath, err := app.resolveStartableRuntimeConfig(badProfile, app.store.Settings)
	if err != nil {
		t.Fatalf("expected fallback to working profile, got error: %v", err)
	}
	if selected.ID != ids["good"] {
		t.Fatalf("expected fallback profile %s, got %s", ids["good"], selected.ID)
	}
	if app.store.ActiveProfileID != ids["good"] {
		t.Fatalf("expected ActiveProfileID updated to fallback %s, got %s", ids["good"], app.store.ActiveProfileID)
	}
	if _, err := os.Stat(runtimePath); err != nil {
		t.Fatalf("expected runtime config written to %s: %v", runtimePath, err)
	}
}
