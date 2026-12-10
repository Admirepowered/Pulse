package pulse

import (
	"archive/zip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVersionGreaterUsesPBuildFirst(t *testing.T) {
	tests := []struct {
		name    string
		latest  string
		current string
		want    bool
	}{
		{name: "plain p newer", latest: "P66", current: "P65", want: true},
		{name: "plain p older", latest: "P64", current: "P65", want: false},
		{name: "tagged p newer", latest: "0.1.1-P66", current: "P65", want: true},
		{name: "tagged p older", latest: "0.2.0-P64", current: "P65", want: false},
		{name: "both tagged p newer", latest: "0.1.2-P66", current: "0.1.1-P65", want: true},
		{name: "semver fallback", latest: "0.1.2", current: "0.1.1", want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := versionGreater(tt.latest, tt.current); got != tt.want {
				t.Fatalf("versionGreater(%q, %q) = %t, want %t", tt.latest, tt.current, got, tt.want)
			}
		})
	}
}

func TestUpdateVersionFromArchiveAsset(t *testing.T) {
	tests := map[string]string{
		"Pulse-P66-windows-amd64.exe.zip":                  "P66",
		"Pulse-P66-windows-app-embedded-amd64.exe.zip":     "P66",
		"Pulse-P66-windows-service-embedded-amd64.exe.zip": "P66",
		"Pulse-0.1.1-P66-linux-ubuntu24-amd64.tar.gz":      "0.1.1-P66",
		"Pulse-0.1.1-P66-darwin-arm64.zip":                 "0.1.1-P66",
	}
	for asset, want := range tests {
		if got := updateVersionFromAsset(asset, "v0.1.0"); got != want {
			t.Fatalf("updateVersionFromAsset(%q) = %q, want %q", asset, got, want)
		}
	}
}

func TestUpdateAssetPriorityMatchesBuildVariant(t *testing.T) {
	tests := []struct {
		name        string
		wantVariant string
		ok          bool
	}{
		{name: "Pulse-P90-windows-amd64.exe.zip", wantVariant: "", ok: true},
		{name: "Pulse-P90-windows-app-embedded-amd64.exe.zip", wantVariant: "", ok: false},
		{name: "Pulse-P90-windows-service-embedded-amd64.exe.zip", wantVariant: "", ok: false},
		{name: "Pulse-P90-windows-app-embedded-amd64.exe.zip", wantVariant: "app-embedded", ok: true},
		{name: "Pulse-P90-windows-amd64.exe.zip", wantVariant: "app-embedded", ok: false},
		{name: "Pulse-P90-windows-service-embedded-amd64.exe.zip", wantVariant: "app-embedded", ok: false},
		{name: "Pulse-P90-windows-service-embedded-amd64.exe.zip", wantVariant: "service-embedded", ok: true},
		{name: "Pulse-P90-windows-amd64.exe.zip", wantVariant: "service-embedded", ok: false},
		{name: "Pulse-P90-windows-app-embedded-amd64.exe.zip", wantVariant: "service-embedded", ok: false},
	}
	for _, tt := range tests {
		t.Run(tt.name+"/"+tt.wantVariant, func(t *testing.T) {
			_, ok := updateAssetPriority(strings.ToLower(tt.name), tt.wantVariant)
			if ok != tt.ok {
				t.Fatalf("updateAssetPriority(%q, %q) ok = %t, want %t", tt.name, tt.wantVariant, ok, tt.ok)
			}
		})
	}
}

func TestBuildWindowsUpdateScriptUsesSingleQuotesAndVisibleFlag(t *testing.T) {
	script := buildWindowsUpdateScript(1234, `C:\Users\a$b\Pulse.exe`, `C:\Program Files\Pulse\Pulse.exe`, `C:\Temp\update.log`)
	if !strings.Contains(script, `'C:\Users\a$b\Pulse.exe'`) {
		t.Fatalf("expected single-quoted source path without escaping, got:\n%s", script)
	}
	if !strings.Contains(script, `'C:\Program Files\Pulse\Pulse.exe'`) {
		t.Fatalf("expected single-quoted target path, got:\n%s", script)
	}
	if !strings.Contains(script, "--start-visible") {
		t.Fatalf("expected relaunch with --start-visible, got:\n%s", script)
	}
}

func TestExtractZipUpdateWithBundledGeodata(t *testing.T) {
	dir := t.TempDir()
	zipPath := filepath.Join(dir, "Pulse-P140-windows-service-embedded-amd64.exe.zip")
	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatalf("create zip: %v", err)
	}
	zw := zip.NewWriter(f)
	for name, content := range map[string]string{
		"GeoSite.dat": "geosite",
		"geoip.metadb": "geoip",
		"Pulse-P140-windows-service-embedded-amd64.exe": "MZfake",
	} {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("zip create %s: %v", name, err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatalf("zip write %s: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	_ = f.Close()

	extracted, err := extractZipUpdate(zipPath)
	if err != nil {
		t.Fatalf("extractZipUpdate failed: %v", err)
	}
	if filepath.Base(extracted) != "Pulse-P140-windows-service-embedded-amd64.exe" {
		t.Fatalf("unexpected extracted binary: %s", extracted)
	}
}
