package pulse

import (
	"os"
	"path/filepath"
	"testing"
)

func TestEnsureGeodataMovesFromCurrentDirToDataDir(t *testing.T) {
	workDir := t.TempDir()
	dataDir := t.TempDir()

	geositeSrc := filepath.Join(workDir, "GeoSite.dat")
	geoipSrc := filepath.Join(workDir, "geoip.metadb")
	mmdbSrc := filepath.Join(workDir, "Country.mmdb")
	if err := os.WriteFile(geositeSrc, []byte("geosite-content"), 0o644); err != nil {
		t.Fatalf("write geosite: %v", err)
	}
	if err := os.WriteFile(geoipSrc, []byte("geoip-content"), 0o644); err != nil {
		t.Fatalf("write geoip: %v", err)
	}
	if err := os.WriteFile(mmdbSrc, []byte("mmdb-content"), 0o644); err != nil {
		t.Fatalf("write mmdb: %v", err)
	}

	origWD, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	if err := os.Chdir(workDir); err != nil {
		t.Fatalf("chdir: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chdir(origWD)
	})

	app := NewApp()
	app.dataDir = dataDir
	if err := app.EnsureGeodata(); err != nil {
		t.Fatalf("EnsureGeodata failed: %v", err)
	}

	for name, want := range map[string]string{
		"Country.mmdb": "mmdb-content",
		"GeoSite.dat":  "geosite-content",
		"geoip.metadb": "geoip-content",
	} {
		dst := filepath.Join(dataDir, name)
		got, err := os.ReadFile(dst)
		if err != nil {
			t.Fatalf("expected moved %s in dataDir: %v", name, err)
		}
		if string(got) != want {
			t.Fatalf("%s content = %q, want %q", name, string(got), want)
		}
		if _, err := os.Stat(filepath.Join(workDir, name)); !os.IsNotExist(err) {
			t.Fatalf("expected source %s to be moved out of current dir, stat err = %v", name, err)
		}
	}
}
