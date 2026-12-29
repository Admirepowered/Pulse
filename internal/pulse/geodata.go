package pulse

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	geositeURL     = "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geosite.dat"
	geoipURL       = "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.metadb"
	countryMMDBURL = "https://github.com/Dreamacro/maxmind-geoip/releases/latest/download/Country.mmdb"
)

type GeodataStatus struct {
	Checking   bool   `json:"checking"`
	Ready      bool   `json:"ready"`
	File       string `json:"file"`
	Message    string `json:"message"`
	Downloaded int64  `json:"downloaded"`
	Total      int64  `json:"total"`
	UpdatedAt  int64  `json:"updatedAt"`
}

type geodataFile struct {
	Name string
	URL  string
}

func (a *App) EnsureGeodata() error {
	a.mu.Lock()
	if a.geodataRunning {
		a.mu.Unlock()
		for {
			time.Sleep(250 * time.Millisecond)
			a.mu.Lock()
			running := a.geodataRunning
			status := a.geodataStatus
			a.mu.Unlock()
			if !running {
				if status.Ready {
					return nil
				}
				if status.Message == "" {
					return errors.New("geodata download failed")
				}
				return errors.New(status.Message)
			}
		}
	}
	if a.geodataStatus.Ready {
		a.mu.Unlock()
		return nil
	}
	a.geodataRunning = true
	a.geodataStatus = GeodataStatus{Checking: true, Message: "checking geodata", UpdatedAt: time.Now().Unix()}
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		a.geodataRunning = false
		a.mu.Unlock()
	}()

	files := []geodataFile{
		{Name: "Country.mmdb", URL: countryMMDBURL},
		{Name: "GeoSite.dat", URL: geositeURL},
		{Name: "geoip.metadb", URL: geoipURL},
	}
	for _, file := range files {
		target := filepath.Join(a.dataDir, file.Name)
		if ok, err := existingNonEmptyFile(target); err == nil && ok {
			continue
		}
		if err := a.moveBundledGeodataFile(file, target); err == nil {
			continue
		} else {
			a.appendLog("warn", "bundled geodata unavailable: "+file.Name+" "+err.Error())
		}
		if err := a.downloadGeodataFile(file, target); err != nil {
			a.appendLog("warn", "github geodata download failed, let mihomo fallback handle it: "+err.Error())
			continue
		}
	}
	a.setGeodataStatus(GeodataStatus{
		Checking:  false,
		Ready:     true,
		Message:   "geodata ready",
		UpdatedAt: time.Now().Unix(),
	})
	return nil
}

func existingNonEmptyFile(path string) (bool, error) {
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	return !info.IsDir() && info.Size() > 0, nil
}

func (a *App) moveBundledGeodataFile(file geodataFile, target string) error {
	candidates := bundledGeodataCandidates(file.Name)
	targetAbs, _ := filepath.Abs(target)
	for _, candidate := range candidates {
		candAbs, err := filepath.Abs(candidate)
		if err != nil {
			candAbs = candidate
		}
		if targetAbs != "" && strings.EqualFold(candAbs, targetAbs) {
			continue
		}
		if ok, err := existingNonEmptyFile(candAbs); err != nil || !ok {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		if err := moveFileToTarget(candAbs, target); err != nil {
			return err
		}
		a.appendLog("info", "geodata moved to data directory: "+candAbs+" -> "+target)
		return nil
	}
	return os.ErrNotExist
}

func bundledGeodataCandidates(fileName string) []string {
	names := uniqueStrings([]string{
		fileName,
		strings.ToLower(fileName),
		strings.ReplaceAll(fileName, "geoip", "GeoIP"),
	})
	roots := make([]string, 0, 3)
	if cwd, err := os.Getwd(); err == nil && cwd != "" {
		roots = append(roots, cwd)
	}
	if executable, err := os.Executable(); err == nil && executable != "" {
		exeDir := filepath.Dir(executable)
		roots = append(roots, exeDir, filepath.Join(exeDir, "..", "Resources"))
	}
	roots = uniqueStrings(roots)
	candidates := make([]string, 0, len(roots)*len(names))
	for _, root := range roots {
		for _, name := range names {
			candidates = append(candidates, filepath.Join(root, name))
		}
	}
	return candidates
}

func moveFileToTarget(source string, target string) error {
	if err := os.Rename(source, target); err == nil {
		return nil
	}
	input, err := os.Open(source)
	if err != nil {
		return err
	}
	tempPath := target + ".part"
	output, err := os.Create(tempPath)
	if err != nil {
		_ = input.Close()
		return err
	}
	if _, err := io.Copy(output, input); err != nil {
		_ = output.Close()
		_ = input.Close()
		_ = os.Remove(tempPath)
		return err
	}
	if err := output.Close(); err != nil {
		_ = input.Close()
		_ = os.Remove(tempPath)
		return err
	}
	if err := input.Close(); err != nil {
		_ = os.Remove(tempPath)
		return err
	}
	if err := os.Rename(tempPath, target); err != nil {
		_ = os.Remove(tempPath)
		return err
	}
	// Best-effort remove source after cross-volume copy completes.
	_ = os.Remove(source)
	return nil
}

func (a *App) downloadGeodataFile(file geodataFile, target string) error {
	a.setGeodataStatus(GeodataStatus{
		Checking:  true,
		File:      file.Name,
		Message:   "downloading " + file.Name,
		UpdatedAt: time.Now().Unix(),
	})
	resp, err := a.githubRequest(http.MethodGet, file.URL, nil, map[string]string{"Accept": "application/octet-stream,*/*"})
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("download %s returned HTTP %d", file.Name, resp.StatusCode)
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return err
	}
	tempPath := target + ".part"
	out, err := os.Create(tempPath)
	if err != nil {
		return err
	}
	defer out.Close()
	progress := &progressWriter{
		total: resp.ContentLength,
		onProgress: func(downloaded, total int64) {
			a.setGeodataStatus(GeodataStatus{
				Checking:   true,
				File:       file.Name,
				Message:    "downloading " + file.Name,
				Downloaded: downloaded,
				Total:      total,
				UpdatedAt:  time.Now().Unix(),
			})
		},
	}
	if _, err := io.Copy(out, io.TeeReader(resp.Body, progress)); err != nil {
		_ = os.Remove(tempPath)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tempPath)
		return err
	}
	if err := os.Rename(tempPath, target); err != nil {
		_ = os.Remove(tempPath)
		return err
	}
	return nil
}

func (a *App) setGeodataStatus(status GeodataStatus) {
	a.mu.Lock()
	a.geodataStatus = status
	a.mu.Unlock()
}

type progressWriter struct {
	downloaded int64
	total      int64
	lastUpdate time.Time
	onProgress func(downloaded, total int64)
}

func (w *progressWriter) Write(p []byte) (int, error) {
	n := len(p)
	w.downloaded += int64(n)
	if time.Since(w.lastUpdate) > 250*time.Millisecond || (w.total > 0 && w.downloaded >= w.total) {
		w.lastUpdate = time.Now()
		w.onProgress(w.downloaded, w.total)
	}
	return n, nil
}
