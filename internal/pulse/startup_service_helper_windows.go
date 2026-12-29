//go:build windows && !pulse_embed_mihomo

package pulse

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

func ensureStartupServiceExecutable(dataDir string) (string, error) {
	if dataDir == "" {
		return "", errors.New("data directory is not initialized")
	}
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return "", err
	}
	data, err := startupServiceAssets.ReadFile("assets/" + startupServiceExecutable)
	if err != nil {
		return "", errors.New("Windows 服务 helper 没有嵌入到当前程序，请先通过 make build-windows-service-mihomo 构建")
	}
	if len(data) < 2 || data[0] != 'M' || data[1] != 'Z' {
		return "", errors.New("Windows 服务 helper 不是有效的 PE 程序，请重新执行 make build-windows-service-mihomo")
	}
	servicePath := filepath.Join(dataDir, startupServiceExecutable)
	oldPath := servicePath + ".old"
	_ = os.Remove(oldPath)

	current, err := os.ReadFile(servicePath)
	if err == nil && bytes.Equal(current, data) {
		_ = writeStartupServiceBuildNumber(dataDir)
		return servicePath, nil
	}
	if err == nil && isCoreServiceRunning() && !isProcessElevated() {
		// Do not stop or swap the binary behind a running LocalSystem service
		// while non-elevated; let the elevated UpdateStartupService flow replace it.
		return servicePath, nil
	}

	tempPath := servicePath + ".new"
	if err := os.WriteFile(tempPath, data, 0o755); err != nil {
		return "", err
	}

	if err := replaceServiceExecutable(dataDir, servicePath, tempPath, oldPath); err != nil {
		_ = os.Remove(tempPath)
		return "", err
	}
	_ = writeStartupServiceBuildNumber(dataDir)
	return servicePath, nil
}

func replaceServiceExecutable(dataDir, servicePath, tempPath, oldPath string) error {
	// Fast path: file does not exist or is not locked.
	if err := os.Remove(servicePath); err == nil || errors.Is(err, os.ErrNotExist) {
		if err := os.Rename(tempPath, servicePath); err == nil {
			return nil
		}
	}

	// Stop the running service/helper so the binary handle can be released.
	_ = os.WriteFile(filepath.Join(dataDir, "pulse-core-stop.signal"), []byte(fmt.Sprintf("%d", time.Now().UnixNano())), 0o644)
	if isProcessElevated() {
		_ = stopRegisteredServiceAndWait(coreServiceName, 8*time.Second)
	}

	var lastErr error
	for i := 0; i < 16; i++ {
		if err := os.Remove(servicePath); err == nil || errors.Is(err, os.ErrNotExist) {
			if err := os.Rename(tempPath, servicePath); err == nil {
				return nil
			} else {
				lastErr = err
			}
		} else {
			lastErr = err
		}
		time.Sleep(250 * time.Millisecond)
	}

	// Fallback on Windows: a running executable can usually be renamed aside even when it cannot be deleted.
	_ = os.Remove(oldPath)
	if err := os.Rename(servicePath, oldPath); err == nil {
		if err := os.Rename(tempPath, servicePath); err == nil {
			return nil
		} else {
			_ = os.Rename(oldPath, servicePath)
			return err
		}
	}
	return lastErr
}
