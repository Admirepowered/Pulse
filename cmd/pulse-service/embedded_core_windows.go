//go:build windows && pulse_service_embed_mihomo

package main

import (
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	clashConfig "github.com/Dreamacro/clash/config"
	clashConstant "github.com/Dreamacro/clash/constant"
	clashDNS "github.com/Dreamacro/clash/dns"
	"github.com/Dreamacro/clash/hub/executor"
	"github.com/Dreamacro/clash/hub/route"
	"github.com/Dreamacro/clash/listener"
	clashLog "github.com/Dreamacro/clash/log"
	"github.com/Dreamacro/clash/tunnel"
	"golang.org/x/sys/windows/svc"
)

var lastCoreStopSignalTime time.Time

func runEmbeddedCore(config serviceConfig, requests <-chan svc.ChangeRequest) (bool, error) {
	if strings.TrimSpace(config.DataDir) == "" {
		return false, fmt.Errorf("missing dataDir in %s", defaultConfigFile)
	}
	if strings.TrimSpace(config.RuntimeConfig) == "" {
		return false, fmt.Errorf("missing runtimeConfig in %s", defaultConfigFile)
	}
	clashConstant.SetHomeDir(config.DataDir)
	clashConstant.SetConfig(config.RuntimeConfig)
	if err := clashConfig.Init(clashConstant.Path.HomeDir()); err != nil {
		return false, err
	}
	if err := applyEmbeddedCoreConfig(config, true); err != nil {
		return false, err
	}
	stopLogForwarder := startClashLogForwarder()
	defer stopLogForwarder()

	writeLog("embedded clash core started")
	serviceStop := waitForEmbeddedCoreStop(config, requests)
	_ = route.Stop()
	clashDNS.ReCreateServer("", nil, nil)
	listener.ReCreateListeners(nil, tunnel.TCPIn(), tunnel.UDPIn())
	listener.ReCreatePortsListeners(listener.Ports{}, tunnel.TCPIn(), tunnel.UDPIn())
	executor.Shutdown()
	writeLog("embedded clash core stopped")
	return serviceStop, nil
}

func applyEmbeddedCoreConfig(config serviceConfig, startController bool) error {
	configBytes, err := os.ReadFile(config.RuntimeConfig)
	if err != nil {
		return err
	}
	cfg, err := executor.ParseWithBytes(configBytes)
	if err != nil {
		return err
	}
	controller := "127.0.0.1:9090"
	if parsed, err := url.Parse(config.ApiBase); err == nil && parsed.Host != "" {
		controller = parsed.Host
	}
	cfg.General.ExternalController = controller
	cfg.General.Secret = config.Secret
	executor.ApplyConfig(cfg, true)
	if startController {
		go route.Start(controller, config.Secret)
	}
	return nil
}

func recordHostLog(level, message string) {
	route.RecordServiceLog(level, message)
}

func startClashLogForwarder() func() {
	sub := clashLog.Subscribe()
	go func() {
		for elm := range sub {
			event, ok := elm.(clashLog.Event)
			if !ok {
				continue
			}
			if event.LogLevel < clashLog.Level() {
				continue
			}
			writeDiskLog("clash " + event.Type() + ": " + event.Payload)
		}
	}()
	return func() {
		clashLog.UnSubscribe(sub)
	}
}

func waitForEmbeddedCoreStop(config serviceConfig, requests <-chan svc.ChangeRequest) bool {
	stopMarker := signalModTime(config.StopSignal)
	reloadMarker := signalModTime(config.ReloadSignal)
	ticker := time.NewTicker(150 * time.Millisecond)
	defer ticker.Stop()
	for {
		if nextStop := signalModTime(config.StopSignal); nextStop.After(stopMarker) {
			if signalModTime(config.StartSignal).After(nextStop) {
				stopMarker = nextStop
			} else {
				lastCoreStopSignalTime = nextStop
				writeLog("embedded core stop signal received")
				return false
			}
		}
		if nextReloadMarker := signalModTime(config.ReloadSignal); nextReloadMarker.After(reloadMarker) {
			reloadMarker = nextReloadMarker
			if err := applyEmbeddedCoreConfig(config, false); err != nil {
				writeLog("embedded core reload failed: " + err.Error())
			} else {
				writeLog("embedded core config reloaded")
			}
		}
		select {
		case request := <-requests:
			if request.Cmd == svc.Stop || request.Cmd == svc.Shutdown {
				writeLog("embedded core service stop received")
				return true
			}
		case <-ticker.C:
		}
	}
}

func waitForEmbeddedCoreStart(config serviceConfig, requests <-chan svc.ChangeRequest) bool {
	startMarker := signalModTime(config.StartSignal)
	if !lastCoreStopSignalTime.IsZero() && startMarker.After(lastCoreStopSignalTime) {
		writeLog("embedded core start signal already pending after stop")
		return false
	}
	ticker := time.NewTicker(150 * time.Millisecond)
	defer ticker.Stop()
	for {
		currentStart := signalModTime(config.StartSignal)
		if currentStart.After(startMarker) || (!lastCoreStopSignalTime.IsZero() && currentStart.After(lastCoreStopSignalTime)) {
			writeLog("embedded core start signal received")
			return false
		}
		select {
		case request := <-requests:
			if request.Cmd == svc.Stop || request.Cmd == svc.Shutdown {
				writeLog("embedded core service stop received while idle")
				return true
			}
		case <-ticker.C:
		}
	}
}
