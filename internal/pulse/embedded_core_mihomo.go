//go:build !windows || pulse_embed_mihomo

// This file implements the **app-embedded** core path: the custom clash core
// (https://github.com/Admirepowered/clash) is linked into the Pulse app itself
// (build tag `pulse_embed_mihomo`) and runs in-process.
package pulse

import (
	"net/url"
	"os"
	goruntime "runtime"
	"strings"
	"time"

	clashObservable "github.com/Dreamacro/clash/common/observable"
	clashDialer "github.com/Dreamacro/clash/component/dialer"
	clashIface "github.com/Dreamacro/clash/component/iface"
	clashConfig "github.com/Dreamacro/clash/config"
	clashConstant "github.com/Dreamacro/clash/constant"
	clashDNS "github.com/Dreamacro/clash/dns"
	"github.com/Dreamacro/clash/hub/executor"
	"github.com/Dreamacro/clash/hub/route"
	"github.com/Dreamacro/clash/listener"
	clashTun "github.com/Dreamacro/clash/listener/tun"
	clashLog "github.com/Dreamacro/clash/log"
	"github.com/Dreamacro/clash/tunnel"
	wailsruntime "github.com/wailsapp/wails/v2/pkg/runtime"
)

func appHasEmbeddedCore() bool {
	return true
}

func (a *App) startEmbeddedCore(runtimeConfig string, settings Settings) error {
	configBytes, err := os.ReadFile(runtimeConfig)
	if err != nil {
		return err
	}
	a.startMihomoLogSubscription()
	clashConstant.SetHomeDir(a.dataDir)
	clashConstant.SetConfig(runtimeConfig)
	if err := clashConfig.Init(clashConstant.Path.HomeDir()); err != nil {
		a.stopMihomoLogSubscription()
		return err
	}
	cfg, err := executor.ParseWithBytes(configBytes)
	if err != nil {
		a.stopMihomoLogSubscription()
		return err
	}
	controller := "127.0.0.1:9090"
	if parsed, err := url.Parse(settings.ApiBase); err == nil && parsed.Host != "" {
		controller = parsed.Host
	}
	cfg.General.ExternalController = controller
	cfg.General.Secret = settings.Secret
	executor.ApplyConfig(cfg, true)
	go route.Start(controller, settings.Secret)

	a.mu.Lock()
	a.embeddedCoreRunning = true
	a.startedAt = time.Now().Unix()
	a.mu.Unlock()
	a.appendLog("info", "embedded clash core started")
	return nil
}

func (a *App) stopEmbeddedCore() {
	_ = route.Stop()
	clashDNS.ReCreateServer("", nil, nil)
	listener.ReCreateListeners(nil, tunnel.TCPIn(), tunnel.UDPIn())
	listener.ReCreatePortsListeners(listener.Ports{}, tunnel.TCPIn(), tunnel.UDPIn())
	executor.Shutdown()
	a.stopMihomoLogSubscription()
}

func (a *App) reloadManagedRuntimeConfig(runtimeConfig string, settings Settings) (bool, error) {
	configBytes, err := os.ReadFile(runtimeConfig)
	if err != nil {
		return true, err
	}
	cfg, err := executor.ParseWithBytes(configBytes)
	if err != nil {
		return true, err
	}
	controller := "127.0.0.1:9090"
	if parsed, err := url.Parse(settings.ApiBase); err == nil && parsed.Host != "" {
		controller = parsed.Host
	}
	cfg.General.ExternalController = controller
	cfg.General.Secret = settings.Secret
	executor.ApplyConfig(cfg, true)
	a.appendLog("info", "embedded clash config reloaded")
	return true, nil
}

func (a *App) startMihomoLogSubscription() {
	a.mu.Lock()
	if a.embeddedLogSub != nil {
		a.mu.Unlock()
		return
	}
	sub := clashLog.Subscribe()
	a.embeddedLogSub = sub
	a.mu.Unlock()
	go func() {
		for elm := range sub {
			event, ok := elm.(clashLog.Event)
			if !ok {
				continue
			}
			a.appendDataLog("mihomo.log", event.Type(), event.Payload)
			entry := LogLine{Time: time.Now().Unix(), Level: event.Type(), Message: event.Payload}
			a.mu.Lock()
			a.logLines = append(a.logLines, entry)
			if len(a.logLines) > 500 {
				a.logLines = append([]LogLine(nil), a.logLines[len(a.logLines)-500:]...)
			}
			ctx := a.ctx
			a.mu.Unlock()
			if ctx != nil {
				wailsruntime.EventsEmit(ctx, "pulse:log", entry)
			}
		}
	}()
}

func (a *App) stopMihomoLogSubscription() {
	a.mu.Lock()
	sub, _ := a.embeddedLogSub.(clashObservable.Subscription)
	a.embeddedLogSub = nil
	a.mu.Unlock()
	if sub != nil {
		clashLog.UnSubscribe(sub)
	}
}

func (a *App) coreMemoryUsage() uint64 {
	var stats goruntime.MemStats
	goruntime.ReadMemStats(&stats)
	return stats.Alloc
}

func (a *App) applyEmbeddedRuntimeSettings(settings Settings) {
	if level, ok := clashLog.LogLevelMapping[normalizeLogLevel(settings.LogLevel)]; ok {
		clashLog.SetLevel(level)
	}
	if mode, ok := tunnel.ModeMapping[strings.ToLower(strings.TrimSpace(settings.Mode))]; ok {
		tunnel.SetMode(mode)
	}
	listener.SetAllowLan(settings.AllowLan)
	ports := listener.GetPorts()
	if settings.MixedPort > 0 {
		ports.MixedPort = settings.MixedPort
	}
	listener.ReCreatePortsListeners(*ports, tunnel.TCPIn(), tunnel.UDPIn())

	if ifaceName := strings.TrimSpace(settings.TunInterface); ifaceName != "" {
		clashDialer.DefaultInterface.Store(ifaceName)
		clashIface.FlushCache()
	} else if settings.TunAutoDetect {
		clashDialer.DefaultInterface.Store("")
		clashIface.FlushCache()
	}

	tunCfg := clashTun.GetConfig()
	tunCfg.Enable = settings.TunEnabled
	tunCfg.Driver = normalizedTunDriver(settings.TunDriver)
	if dev := strings.TrimSpace(settings.TunDevice); dev != "" {
		tunCfg.Device = dev
	}
	if settings.TunMTU > 0 {
		tunCfg.MTU = settings.TunMTU
	}
	if addr := strings.TrimSpace(settings.TunInet4Address); addr != "" {
		tunCfg.Inet4Address = addr
	}
	tunCfg.AutoRoute = settings.TunAutoRoute
	tunCfg.AutoDetectInterface = settings.TunAutoDetect
	if hijack := nonEmptyStrings(settings.TunDNSHijack); len(hijack) > 0 {
		tunCfg.DNSHijack = hijack
	}
	if err := clashTun.ReCreate(tunCfg, tunnel.TCPIn(), tunnel.UDPIn()); err != nil {
		a.appendLog("error", "embedded TUN update failed: "+err.Error())
		return
	}
	a.appendLog("info", "embedded runtime settings applied")
}
