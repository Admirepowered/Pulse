//go:build android
// +build android

package main

/*
#include <jni.h>
#include <stdlib.h>
#include <string.h>

static char* pulse_jstring_to_c(JNIEnv* env, jstring value) {
	if (value == NULL) {
		return NULL;
	}
	const char* chars = (*env)->GetStringUTFChars(env, value, 0);
	if (chars == NULL) {
		return NULL;
	}
	char* out = strdup(chars);
	(*env)->ReleaseStringUTFChars(env, value, chars);
	return out;
}

static jstring pulse_new_jstring(JNIEnv* env, const char* value) {
	if (value == NULL) {
		value = "";
	}
	return (*env)->NewStringUTF(env, value);
}
*/
import "C"

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/Dreamacro/clash/adapter/inbound"
	"github.com/Dreamacro/clash/common/pool"
	"github.com/Dreamacro/clash/config"
	clashConstant "github.com/Dreamacro/clash/constant"
	"github.com/Dreamacro/clash/hub/executor"
	"github.com/Dreamacro/clash/hub/route"
	"github.com/Dreamacro/clash/listener"
	"github.com/Dreamacro/clash/transport/socks5"
	"github.com/Dreamacro/clash/tunnel"
	"gopkg.in/yaml.v3"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

var running atomic.Int32
var lastError atomic.Value

var (
	tunMu  sync.Mutex
	tunRun *androidTunBridge
)

//export PulseCoreMihomoVersion
func PulseCoreMihomoVersion() *C.char {
	return C.CString(clashConstant.Name + "/" + clashConstant.Version)
}

//export PulseCoreStart
func PulseCoreStart(configPath *C.char, tunFD C.int) C.int {
	if configPath == nil || tunFD < 0 {
		return 2
	}
	return C.int(startCore(C.GoString(configPath), filepath.Dir(C.GoString(configPath)), int(tunFD), false))
}

//export PulseCoreStop
func PulseCoreStop() {
	stopCore()
}

//export PulseCoreSetMode
func PulseCoreSetMode(mode *C.char) C.int {
	if mode == nil {
		return 2
	}
	return C.int(setMode(C.GoString(mode)))
}

//export PulseCoreRunning
func PulseCoreRunning() C.int {
	if running.Load() == 1 {
		return 1
	}
	return 0
}

//export PulseCoreFreeString
func PulseCoreFreeString(value *C.char) {
	C.free(unsafe.Pointer(value))
}

//export Java_com_admirepowered_pulse_core_PulseCoreBridge_nativeVersion
func Java_com_admirepowered_pulse_core_PulseCoreBridge_nativeVersion(env *C.JNIEnv, obj C.jobject) C.jstring {
	version := clashConstant.Name + "/" + clashConstant.Version
	cVersion := C.CString(version)
	defer C.free(unsafe.Pointer(cVersion))
	_ = obj
	return C.pulse_new_jstring(env, cVersion)
}

//export Java_com_admirepowered_pulse_core_PulseCoreBridge_nativeStart
func Java_com_admirepowered_pulse_core_PulseCoreBridge_nativeStart(env *C.JNIEnv, obj C.jobject, configPath C.jstring, homeDir C.jstring, tunFD C.jint, allowLan C.jboolean) C.jint {
	_ = obj
	cConfigPath := C.pulse_jstring_to_c(env, configPath)
	defer C.free(unsafe.Pointer(cConfigPath))
	cHomeDir := C.pulse_jstring_to_c(env, homeDir)
	defer C.free(unsafe.Pointer(cHomeDir))
	if cConfigPath == nil || cHomeDir == nil {
		setLastError(fmt.Errorf("config path or home dir is empty"))
		return 2
	}
	return C.jint(startCore(C.GoString(cConfigPath), C.GoString(cHomeDir), int(tunFD), allowLan != 0))
}

//export Java_com_admirepowered_pulse_core_PulseCoreBridge_nativeStop
func Java_com_admirepowered_pulse_core_PulseCoreBridge_nativeStop(env *C.JNIEnv, obj C.jobject) {
	_, _ = env, obj
	stopCore()
}

//export Java_com_admirepowered_pulse_core_PulseCoreBridge_nativeRunning
func Java_com_admirepowered_pulse_core_PulseCoreBridge_nativeRunning(env *C.JNIEnv, obj C.jobject) C.jboolean {
	_, _ = env, obj
	if running.Load() == 1 {
		return 1
	}
	return 0
}

//export Java_com_admirepowered_pulse_core_PulseCoreBridge_nativeSetMode
func Java_com_admirepowered_pulse_core_PulseCoreBridge_nativeSetMode(env *C.JNIEnv, obj C.jobject, mode C.jstring) C.jint {
	_ = obj
	cMode := C.pulse_jstring_to_c(env, mode)
	defer C.free(unsafe.Pointer(cMode))
	if cMode == nil {
		setLastError(fmt.Errorf("mode is empty"))
		return 2
	}
	return C.jint(setMode(C.GoString(cMode)))
}

//export Java_com_admirepowered_pulse_core_PulseCoreBridge_nativeLastError
func Java_com_admirepowered_pulse_core_PulseCoreBridge_nativeLastError(env *C.JNIEnv, obj C.jobject) C.jstring {
	value, _ := lastError.Load().(string)
	cValue := C.CString(value)
	defer C.free(unsafe.Pointer(cValue))
	_ = obj
	return C.pulse_new_jstring(env, cValue)
}

func startCore(configPath string, homeDir string, tunFD int, allowLan bool) int {
	if configPath == "" || homeDir == "" || tunFD < 0 {
		setLastError(fmt.Errorf("invalid start arguments"))
		return 2
	}

	clashConstant.SetHomeDir(homeDir)
	clashConstant.SetConfig(configPath)
	if err := config.Init(homeDir); err != nil {
		setLastError(err)
		return 3
	}

	configBytes, dnsListen, err := androidConfigBytes(configPath, allowLan)
	if err != nil {
		setLastError(err)
		return 4
	}
	cfg, err := executor.ParseWithBytes(configBytes)
	if err != nil {
		setLastError(err)
		return 5
	}
	stopCore()
	go route.Start("127.0.0.1:9090", "")
	executor.ApplyConfig(cfg, true)

	bridge, err := startAndroidTunBridge(tunFD, dnsListen)
	if err != nil {
		executor.Shutdown()
		setLastError(err)
		return 6
	}
	tunMu.Lock()
	tunRun = bridge
	tunMu.Unlock()

	running.Store(1)
	setLastError(nil)
	return 0
}

func stopCore() {
	tunMu.Lock()
	bridge := tunRun
	tunRun = nil
	tunMu.Unlock()
	if bridge != nil {
		bridge.close()
	}
	if running.Swap(0) == 1 {
		listener.ReCreateListeners(nil, tunnel.TCPIn(), tunnel.UDPIn())
		listener.ReCreatePortsListeners(listener.Ports{}, tunnel.TCPIn(), tunnel.UDPIn())
		executor.Shutdown()
	}
}

func setMode(modeName string) int {
	mode, ok := tunnel.ModeMapping[strings.ToLower(strings.TrimSpace(modeName))]
	if !ok {
		setLastError(fmt.Errorf("invalid mode %q", modeName))
		return 2
	}
	tunnel.SetMode(mode)
	setLastError(nil)
	return 0
}

func androidConfigBytes(configPath string, allowLan bool) ([]byte, string, error) {
	raw, err := os.ReadFile(configPath)
	if err != nil {
		return nil, "", err
	}
	root := map[string]any{}
	if err := yaml.Unmarshal(raw, &root); err != nil {
		return nil, "", err
	}
	// Android traffic is forwarded by androidTunBridge via VpnService tunFD; disable Windows TUN driver.
	root["tun"] = map[string]any{"enable": false}
	if _, ok := root["mode"]; !ok {
		root["mode"] = "rule"
	}
	if _, ok := root["log-level"]; !ok {
		root["log-level"] = "silent"
	}
	root["external-controller"] = "127.0.0.1:9090"
	root["secret"] = ""
	root["allow-lan"] = allowLan

	dnsListen := ""
	if dnsMap, ok := root["dns"].(map[string]any); ok {
		if enabled, _ := dnsMap["enable"].(bool); enabled {
			if listen, ok := dnsMap["listen"].(string); ok {
				dnsListen = strings.TrimSpace(listen)
			}
		}
	}
	out, err := yaml.Marshal(root)
	return out, dnsListen, err
}

func setLastError(err error) {
	if err == nil {
		lastError.Store("")
		return
	}
	lastError.Store(err.Error())
}

type androidTunBridge struct {
	file      *os.File
	stk       *stack.Stack
	ep        *channel.Endpoint
	cancel    context.CancelFunc
	dnsListen string
	once      sync.Once
}

func startAndroidTunBridge(tunFD int, dnsListen string) (*androidTunBridge, error) {
	dupFD, err := syscall.Dup(tunFD)
	if err != nil {
		return nil, fmt.Errorf("dup tun fd: %w", err)
	}
	file := os.NewFile(uintptr(dupFD), "pulse-android-tun")
	if file == nil {
		_ = syscall.Close(dupFD)
		return nil, fmt.Errorf("invalid tun fd %d", tunFD)
	}

	const nicID = tcpip.NICID(1)
	ep := channel.New(256, 9000, "")
	stk := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol,
			ipv6.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol,
			udp.NewProtocol,
		},
	})
	if tcpipErr := stk.CreateNIC(nicID, ep); tcpipErr != nil {
		_ = file.Close()
		stk.Close()
		return nil, fmt.Errorf("android tun create nic: %s", tcpipErr)
	}
	_ = stk.SetPromiscuousMode(nicID, true)
	_ = stk.SetSpoofing(nicID, true)
	stk.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: nicID},
		{Destination: header.IPv6EmptySubnet, NIC: nicID},
	})

	tcpIn := tunnel.TCPIn()
	udpIn := tunnel.UDPIn()

	tcpFwd := tcp.NewForwarder(stk, 0, 1024, func(r *tcp.ForwarderRequest) {
		id := r.ID()
		var wq waiter.Queue
		epConn, tcpipErr := r.CreateEndpoint(&wq)
		if tcpipErr != nil {
			r.Complete(true)
			return
		}
		r.Complete(false)
		conn := gonet.NewTCPConn(&wq, epConn)
		dstIP := net.IP(id.LocalAddress.AsSlice())
		dst := net.JoinHostPort(dstIP.String(), fmt.Sprintf("%d", id.LocalPort))
		tcpIn <- inbound.NewSocket(socks5.ParseAddr(dst), conn, clashConstant.TUN)
	})
	stk.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	udpFwd := udp.NewForwarder(stk, func(r *udp.ForwarderRequest) {
		id := r.ID()
		var wq waiter.Queue
		epConn, tcpipErr := r.CreateEndpoint(&wq)
		if tcpipErr != nil {
			return
		}
		uc := gonet.NewUDPConn(&wq, epConn)
		dstIP := net.IP(id.LocalAddress.AsSlice())
		dstPort := int(id.LocalPort)
		srcIP := net.IP(id.RemoteAddress.AsSlice())
		srcPort := int(id.RemotePort)
		go handleAndroidUDP(uc, &net.UDPAddr{IP: srcIP, Port: srcPort}, &net.UDPAddr{IP: dstIP, Port: dstPort}, dnsListen, udpIn)
	})
	stk.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	ctx, cancel := context.WithCancel(context.Background())
	bridge := &androidTunBridge{
		file:      file,
		stk:       stk,
		ep:        ep,
		cancel:    cancel,
		dnsListen: dnsListen,
	}
	go bridge.readLoop(ctx)
	go bridge.writeLoop(ctx)
	return bridge, nil
}

func (b *androidTunBridge) readLoop(ctx context.Context) {
	buf := make([]byte, 16*1024)
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		n, err := b.file.Read(buf)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		if n < 1 {
			continue
		}
		var proto tcpip.NetworkProtocolNumber
		switch buf[0] >> 4 {
		case 4:
			proto = header.IPv4ProtocolNumber
		case 6:
			proto = header.IPv6ProtocolNumber
		default:
			continue
		}
		raw := make([]byte, n)
		copy(raw, buf[:n])
		pb := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(raw),
		})
		b.ep.InjectInbound(proto, pb)
		pb.DecRef()
	}
}

func (b *androidTunBridge) writeLoop(ctx context.Context) {
	for {
		pb := b.ep.ReadContext(ctx)
		if pb == nil {
			return
		}
		v := pb.ToView()
		data := v.AsSlice()
		if len(data) > 0 {
			_, _ = b.file.Write(data)
		}
		v.Release()
		pb.DecRef()
	}
}

func (b *androidTunBridge) close() {
	b.once.Do(func() {
		b.cancel()
		b.ep.Close()
		b.stk.Close()
		_ = b.file.Close()
	})
}

func handleAndroidUDP(uc *gonet.UDPConn, srcAddr, dstAddr *net.UDPAddr, dnsListen string, udpIn chan<- *inbound.PacketAdapter) {
	defer uc.Close()

	if dstAddr.Port == 53 && dnsListen != "" {
		target := dnsListen
		if strings.HasPrefix(target, ":") {
			target = "127.0.0.1" + target
		}
		if dnsConn, err := net.DialTimeout("udp", target, 3*time.Second); err == nil {
			defer dnsConn.Close()
			buf := pool.Get(pool.UDPBufferSize)
			defer pool.Put(buf)
			_ = uc.SetReadDeadline(time.Now().Add(5 * time.Second))
			n, err := uc.Read(buf)
			if err != nil || n == 0 {
				return
			}
			_ = dnsConn.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err := dnsConn.Write(buf[:n]); err != nil {
				return
			}
			rn, err := dnsConn.Read(buf)
			if err != nil || rn == 0 {
				return
			}
			_, _ = uc.Write(buf[:rn])
			return
		}
	}

	target := socks5.ParseAddr(dstAddr.String())
	if target == nil {
		return
	}
	for {
		buf := pool.Get(pool.UDPBufferSize)
		_ = uc.SetReadDeadline(time.Now().Add(60 * time.Second))
		n, err := uc.Read(buf)
		if err != nil {
			pool.Put(buf)
			if err != io.EOF {
				return
			}
			return
		}
		pkt := &androidUDPPacket{
			uc:      uc,
			srcAddr: srcAddr,
			payload: buf[:n],
			raw:     buf,
		}
		udpIn <- inbound.NewPacket(target, dstAddr, pkt, clashConstant.TUN)
	}
}

type androidUDPPacket struct {
	uc      *gonet.UDPConn
	srcAddr *net.UDPAddr
	payload []byte
	raw     []byte
}

func (p *androidUDPPacket) Data() []byte { return p.payload }

func (p *androidUDPPacket) WriteBack(b []byte, _ net.Addr) (int, error) { return p.uc.Write(b) }

func (p *androidUDPPacket) Drop() {
	if p.raw != nil {
		_ = pool.Put(p.raw)
		p.raw = nil
	}
}

func (p *androidUDPPacket) LocalAddr() net.Addr { return p.srcAddr }

func main() {}
