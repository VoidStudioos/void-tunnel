package dataplane

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Direction specifies how the tunnel leg is established.
type Direction string

const (
	DirectionReverse Direction = "reverse" // Kharej dials Iran pool; Iran exposes forwarded ports
	DirectionDirect  Direction = "direct"  // Iran exposes forwarded ports and dials Kharej per stream
)

const muxSentinelPort uint16 = 0xFFFF

// PortMap maps a listen port on Entry (Iran) to a target port on Exit (Kharej, 127.0.0.1).
type PortMap struct {
	ListenPort uint16
	TargetPort uint16
	TCPOnly    bool
	UDPOnly    bool
}

// ParsePortMaps parses specs like ["443", "8443=443", "tcp:2053=2053", "udp:51820=51820", "1100-1102"].
func ParsePortMaps(specs []string) []PortMap {
	var out []PortMap
	for _, raw := range specs {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		tcpOnly, udpOnly := false, false
		ls := strings.ToLower(s)
		switch {
		case strings.HasPrefix(ls, "tcp:") || strings.HasPrefix(ls, "tcp/"):
			tcpOnly = true
			s = s[4:]
		case strings.HasPrefix(ls, "udp:") || strings.HasPrefix(ls, "udp/"):
			udpOnly = true
			s = s[4:]
		}
		s = strings.ReplaceAll(s, ":", "=")
		parts := strings.SplitN(s, "=", 2)
		if strings.Contains(parts[0], "-") && len(parts) == 1 {
			rng := strings.SplitN(parts[0], "-", 2)
			start, e1 := strconv.Atoi(rng[0])
			end, e2 := strconv.Atoi(rng[1])
			if e1 == nil && e2 == nil && start > 0 && end >= start && end-start <= 500 {
				for p := start; p <= end; p++ {
					out = append(out, PortMap{ListenPort: uint16(p), TargetPort: uint16(p), TCPOnly: tcpOnly, UDPOnly: udpOnly})
				}
			}
			continue
		}
		lp, err := strconv.Atoi(parts[0])
		if err != nil || lp <= 0 || lp > 65535 {
			continue
		}
		tp := lp
		if len(parts) == 2 {
			if v, err := strconv.Atoi(parts[1]); err == nil && v > 0 && v <= 65535 {
				tp = v
			}
		}
		out = append(out, PortMap{ListenPort: uint16(lp), TargetPort: uint16(tp), TCPOnly: tcpOnly, UDPOnly: udpOnly})
	}
	return out
}

// Stats holds live runtime metrics for a running Void Tunnel native instance.
type Stats struct {
	Running      bool      `json:"running"`
	State        string    `json:"state"`
	ActiveConns  int64     `json:"active_conns"`
	TotalConns   uint64    `json:"total_conns"`
	PoolReady    int       `json:"pool_ready"`
	MuxSessions  int       `json:"mux_sessions"`
	MuxStreams   int64     `json:"mux_streams"`
	UDPFlows     int64     `json:"udp_flows"`
	UDPPackets   uint64    `json:"udp_packets"`
	UDPBusyPorts []uint16  `json:"udp_busy_ports,omitempty"`
	BytesTX      uint64    `json:"bytes_tx"`
	BytesRX      uint64    `json:"bytes_rx"`
	StartedAt    time.Time `json:"started_at"`
	LastError    string    `json:"last_error,omitempty"`
}

// TunnelSpec configures a live native Void Tunnel instance.
type TunnelSpec struct {
	ID          string
	Role        string // "hub" (Iran Entry) or "spoke" (Kharej Exit)
	Direction   Direction
	Wire        TransportWire
	SNI         string
	BindAddr    string // e.g. "0.0.0.0"
	RemoteAddr  string // peer IP
	ControlPort int
	PoolSize    int
	Token       string
	Ports       []PortMap
	DisableUDP  bool    // UDP is forwarded automatically unless true or port is busy
	MaxBandwidthMbps float64 // Optional rate cap (for Customers quota enforcement)
	MaxTrafficBytes  uint64  // Optional byte quota (for Customers quota enforcement)
}

// Runner manages active in-process native tunnel instances cleanly via contexts.
type Runner struct {
	mu        sync.RWMutex
	instances map[string]*Instance
}

// NewRunner returns an initialized tunnel Runner.
func NewRunner() *Runner {
	return &Runner{instances: make(map[string]*Instance)}
}

// Instance represents one live running native tunnel.
type Instance struct {
	spec         TunnelSpec
	cancel       context.CancelFunc
	listeners    []net.Listener
	udpListeners []net.PacketConn
	udpBusyPorts []uint16
	poolCh       chan net.Conn
	muxMu        sync.Mutex
	muxSessions  []*MuxSession
	muxRR        atomic.Uint64
	activeConns  atomic.Int64
	totalConns   atomic.Uint64
	udpFlows     atomic.Int64
	udpPkts      atomic.Uint64
	bytesTX      atomic.Uint64
	bytesRX      atomic.Uint64
	startedAt    time.Time
	errMu        sync.RWMutex
	lastErr      string
}

func (inst *Instance) isMuxWire() bool {
	return inst.spec.Wire == WireTCPMux || inst.spec.Wire == WireWSSMux
}

func (inst *Instance) baseCarrierWire() TransportWire {
	switch inst.spec.Wire {
	case WireTCPMux:
		return WireStealth
	case WireWSSMux:
		return WireWSS
	default:
		return inst.spec.Wire
	}
}

// Start launches (or restarts) a native tunnel instance.
func (r *Runner) Start(spec TunnelSpec) error {
	r.Stop(spec.ID)
	if spec.PoolSize <= 0 {
		spec.PoolSize = 8
	}
	if spec.BindAddr == "" {
		spec.BindAddr = "0.0.0.0"
	}
	ctx, cancel := context.WithCancel(context.Background())
	inst := &Instance{
		spec:      spec,
		cancel:    cancel,
		poolCh:    make(chan net.Conn, spec.PoolSize*2),
		startedAt: time.Now(),
	}

	if err := inst.start(ctx); err != nil {
		cancel()
		inst.closeAll()
		return err
	}

	r.mu.Lock()
	r.instances[spec.ID] = inst
	r.mu.Unlock()
	return nil
}

// Stop terminates a running tunnel instance and releases all sockets.
func (r *Runner) Stop(id string) bool {
	r.mu.Lock()
	inst, ok := r.instances[id]
	if ok {
		delete(r.instances, id)
	}
	r.mu.Unlock()
	if ok {
		inst.cancel()
		inst.closeAll()
	}
	return ok
}

// GetStats returns live stats for id.
func (r *Runner) GetStats(id string) Stats {
	r.mu.RLock()
	inst, ok := r.instances[id]
	r.mu.RUnlock()
	if !ok {
		return Stats{Running: false, State: "stopped"}
	}
	inst.errMu.RLock()
	lastErr := inst.lastErr
	inst.errMu.RUnlock()

	muxSessCnt := 0
	var muxStreams int64
	inst.muxMu.Lock()
	for _, s := range inst.muxSessions {
		if !s.IsClosed() {
			muxSessCnt++
			muxStreams += s.ActiveStreams()
		}
	}
	inst.muxMu.Unlock()

	return Stats{
		Running:      true,
		State:        "running",
		ActiveConns:  inst.activeConns.Load(),
		TotalConns:   inst.totalConns.Load(),
		PoolReady:    len(inst.poolCh) + muxSessCnt,
		MuxSessions:  muxSessCnt,
		MuxStreams:   muxStreams,
		UDPFlows:     inst.udpFlows.Load(),
		UDPPackets:   inst.udpPkts.Load(),
		UDPBusyPorts: inst.udpBusyPorts,
		BytesTX:      inst.bytesTX.Load(),
		BytesRX:      inst.bytesRX.Load(),
		StartedAt:    inst.startedAt,
		LastError:    lastErr,
	}
}

func (inst *Instance) setErr(err error) {
	if err == nil {
		return
	}
	inst.errMu.Lock()
	inst.lastErr = err.Error()
	inst.errMu.Unlock()
}

func (inst *Instance) closeAll() {
	for _, ln := range inst.listeners {
		_ = ln.Close()
	}
	for _, pc := range inst.udpListeners {
		_ = pc.Close()
	}
	inst.muxMu.Lock()
	for _, ms := range inst.muxSessions {
		_ = ms.Close()
	}
	inst.muxSessions = nil
	inst.muxMu.Unlock()
	for {
		select {
		case c := <-inst.poolCh:
			_ = c.Close()
		default:
			return
		}
	}
}

func (inst *Instance) bindEntryUDPPorts(ctx context.Context) {
	if inst.spec.DisableUDP {
		return
	}
	for _, pm := range inst.spec.Ports {
		if pm.TCPOnly {
			continue
		}
		pc, err := net.ListenPacket("udp", fmt.Sprintf("%s:%d", inst.spec.BindAddr, pm.ListenPort))
		if err != nil {
			// Port UDP already in use by another program (e.g. Hysteria2 / WireGuard): keep TCP up cleanly!
			inst.udpBusyPorts = append(inst.udpBusyPorts, pm.ListenPort)
			continue
		}
		inst.udpListeners = append(inst.udpListeners, pc)
		go inst.serveUDPEntry(ctx, pc, pm.TargetPort)
	}
}

func (inst *Instance) addMuxSession(ms *MuxSession) {
	inst.muxMu.Lock()
	alive := inst.muxSessions[:0]
	for _, existing := range inst.muxSessions {
		if !existing.IsClosed() {
			alive = append(alive, existing)
		}
	}
	inst.muxSessions = append(alive, ms)
	inst.muxMu.Unlock()
}

func (inst *Instance) pickMuxSession() *MuxSession {
	inst.muxMu.Lock()
	defer inst.muxMu.Unlock()
	alive := inst.muxSessions[:0]
	for _, s := range inst.muxSessions {
		if !s.IsClosed() {
			alive = append(alive, s)
		}
	}
	inst.muxSessions = alive
	if len(alive) == 0 {
		return nil
	}
	idx := inst.muxRR.Add(1) % uint64(len(alive))
	return alive[idx]
}

func (inst *Instance) getOrDialDirectMux(remote string) (*MuxSession, error) {
	if ms := inst.pickMuxSession(); ms != nil {
		return ms, nil
	}
	carrier, err := WrapDial(remote, inst.spec.Wire, inst.spec.Token, inst.spec.SNI, muxSentinelPort, 5*time.Second)
	if err != nil {
		return nil, err
	}
	ms := NewMuxSession(carrier, true)
	inst.addMuxSession(ms)
	return ms, nil
}

func (inst *Instance) serveExitMuxSession(_ context.Context, tunConn net.Conn) {
	ms := NewMuxSession(tunConn, false)
	defer func() { _ = ms.Close() }()
	for {
		st, targetPort, err := ms.AcceptStream()
		if err != nil {
			return
		}
		go func(stream *MuxStream, port uint16) {
			backend, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 4*time.Second)
			if err != nil {
				inst.setErr(err)
				_ = stream.Close()
				return
			}
			inst.relay(stream, backend)
		}(st, targetPort)
	}
}

func (inst *Instance) start(ctx context.Context) error {
	isHub := inst.spec.Role == "hub"
	switch inst.spec.Direction {
	case DirectionDirect:
		if isHub {
			for _, pm := range inst.spec.Ports {
				if pm.UDPOnly {
					continue
				}
				ln, err := net.Listen("tcp", fmt.Sprintf("%s:%d", inst.spec.BindAddr, pm.ListenPort))
				if err != nil {
					return fmt.Errorf("listen port %d: %w", pm.ListenPort, err)
				}
				inst.listeners = append(inst.listeners, ln)
				go inst.serveDirectEntry(ctx, ln, pm.TargetPort)
			}
			inst.bindEntryUDPPorts(ctx)
		} else {
			ln, err := net.Listen("tcp", fmt.Sprintf("%s:%d", inst.spec.BindAddr, inst.spec.ControlPort))
			if err != nil {
				return fmt.Errorf("listen control port %d: %w", inst.spec.ControlPort, err)
			}
			inst.listeners = append(inst.listeners, ln)
			go inst.serveDirectExit(ctx, ln)
		}
		return nil

	default: // DirectionReverse
		if isHub {
			ctrlLn, err := net.Listen("tcp", fmt.Sprintf("%s:%d", inst.spec.BindAddr, inst.spec.ControlPort))
			if err != nil {
				return fmt.Errorf("listen reverse control port %d: %w", inst.spec.ControlPort, err)
			}
			inst.listeners = append(inst.listeners, ctrlLn)
			go inst.acceptReversePool(ctx, ctrlLn)

			for _, pm := range inst.spec.Ports {
				if pm.UDPOnly {
					continue
				}
				ln, err := net.Listen("tcp", fmt.Sprintf("%s:%d", inst.spec.BindAddr, pm.ListenPort))
				if err != nil {
					return fmt.Errorf("listen forwarded port %d: %w", pm.ListenPort, err)
				}
				inst.listeners = append(inst.listeners, ln)
				go inst.serveReverseEntry(ctx, ln, pm.TargetPort)
			}
			inst.bindEntryUDPPorts(ctx)
		} else {
			workers := inst.spec.PoolSize
			if inst.isMuxWire() && workers > 4 {
				workers = 4 // 4 mux carriers handle thousands of concurrent streams
			}
			for i := 0; i < workers; i++ {
				go inst.maintainReverseWorker(ctx)
			}
		}
		return nil
	}
}

func (inst *Instance) serveDirectEntry(ctx context.Context, ln net.Listener, targetPort uint16) {
	remote := net.JoinHostPort(inst.spec.RemoteAddr, strconv.Itoa(inst.spec.ControlPort))
	for {
		userConn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		go func(uc net.Conn) {
			if inst.quotaExceeded() {
				_ = uc.Close()
				return
			}
			if inst.isMuxWire() {
				ms, err := inst.getOrDialDirectMux(remote)
				if err != nil {
					inst.setErr(err)
					_ = uc.Close()
					return
				}
				st, err := ms.OpenStream(targetPort)
				if err != nil {
					inst.setErr(err)
					_ = uc.Close()
					return
				}
				inst.relay(uc, st)
				return
			}
			tunConn, err := WrapDial(remote, inst.spec.Wire, inst.spec.Token, inst.spec.SNI, targetPort, 5*time.Second)
			if err != nil {
				inst.setErr(err)
				_ = uc.Close()
				return
			}
			inst.relay(uc, tunConn)
		}(userConn)
	}
}

func (inst *Instance) serveDirectExit(ctx context.Context, ln net.Listener) {
	for {
		raw, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		go func(rc net.Conn) {
			tunConn, targetPort, err := WrapAccept(rc, inst.spec.Wire, inst.spec.Token, 5*time.Second)
			if err != nil {
				inst.setErr(err)
				return
			}
			if targetPort == muxSentinelPort {
				inst.serveExitMuxSession(ctx, tunConn)
				return
			}
			if targetPort == 0 {
				var sub [3]byte
				if _, err := io.ReadFull(tunConn, sub[:]); err == nil && sub[0] == udpProtoMarker {
					udpPort := binary.BigEndian.Uint16(sub[1:3])
					if udpPort > 0 {
						inst.relayUDPExit(ctx, tunConn, udpPort)
						return
					}
				}
				_ = tunConn.Close()
				return
			}
			backend, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", targetPort), 4*time.Second)
			if err != nil {
				inst.setErr(err)
				_ = tunConn.Close()
				return
			}
			inst.relay(tunConn, backend)
		}(raw)
	}
}

func (inst *Instance) acceptReversePool(ctx context.Context, ctrlLn net.Listener) {
	for {
		raw, err := ctrlLn.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		go func(rc net.Conn) {
			tunConn, portHint, err := WrapAccept(rc, inst.spec.Wire, inst.spec.Token, 6*time.Second)
			if err != nil {
				inst.setErr(err)
				return
			}
			if portHint == muxSentinelPort {
				inst.addMuxSession(NewMuxSession(tunConn, true))
				return
			}
			select {
			case inst.poolCh <- tunConn:
			default:
				_ = tunConn.Close()
			}
		}(raw)
	}
}

func (inst *Instance) serveReverseEntry(ctx context.Context, ln net.Listener, targetPort uint16) {
	for {
		userConn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		go func(uc net.Conn) {
			if inst.quotaExceeded() {
				_ = uc.Close()
				return
			}
			if inst.isMuxWire() {
				deadline := time.Now().Add(6 * time.Second)
				for time.Now().Before(deadline) {
					if ms := inst.pickMuxSession(); ms != nil {
						st, err := ms.OpenStream(targetPort)
						if err == nil {
							inst.relay(uc, st)
							return
						}
					}
					select {
					case <-ctx.Done():
						_ = uc.Close()
						return
					case <-time.After(40 * time.Millisecond):
					}
				}
				inst.setErr(fmt.Errorf("no active reverse mux session"))
				_ = uc.Close()
				return
			}
			var tunConn net.Conn
			select {
			case tunConn = <-inst.poolCh:
			case <-time.After(6 * time.Second):
				inst.setErr(fmt.Errorf("reverse pool exhausted waiting for kharej worker"))
				_ = uc.Close()
				return
			case <-ctx.Done():
				_ = uc.Close()
				return
			}
			var hdr [2]byte
			binary.BigEndian.PutUint16(hdr[:], targetPort)
			_ = tunConn.SetWriteDeadline(time.Now().Add(3 * time.Second))
			if _, err := tunConn.Write(hdr[:]); err != nil {
				_ = tunConn.Close()
				_ = uc.Close()
				return
			}
			_ = tunConn.SetWriteDeadline(time.Time{})
			inst.relay(uc, tunConn)
		}(userConn)
	}
}

func (inst *Instance) maintainReverseWorker(ctx context.Context) {
	remote := net.JoinHostPort(inst.spec.RemoteAddr, strconv.Itoa(inst.spec.ControlPort))
	for {
		if ctx.Err() != nil {
			return
		}
		if inst.isMuxWire() {
			tunConn, err := WrapDial(remote, inst.spec.Wire, inst.spec.Token, inst.spec.SNI, muxSentinelPort, 6*time.Second)
			if err != nil {
				inst.setErr(err)
				select {
				case <-ctx.Done():
					return
				case <-time.After(2 * time.Second):
					continue
				}
			}
			inst.serveExitMuxSession(ctx, tunConn)
			continue
		}

		tunConn, err := WrapDial(remote, inst.spec.Wire, inst.spec.Token, inst.spec.SNI, 0, 6*time.Second)
		if err != nil {
			inst.setErr(err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
				continue
			}
		}
		var hdr [2]byte
		if _, err := io.ReadFull(tunConn, hdr[:]); err != nil {
			_ = tunConn.Close()
			continue
		}
		targetPort := binary.BigEndian.Uint16(hdr[:])
		if targetPort == 0 {
			var sub [3]byte
			if _, err := io.ReadFull(tunConn, sub[:]); err == nil && sub[0] == udpProtoMarker {
				udpPort := binary.BigEndian.Uint16(sub[1:3])
				if udpPort > 0 {
					inst.relayUDPExit(ctx, tunConn, udpPort)
					continue
				}
			}
			_ = tunConn.Close()
			continue
		}
		backend, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", targetPort), 4*time.Second)
		if err != nil {
			inst.setErr(err)
			_ = tunConn.Close()
			continue
		}
		inst.relay(tunConn, backend)
	}
}

func (inst *Instance) quotaExceeded() bool {
	if inst.spec.MaxTrafficBytes == 0 {
		return false
	}
	return (inst.bytesRX.Load() + inst.bytesTX.Load()) >= inst.spec.MaxTrafficBytes
}

var bufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 64*1024)
		return &b
	},
}

func (inst *Instance) relay(a, b net.Conn) {
	inst.activeConns.Add(1)
	inst.totalConns.Add(1)
	defer func() {
		inst.activeConns.Add(-1)
		_ = a.Close()
		_ = b.Close()
	}()

	var wg sync.WaitGroup
	wg.Add(2)
	copyDir := func(dst, src net.Conn, counter *atomic.Uint64) {
		defer wg.Done()
		// Fast zero-copy splice path on Linux when no bandwidth cap is set and both sides are raw TCP sockets
		if inst.spec.MaxBandwidthMbps <= 0 && inst.spec.MaxTrafficBytes == 0 {
			if tc, ok := dst.(*net.TCPConn); ok {
				if _, okSrc := src.(*net.TCPConn); okSrc {
					n, _ := io.Copy(tc, src)
					if n > 0 {
						counter.Add(uint64(n))
					}
					_ = dst.SetReadDeadline(time.Now())
					return
				}
			}
		}

		bp := bufPool.Get().(*[]byte)
		defer bufPool.Put(bp)
		buf := *bp
		bytesPerSec := inst.spec.MaxBandwidthMbps * 125000.0
		windowStart := time.Now()
		var windowBytes float64

		for {
			if inst.quotaExceeded() {
				break
			}
			nr, er := src.Read(buf)
			if nr > 0 {
				nw, ew := dst.Write(buf[:nr])
				if nw > 0 {
					counter.Add(uint64(nw))
					if bytesPerSec > 0 {
						windowBytes += float64(nw)
						elapsed := time.Since(windowStart).Seconds()
						expected := windowBytes / bytesPerSec
						if expected > elapsed {
							time.Sleep(time.Duration((expected - elapsed) * float64(time.Second)))
						}
						if elapsed > 1.0 {
							windowStart = time.Now()
							windowBytes = 0
						}
					}
				}
				if ew != nil || nr != nw {
					break
				}
			}
			if er != nil {
				break
			}
		}
		_ = dst.SetReadDeadline(time.Now())
	}
	go copyDir(b, a, &inst.bytesTX)
	go copyDir(a, b, &inst.bytesRX)
	wg.Wait()
}
