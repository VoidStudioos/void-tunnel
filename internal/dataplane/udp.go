package dataplane

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

const (
	udpIdleTimeout   = 60 * time.Second
	udpMaxDatagram   = 65507
	udpProtoMarker   = byte('U')
)

type udpEntrySession struct {
	clientAddr net.Addr
	tunConn    net.Conn
	lastActive atomic.Int64
	closeOnce  sync.Once
}

func (u *udpEntrySession) close() {
	u.closeOnce.Do(func() {
		_ = u.tunConn.Close()
	})
}

func writeUDPFrame(w io.Writer, payload []byte) error {
	if len(payload) > udpMaxDatagram {
		return errors.New("udp datagram too large")
	}
	frame := make([]byte, 2+len(payload))
	binary.BigEndian.PutUint16(frame[0:2], uint16(len(payload)))
	copy(frame[2:], payload)
	_, err := w.Write(frame)
	return err
}

func readUDPFrame(r io.Reader, scratch []byte) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n > len(scratch) {
		buf := make([]byte, n)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		return buf, nil
	}
	if _, err := io.ReadFull(r, scratch[:n]); err != nil {
		return nil, err
	}
	return scratch[:n], nil
}

// openUDPFlowOnEntry acquires an encrypted tunnel connection (Direct or Reverse)
// and dispatches the 3-byte UDP subheader ['U', portHi, portLo] so Exit binds a local UDP socket.
func (inst *Instance) openUDPFlowOnEntry(ctx context.Context, targetPort uint16) (net.Conn, error) {
	wire := inst.baseCarrierWire()
	if inst.spec.Direction == DirectionDirect {
		remote := net.JoinHostPort(inst.spec.RemoteAddr, strconv.Itoa(inst.spec.ControlPort))
		// targetPort=0 signals extended subheader ['U', hi, lo]
		tunConn, err := WrapDial(remote, wire, inst.spec.Token, inst.spec.SNI, 0, 5*time.Second)
		if err != nil {
			return nil, err
		}
		var sub [3]byte
		sub[0] = udpProtoMarker
		binary.BigEndian.PutUint16(sub[1:3], targetPort)
		_ = tunConn.SetWriteDeadline(time.Now().Add(3 * time.Second))
		if _, err := tunConn.Write(sub[:]); err != nil {
			_ = tunConn.Close()
			return nil, err
		}
		_ = tunConn.SetWriteDeadline(time.Time{})
		return tunConn, nil
	}

	// Reverse direction: pop a warm connection from poolCh and send 0x0000 + ['U', hi, lo]
	var tunConn net.Conn
	select {
	case tunConn = <-inst.poolCh:
	case <-time.After(5 * time.Second):
		return nil, errors.New("reverse pool exhausted for udp flow")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	var dispatch [5]byte
	dispatch[0] = 0
	dispatch[1] = 0
	dispatch[2] = udpProtoMarker
	binary.BigEndian.PutUint16(dispatch[3:5], targetPort)
	_ = tunConn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	if _, err := tunConn.Write(dispatch[:]); err != nil {
		_ = tunConn.Close()
		return nil, err
	}
	_ = tunConn.SetWriteDeadline(time.Time{})
	return tunConn, nil
}

func (inst *Instance) serveUDPEntry(ctx context.Context, pc net.PacketConn, targetPort uint16) {
	var sessions sync.Map // key string -> *udpEntrySession

	// Idle session garbage collector
	go func() {
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				sessions.Range(func(k, v any) bool {
					v.(*udpEntrySession).close()
					sessions.Delete(k)
					return true
				})
				return
			case <-ticker.C:
				cutoff := time.Now().Add(-udpIdleTimeout).Unix()
				sessions.Range(func(k, v any) bool {
					sess := v.(*udpEntrySession)
					if sess.lastActive.Load() < cutoff {
						sess.close()
						sessions.Delete(k)
					}
					return true
				})
			}
		}
	}()

	buf := make([]byte, 65535)
	for {
		n, clientAddr, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		if n == 0 {
			continue
		}
		key := clientAddr.String()
		var sess *udpEntrySession
		if existing, ok := sessions.Load(key); ok {
			sess = existing.(*udpEntrySession)
		} else {
			tunConn, err := inst.openUDPFlowOnEntry(ctx, targetPort)
			if err != nil {
				inst.setErr(err)
				continue
			}
			sess = &udpEntrySession{
				clientAddr: clientAddr,
				tunConn:    tunConn,
			}
			sess.lastActive.Store(time.Now().Unix())
			sessions.Store(key, sess)
			inst.udpFlows.Add(1)

			// Spawn return-path reader (Exit -> Entry -> Client UDP)
			go func(k string, s *udpEntrySession) {
				defer func() {
					inst.udpFlows.Add(-1)
					s.close()
					sessions.Delete(k)
				}()
				rxScratch := make([]byte, 65535)
				for {
					pkt, rerr := readUDPFrame(s.tunConn, rxScratch)
					if rerr != nil {
						return
					}
					s.lastActive.Store(time.Now().Unix())
					wn, werr := pc.WriteTo(pkt, s.clientAddr)
					if werr == nil && wn > 0 {
						inst.bytesRX.Add(uint64(wn))
						inst.udpPkts.Add(1)
					}
				}
			}(key, sess)
		}

		sess.lastActive.Store(time.Now().Unix())
		if err := writeUDPFrame(sess.tunConn, buf[:n]); err != nil {
			sess.close()
			sessions.Delete(key)
			continue
		}
		inst.bytesTX.Add(uint64(n))
		inst.udpPkts.Add(1)
	}
}

// relayUDPExit runs on Exit (Kharej): dials local 127.0.0.1:targetPort over UDP
// and bridges framed UDP datagrams cleanly until idle or closed.
func (inst *Instance) relayUDPExit(ctx context.Context, tunConn net.Conn, targetPort uint16) {
	defer func() { _ = tunConn.Close() }()
	backend, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", targetPort))
	if err != nil {
		inst.setErr(err)
		return
	}
	defer func() { _ = backend.Close() }()

	inst.udpFlows.Add(1)
	defer inst.udpFlows.Add(-1)

	done := make(chan struct{})
	// Backend UDP -> Tunnel
	go func() {
		defer close(done)
		buf := make([]byte, 65535)
		for {
			_ = backend.SetReadDeadline(time.Now().Add(udpIdleTimeout))
			n, rerr := backend.Read(buf)
			if rerr != nil {
				return
			}
			if n > 0 {
				if werr := writeUDPFrame(tunConn, buf[:n]); werr != nil {
					return
				}
				inst.bytesTX.Add(uint64(n))
				inst.udpPkts.Add(1)
			}
		}
	}()

	// Tunnel -> Backend UDP
	scratch := make([]byte, 65535)
	for {
		_ = tunConn.SetReadDeadline(time.Now().Add(udpIdleTimeout))
		pkt, err := readUDPFrame(tunConn, scratch)
		if err != nil {
			break
		}
		if wn, werr := backend.Write(pkt); werr == nil && wn > 0 {
			inst.bytesRX.Add(uint64(wn))
			inst.udpPkts.Add(1)
		}
	}
	_ = backend.SetReadDeadline(time.Now())
	select {
	case <-done:
	case <-ctx.Done():
	case <-time.After(200 * time.Millisecond):
	}
}
