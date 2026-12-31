package dataplane

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

func getFreeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen free tcp: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func getFreeUDPPort(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen free udp: %v", err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	_ = pc.Close()
	return port
}

func startTCPEchoServer(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func startUDPEchoServer(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("udp echo listen: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(append([]byte("ECHO:"), buf[:n]...), addr)
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func TestTCPPlainAndMultiplexingDirectAndReverse(t *testing.T) {
	echoPort := startTCPEchoServer(t)
	cases := []struct {
		dir  Direction
		wire TransportWire
	}{
		{DirectionDirect, WirePlain},
		{DirectionReverse, WirePlain},
		{DirectionDirect, WireTCPMux},
		{DirectionReverse, WireTCPMux},
		{DirectionDirect, WireWSSMux},
		{DirectionReverse, WireWSSMux},
	}

	for _, tc := range cases {
		t.Run(fmt.Sprintf("%s_%s", tc.dir, tc.wire), func(t *testing.T) {
			ctrlPort := getFreeTCPPort(t)
			entryPort := getFreeTCPPort(t)
			tok := "mux-plain-secret-token-1234"
			runner := NewRunner()
			defer runner.Stop("hub")
			defer runner.Stop("spoke")

			pm := []PortMap{{ListenPort: uint16(entryPort), TargetPort: uint16(echoPort), TCPOnly: true}}
			hubSpec := TunnelSpec{
				ID: "hub", Role: "hub", Direction: tc.dir, Wire: tc.wire,
				BindAddr: "127.0.0.1", RemoteAddr: "127.0.0.1", ControlPort: ctrlPort,
				PoolSize: 2, Token: tok, Ports: pm, DisableUDP: true,
			}
			spokeSpec := TunnelSpec{
				ID: "spoke", Role: "spoke", Direction: tc.dir, Wire: tc.wire,
				BindAddr: "127.0.0.1", RemoteAddr: "127.0.0.1", ControlPort: ctrlPort,
				PoolSize: 2, Token: tok, Ports: pm, DisableUDP: true,
			}
			if tc.dir == DirectionDirect {
				if err := runner.Start(spokeSpec); err != nil {
					t.Fatalf("start spoke: %v", err)
				}
				if err := runner.Start(hubSpec); err != nil {
					t.Fatalf("start hub: %v", err)
				}
			} else {
				if err := runner.Start(hubSpec); err != nil {
					t.Fatalf("start hub: %v", err)
				}
				if err := runner.Start(spokeSpec); err != nil {
					t.Fatalf("start spoke: %v", err)
				}
				time.Sleep(120 * time.Millisecond)
			}

			// Fire 20 concurrent streams (exceeding PoolSize=2 by 10x to prove real multiplexing!)
			conns := 20
			if tc.wire == WirePlain && tc.dir == DirectionReverse {
				conns = 2
			}
			var wg sync.WaitGroup
			errCh := make(chan error, conns)
			for i := 0; i < conns; i++ {
				wg.Add(1)
				go func(idx int) {
					defer wg.Done()
					c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", entryPort), 3*time.Second)
					if err != nil {
						errCh <- err
						return
					}
					defer c.Close()
					_ = c.SetDeadline(time.Now().Add(4 * time.Second))
					msg := []byte(fmt.Sprintf("stream-%02d-payload-check-void-tunnel", idx))
					if _, err := c.Write(msg); err != nil {
						errCh <- err
						return
					}
					got := make([]byte, len(msg))
					if _, err := io.ReadFull(c, got); err != nil {
						errCh <- err
						return
					}
					if !bytes.Equal(msg, got) {
						errCh <- fmt.Errorf("mismatch: got %q want %q", got, msg)
					}
				}(i)
			}
			wg.Wait()
			close(errCh)
			for err := range errCh {
				t.Fatalf("stream failed: %v", err)
			}
		})
	}
}

func TestNativeUDPPortForwardingDirectAndReverse(t *testing.T) {
	udpEcho := startUDPEchoServer(t)
	for _, dir := range []Direction{DirectionDirect, DirectionReverse} {
		t.Run(string(dir), func(t *testing.T) {
			ctrlPort := getFreeTCPPort(t)
			entryUDPPort := getFreeUDPPort(t)
			tok := "udp-secret-token-5678"
			runner := NewRunner()
			defer runner.Stop("hub")
			defer runner.Stop("spoke")

			pm := []PortMap{{ListenPort: uint16(entryUDPPort), TargetPort: uint16(udpEcho), UDPOnly: true}}
			hubSpec := TunnelSpec{
				ID: "hub", Role: "hub", Direction: dir, Wire: WireStealth,
				BindAddr: "127.0.0.1", RemoteAddr: "127.0.0.1", ControlPort: ctrlPort,
				PoolSize: 4, Token: tok, Ports: pm,
			}
			spokeSpec := TunnelSpec{
				ID: "spoke", Role: "spoke", Direction: dir, Wire: WireStealth,
				BindAddr: "127.0.0.1", RemoteAddr: "127.0.0.1", ControlPort: ctrlPort,
				PoolSize: 4, Token: tok, Ports: pm,
			}
			if dir == DirectionDirect {
				if err := runner.Start(spokeSpec); err != nil {
					t.Fatalf("start spoke: %v", err)
				}
				if err := runner.Start(hubSpec); err != nil {
					t.Fatalf("start hub: %v", err)
				}
			} else {
				if err := runner.Start(hubSpec); err != nil {
					t.Fatalf("start hub: %v", err)
				}
				if err := runner.Start(spokeSpec); err != nil {
					t.Fatalf("start spoke: %v", err)
				}
				time.Sleep(120 * time.Millisecond)
			}

			cli, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", entryUDPPort))
			if err != nil {
				t.Fatalf("dial udp: %v", err)
			}
			defer cli.Close()
			_ = cli.SetDeadline(time.Now().Add(4 * time.Second))

			for i := 0; i < 5; i++ {
				msg := []byte(fmt.Sprintf("gaming-voice-pkt-%d", i))
				if _, err := cli.Write(msg); err != nil {
					t.Fatalf("udp write %d: %v", i, err)
				}
				resp := make([]byte, 256)
				n, err := cli.Read(resp)
				if err != nil {
					t.Fatalf("udp read %d: %v", i, err)
				}
				want := append([]byte("ECHO:"), msg...)
				if !bytes.Equal(resp[:n], want) {
					t.Fatalf("udp mismatch %d: got %q want %q", i, resp[:n], want)
				}
			}

			st := runner.GetStats("hub")
			if st.UDPPackets < 10 {
				t.Fatalf("expected >=10 UDP packets tracked, got %d", st.UDPPackets)
			}
		})
	}
}
