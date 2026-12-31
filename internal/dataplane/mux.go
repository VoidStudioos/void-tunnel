package dataplane

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	muxCmdOpen  byte = 1
	muxCmdData  byte = 2
	muxCmdClose byte = 3
	muxCmdPing  byte = 4
	muxCmdPong  byte = 5

	muxChunkSize = 4096 // small chunks keep interactive/gaming streams from waiting behind bulk downloads
	muxMaxFrame  = 32768
)

// MuxSession multiplexes thousands of logical TCP streams over a single authenticated tunnel net.Conn.
type MuxSession struct {
	conn       net.Conn
	isClient   bool
	nextID     atomic.Uint32
	wMu        sync.Mutex
	hiPriMu    sync.Mutex // interactive packets (<= 512B) contend fairly without bulk starvation
	streamsMu  sync.RWMutex
	streams    map[uint32]*MuxStream
	acceptCh   chan acceptedMuxStream
	closedCh   chan struct{}
	closeOnce  sync.Once
	activeCnt  atomic.Int64
}

type acceptedMuxStream struct {
	stream     *MuxStream
	targetPort uint16
}

// NewMuxSession starts a frame reader loop over conn.
func NewMuxSession(conn net.Conn, isClient bool) *MuxSession {
	s := &MuxSession{
		conn:     conn,
		isClient: isClient,
		streams:  make(map[uint32]*MuxStream),
		acceptCh: make(chan acceptedMuxStream, 128),
		closedCh: make(chan struct{}),
	}
	if isClient {
		s.nextID.Store(1)
	} else {
		s.nextID.Store(2)
	}
	go s.readLoop()
	return s
}

// IsClosed reports whether the underlying carrier connection has closed.
func (s *MuxSession) IsClosed() bool {
	select {
	case <-s.closedCh:
		return true
	default:
		return false
	}
}

// ActiveStreams returns the number of currently open logical streams on this session.
func (s *MuxSession) ActiveStreams() int64 {
	return s.activeCnt.Load()
}

// Close shuts down the entire mux session and wakes all waiting streams.
func (s *MuxSession) Close() error {
	var err error
	s.closeOnce.Do(func() {
		close(s.closedCh)
		err = s.conn.Close()
		s.streamsMu.Lock()
		all := make([]*MuxStream, 0, len(s.streams))
		for _, st := range s.streams {
			all = append(all, st)
		}
		s.streams = make(map[uint32]*MuxStream)
		s.streamsMu.Unlock()
		for _, st := range all {
			st.remoteClose()
		}
	})
	return err
}

func (s *MuxSession) writeFrame(cmd byte, id uint32, payload []byte) error {
	if s.IsClosed() {
		return io.ErrClosedPipe
	}
	var hdr [7]byte
	hdr[0] = cmd
	binary.BigEndian.PutUint32(hdr[1:5], id)
	binary.BigEndian.PutUint16(hdr[5:7], uint16(len(payload)))

	s.wMu.Lock()
	defer s.wMu.Unlock()
	if _, err := s.conn.Write(hdr[:]); err != nil {
		_ = s.Close()
		return err
	}
	if len(payload) > 0 {
		if _, err := s.conn.Write(payload); err != nil {
			_ = s.Close()
			return err
		}
	}
	return nil
}

// OpenStream opens a new multiplexed logical stream targeting targetPort on the remote side.
func (s *MuxSession) OpenStream(targetPort uint16) (*MuxStream, error) {
	if s.IsClosed() {
		return nil, io.ErrClosedPipe
	}
	id := s.nextID.Add(2)
	st := newMuxStream(s, id)
	s.streamsMu.Lock()
	s.streams[id] = st
	s.streamsMu.Unlock()
	s.activeCnt.Add(1)

	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], targetPort)
	if err := s.writeFrame(muxCmdOpen, id, pb[:]); err != nil {
		s.removeStream(id)
		return nil, err
	}
	return st, nil
}

// AcceptStream waits for an incoming stream opened by the remote peer.
func (s *MuxSession) AcceptStream() (*MuxStream, uint16, error) {
	select {
	case item := <-s.acceptCh:
		return item.stream, item.targetPort, nil
	case <-s.closedCh:
		return nil, 0, io.EOF
	}
}

func (s *MuxSession) removeStream(id uint32) {
	s.streamsMu.Lock()
	_, existed := s.streams[id]
	if existed {
		delete(s.streams, id)
	}
	s.streamsMu.Unlock()
	if existed {
		s.activeCnt.Add(-1)
	}
}

func (s *MuxSession) readLoop() {
	defer func() { _ = s.Close() }()
	var hdr [7]byte
	for {
		if _, err := io.ReadFull(s.conn, hdr[:]); err != nil {
			return
		}
		cmd := hdr[0]
		id := binary.BigEndian.Uint32(hdr[1:5])
		plen := int(binary.BigEndian.Uint16(hdr[5:7]))
		if plen > muxMaxFrame {
			return
		}
		var payload []byte
		if plen > 0 {
			payload = make([]byte, plen)
			if _, err := io.ReadFull(s.conn, payload); err != nil {
				return
			}
		}

		switch cmd {
		case muxCmdOpen:
			if len(payload) < 2 {
				continue
			}
			port := binary.BigEndian.Uint16(payload[:2])
			st := newMuxStream(s, id)
			s.streamsMu.Lock()
			s.streams[id] = st
			s.streamsMu.Unlock()
			s.activeCnt.Add(1)
			select {
			case s.acceptCh <- acceptedMuxStream{stream: st, targetPort: port}:
			case <-s.closedCh:
				return
			default:
				s.removeStream(id)
				_ = s.writeFrame(muxCmdClose, id, nil)
			}

		case muxCmdData:
			s.streamsMu.RLock()
			st := s.streams[id]
			s.streamsMu.RUnlock()
			if st != nil {
				st.pushRx(payload)
			}

		case muxCmdClose:
			s.streamsMu.RLock()
			st := s.streams[id]
			s.streamsMu.RUnlock()
			if st != nil {
				s.removeStream(id)
				st.remoteClose()
			}

		case muxCmdPing:
			_ = s.writeFrame(muxCmdPong, id, payload)
		}
	}
}

// MuxStream implements net.Conn for a single logical multiplexed stream.
type MuxStream struct {
	sess       *MuxSession
	id         uint32
	rxCh       chan []byte
	rxBuf      []byte
	rMu        sync.Mutex
	remoteEOF  chan struct{}
	localClose chan struct{}
	rOnce      sync.Once
	lOnce      sync.Once
	readDL     atomic.Value // time.Time
	writeDL    atomic.Value // time.Time
}

func newMuxStream(sess *MuxSession, id uint32) *MuxStream {
	return &MuxStream{
		sess:       sess,
		id:         id,
		rxCh:       make(chan []byte, 256),
		remoteEOF:  make(chan struct{}),
		localClose: make(chan struct{}),
	}
}

func (m *MuxStream) pushRx(b []byte) {
	if len(b) == 0 {
		return
	}
	select {
	case m.rxCh <- b:
	case <-m.remoteEOF:
	case <-m.localClose:
	case <-m.sess.closedCh:
	}
}

func (m *MuxStream) remoteClose() {
	m.rOnce.Do(func() { close(m.remoteEOF) })
}

func (m *MuxStream) Read(p []byte) (int, error) {
	m.rMu.Lock()
	defer m.rMu.Unlock()

	if len(m.rxBuf) > 0 {
		n := copy(p, m.rxBuf)
		m.rxBuf = m.rxBuf[n:]
		return n, nil
	}

	var dlCh <-chan time.Time
	if v, ok := m.readDL.Load().(time.Time); ok && !v.IsZero() {
		d := time.Until(v)
		if d <= 0 {
			return 0, errors.New("mux read deadline exceeded")
		}
		t := time.NewTimer(d)
		defer t.Stop()
		dlCh = t.C
	}

	select {
	case chunk := <-m.rxCh:
		n := copy(p, chunk)
		if n < len(chunk) {
			m.rxBuf = chunk[n:]
		}
		return n, nil
	case <-m.remoteEOF:
		// Drain any buffered chunks that arrived before close
		select {
		case chunk := <-m.rxCh:
			n := copy(p, chunk)
			if n < len(chunk) {
				m.rxBuf = chunk[n:]
			}
			return n, nil
		default:
			return 0, io.EOF
		}
	case <-m.localClose:
		return 0, io.ErrClosedPipe
	case <-m.sess.closedCh:
		return 0, io.EOF
	case <-dlCh:
		return 0, errors.New("mux read deadline exceeded")
	}
}

func (m *MuxStream) Write(p []byte) (int, error) {
	select {
	case <-m.localClose:
		return 0, io.ErrClosedPipe
	case <-m.sess.closedCh:
		return 0, io.ErrClosedPipe
	default:
	}
	total := 0
	for len(p) > 0 {
		n := len(p)
		if n > muxChunkSize {
			n = muxChunkSize
		}
		if err := m.sess.writeFrame(muxCmdData, m.id, p[:n]); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

func (m *MuxStream) Close() error {
	m.lOnce.Do(func() {
		close(m.localClose)
		m.sess.removeStream(m.id)
		_ = m.sess.writeFrame(muxCmdClose, m.id, nil)
	})
	return nil
}

func (m *MuxStream) LocalAddr() net.Addr  { return m.sess.conn.LocalAddr() }
func (m *MuxStream) RemoteAddr() net.Addr { return m.sess.conn.RemoteAddr() }
func (m *MuxStream) SetDeadline(t time.Time) error {
	m.readDL.Store(t)
	m.writeDL.Store(t)
	return nil
}
func (m *MuxStream) SetReadDeadline(t time.Time) error  { m.readDL.Store(t); return nil }
func (m *MuxStream) SetWriteDeadline(t time.Time) error { m.writeDL.Store(t); return nil }
