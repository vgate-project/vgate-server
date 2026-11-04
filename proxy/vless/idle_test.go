package vless

import (
	"errors"
	"io"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vgate-project/vgate-server/model"
)

// TestIdleSweepClosesStaleConnsOnly verifies the sweep is per-connection:
// with a timeout configured, a connection whose last counted chunk is older
// than the timeout is closed while an active sibling of the same user is
// untouched.
func TestIdleSweepClosesStaleConnsOnly(t *testing.T) {
	s := NewServer()
	var uuid [16]byte
	uuid[0] = 1
	s.users[uuid] = model.User{Email: "idle@example.com"}
	s.idleTimeout = 30 * time.Second

	staleClient, staleEnd := net.Pipe()
	defer staleClient.Close()
	staleInfo := s.addConn(uuid, staleEnd)

	activeClient, activeEnd := net.Pipe()
	defer activeClient.Close()
	activeInfo := s.addConn(uuid, activeEnd)

	now := time.Now()
	// The stale conn last carried traffic 2 minutes ago; the active one just
	// now.
	atomic.StoreInt64(&staleInfo.lastActive, now.Add(-2*time.Minute).UnixNano())
	atomic.StoreInt64(&activeInfo.lastActive, now.UnixNano())

	if n := s.SweepIdleConns(now); n != 1 {
		t.Fatalf("sweep closed %d conns, want 1", n)
	}
	if _, err := staleClient.Read(make([]byte, 1)); err == nil {
		t.Error("expected the stale connection to be closed")
	}
	// Deadline hit with no data and no close: the active conn is still open.
	activeClient.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if _, err := activeClient.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("active connection was disturbed by the sweep: %v", err)
	}
	staleEnd.Close()
	activeEnd.Close()
}

// TestIdleSweepDisabled verifies that with no timeout configured (the
// default) the sweep is a no-op, however ancient the last activity.
func TestIdleSweepDisabled(t *testing.T) {
	s := NewServer()
	var uuid [16]byte
	uuid[0] = 2
	s.users[uuid] = model.User{Email: "off@example.com"}

	client, serverEnd := net.Pipe()
	defer client.Close()
	info := s.addConn(uuid, serverEnd)
	atomic.StoreInt64(&info.lastActive, time.Now().Add(-24*time.Hour).UnixNano())

	if n := s.SweepIdleConns(time.Now()); n != 0 {
		t.Fatalf("sweep closed %d conns with sweeping disabled, want 0", n)
	}
	client.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if _, err := client.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("connection closed while sweeping disabled: %v", err)
	}
	serverEnd.Close()
}

// TestUpdateConfigAppliesIdleTimeout verifies the hot-reload plumbing,
// including the clamp of negative values to disabled.
func TestUpdateConfigAppliesIdleTimeout(t *testing.T) {
	s := NewServer()
	s.UpdateConfig(&model.Config{IdleConnTimeoutSeconds: 300})
	if s.idleTimeout != 300*time.Second {
		t.Errorf("idleTimeout = %s, want 300s", s.idleTimeout)
	}
	s.UpdateConfig(&model.Config{IdleConnTimeoutSeconds: -5})
	if s.idleTimeout != 0 {
		t.Errorf("idleTimeout = %s after negative config, want 0 (clamped)", s.idleTimeout)
	}
	s.UpdateConfig(&model.Config{})
	if s.idleTimeout != 0 {
		t.Errorf("idleTimeout = %s after zero config, want 0", s.idleTimeout)
	}
}

// TestCountingConnTouchesLastActive verifies the traffic hot path refreshes
// the connection's liveness state, which is what keeps live-but-quiet
// sessions (keepalives count as bytes) out of the sweeper's reach.
func TestCountingConnTouchesLastActive(t *testing.T) {
	s := NewServer()
	var uuid [16]byte
	uuid[0] = 3
	client, serverEnd := net.Pipe()
	defer client.Close()
	defer serverEnd.Close()
	info := s.addConn(uuid, serverEnd)

	old := time.Now().Add(-time.Hour).UnixNano()
	atomic.StoreInt64(&info.lastActive, old)

	go io.Copy(io.Discard, client) // drain so the synchronous pipe write completes
	c := &countingConn{Conn: serverEnd, uuid: uuid, server: s, info: info}
	if _, err := c.Write([]byte("hello")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if got := atomic.LoadInt64(&info.lastActive); got <= old {
		t.Error("countingConn.Write did not refresh lastActive")
	}
}
