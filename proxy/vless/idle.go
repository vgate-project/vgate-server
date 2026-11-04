package vless

// Idle-connection sweeping. Registered client connections whose last counted
// chunk is older than the configured idle timeout are closed. Any counted
// byte refreshes a connection's liveness — including mux/XUDP keepalives — so
// the sweep only reaps connections that are truly dead (e.g. half-open TCP
// after a client-side network loss), never live-but-quiet sessions. The
// timeout is delivered per node via Config (0 = sweeping disabled) and
// hot-reloads with it.

import (
	"sync/atomic"
	"time"

	log "github.com/sirupsen/logrus"
)

// idleSweepInterval is how often the sweeper runs, independent of the
// configured timeout (which is enforced on each pass). 30s bounds the
// worst-case extra lifetime of a dead connection well below any sensible
// timeout while keeping the scan cost negligible.
const idleSweepInterval = 30 * time.Second

// connInfo tracks one registered connection's liveness. started is immutable
// after registration; lastActive is written atomically from the traffic hot
// path (countingConn / the Vision account hooks) and read by the sweeper.
type connInfo struct {
	started    int64 // unix nano, set once at registration
	lastActive int64 // unix nano, atomic; refreshed on every counted chunk
}

// touch marks the connection active now. Nil-safe so call sites don't need
// guards.
func (ci *connInfo) touch() {
	if ci == nil {
		return
	}
	atomic.StoreInt64(&ci.lastActive, time.Now().UnixNano())
}

// SweepIdleConns closes every registered connection whose last counted chunk
// is older than the configured timeout, returning how many were closed. A
// no-op when the timeout is disabled. Closed connections unregister
// themselves through handleConnection's deferred removeConn, mirroring the
// quota-cut path (the Close unblocks the copy goroutines, the deferred
// removeConn drops the registry entry).
func (s *Server) SweepIdleConns(now time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.idleTimeout <= 0 {
		return 0
	}
	closed := 0
	for uuid, conns := range s.userConns {
		email := ""
		if u, ok := s.users[uuid]; ok {
			email = u.Email
		}
		for conn, info := range conns {
			if now.Sub(time.Unix(0, atomic.LoadInt64(&info.lastActive))) <= s.idleTimeout {
				continue
			}
			log.Debugf("Idle sweeper closing %s connection idle since %s (age %s)",
				conn.RemoteAddr(),
				time.Unix(0, atomic.LoadInt64(&info.lastActive)).Format(time.RFC3339),
				now.Sub(time.Unix(0, info.started)).Round(time.Second))
			if email != "" {
				log.Debugf("Idle sweeper victim belongs to user %s", email)
			}
			conn.Close()
			closed++
		}
	}
	if closed > 0 {
		log.Infof("Idle sweeper closed %d connection(s) idle beyond %s", closed, s.idleTimeout)
	}
	return closed
}

// idleSweeper is the background loop driving SweepIdleConns. Started once
// from Start; reads the current timeout on every pass so hot-reloaded
// Config changes apply without a restart.
func (s *Server) idleSweeper() {
	ticker := time.NewTicker(idleSweepInterval)
	defer ticker.Stop()
	for range ticker.C {
		s.SweepIdleConns(time.Now())
	}
}
