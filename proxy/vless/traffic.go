package vless

import (
	"math"
	"net"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/buf"

	"github.com/vgate-project/vgate-server/model"
)

// trafficKey identifies one accounting bucket: a user on a specific entry
// point. The empty node means the real node itself; non-empty values are
// virtual child node IDs resolved from the Reality short ID the client
// connected with.
type trafficKey struct {
	minute int64
	uuid   [16]byte
	node   string
}

// trafficStat holds per-user-per-entry upload/download counters. The counters
// are accessed with sync/atomic helpers so callers can update them without
// holding the Server mutex on the fast path.
type trafficStat struct {
	email string
	up    int64
	down  int64
}

// countingConn wraps a net.Conn to transparently account traffic against
// the owning user's trafficStat.
type countingConn struct {
	net.Conn
	uuid   [16]byte
	node   string // entry point (virtual child node ID); "" = this node
	server *Server
	// info is the connection's liveness state for the idle sweeper; every
	// counted chunk refreshes it. Nil-safe via connInfo.touch.
	info *connInfo
}

func (c *countingConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.info.touch()
		c.server.addTraffic(c.uuid, c.node, int64(n), 0)
		c.server.applyLimits(c.uuid, n, 0)
	}
	return n, err
}

func (c *countingConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if n > 0 {
		c.info.touch()
		c.server.addTraffic(c.uuid, c.node, 0, int64(n))
		c.server.applyLimits(c.uuid, 0, n)
	}
	return n, err
}

func (s *Server) addTraffic(uuid [16]byte, node string, up, down int64) {
	s.addTrafficAt(uuid, node, up, down, time.Now().Unix()/60)
}
func (s *Server) addTrafficAt(uuid [16]byte, node string, up, down, minute int64) {
	key := trafficKey{uuid: uuid, node: node, minute: minute}
	// Shared readers update established buckets concurrently. The exclusive
	// snapshot lock keeps counter swaps and quota replacement indivisible.
	for {
		s.mu.RLock()
		stat := s.userTraffic[key]
		if stat == nil {
			s.mu.RUnlock()
			s.mu.Lock()
			if s.userTraffic[key] == nil {
				s.userTraffic[key] = &trafficStat{email: s.users[uuid].Email}
			}
			s.mu.Unlock()
			continue
		}
		rate := s.rates[node]
		delta := addBilled(&stat.up, up, rate) + addBilled(&stat.down, down, rate)
		q := s.userQuota[uuid]
		crossed := q != nil && q.quota >= 0 && !q.cut && atomic.AddInt64(&q.accrual, delta) >= q.quota-q.base
		s.mu.RUnlock()
		if crossed {
			s.mu.Lock()
			if s.userQuota[uuid] == q && !q.cut {
				s.cutLocked(uuid, q)
			}
			s.mu.Unlock()
		}
		return
	}
}

// Round the cumulative direction total just as the manager will on receipt.
func addBilled(counter *int64, n int64, rate float64) int64 {
	if n == 0 {
		return 0
	}
	total := atomic.AddInt64(counter, n)
	if rate <= 0 || rate == 1 {
		return n
	}
	return scaled(total, rate) - scaled(total-n, rate)
}
func scaled(n int64, rate float64) int64 {
	if rate <= 0 || rate == 1 {
		return n
	}
	return int64(math.Round(float64(n) * rate))
}

// accountReader wraps a buf.Reader and reports each chunk's byte count via
// fn as the chunk is read. Unlike a SizeCounter tallied once at copy end,
// this feeds addTraffic incrementally, so bytes flowing through a live
// Vision/Mux connection are visible to reporting (and quota enforcement)
// before the connection closes. Used on paths where the conn cannot be
// wrapped by countingConn (Vision requires the raw *tls.Conn/*reality.Conn).
type accountReader struct {
	buf.Reader
	fn func(int64)
}

func (r *accountReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	mb, err := r.Reader.ReadMultiBuffer()
	if !mb.IsEmpty() {
		r.fn(int64(mb.Len()))
	}
	return mb, err
}

// accountWriter is the WriteMultiBuffer counterpart of accountReader.
type accountWriter struct {
	buf.Writer
	fn func(int64)
}

func (w *accountWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	if !mb.IsEmpty() {
		w.fn(int64(mb.Len()))
	}
	return w.Writer.WriteMultiBuffer(mb)
}

// nodeForShortID resolves the virtual child node owning a Reality short ID.
// Unknown or empty short IDs return "" — the caller attributes the traffic to
// this (real) node.
func (s *Server) nodeForShortID(sid [8]byte) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.sidNode[sid]
}

// GetAndResetTraffic atomically reads and resets each user/entry-point traffic
// counter, returning the incremental (delta) traffic accumulated since the
// previous invocation. The returned values are per deltas — never cumulative
// totals — so they are safe to feed directly into ReportTraffic.
func (s *Server) GetAndResetTraffic() []model.UserTraffic {
	s.mu.Lock()
	defer s.mu.Unlock()

	current := time.Now().Unix() / 60
	traffic := make([]model.UserTraffic, 0, len(s.userTraffic))
	for key, stat := range s.userTraffic {
		up := atomic.SwapInt64(&stat.up, 0)
		down := atomic.SwapInt64(&stat.down, 0)
		if up > 0 || down > 0 {
			email := stat.email
			if email == "" {
				// Try to get it again if it was missing
				if user, ok := s.users[key.uuid]; ok {
					email = user.Email
					stat.email = email
				}
			}
			if email != "" {
				traffic = append(traffic, model.UserTraffic{
					Minute: key.minute,
					Email:  email,
					NodeID: key.node,
					Up:     up,
					Down:   down,
				})
			}
		}
		if key.minute != current {
			delete(s.userTraffic, key)
		} else if _, ok := s.users[key.uuid]; !ok {
			delete(s.userTraffic, key)
		}
	}
	return traffic
}
