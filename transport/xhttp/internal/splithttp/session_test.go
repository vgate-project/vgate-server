package splithttp

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	upstream "github.com/xtls/xray-core/transport/internet/splithttp"
	"github.com/xtls/xray-core/transport/internet/stat"
)

func newHandler() (*requestHandler, chan stat.Connection) {
	conns := make(chan stat.Connection, 2)
	cfg := &upstream.Config{}
	return &requestHandler{config: cfg, path: "/", sessionMu: &sync.Mutex{}, ln: &Listener{config: cfg, addConn: func(c stat.Connection) { conns <- c }}}, conns
}

func TestDuplicateGET(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, conns := newHandler()
		url := "/session?x_padding=" + strings.Repeat("X", 128)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		first := httptest.NewRecorder()
		go h.ServeHTTP(first, httptest.NewRequestWithContext(ctx, "GET", url, nil))
		synctest.Wait()
		if len(conns) != 1 {
			t.Fatal("missing connection", first.Code)
		}
		c := <-conns
		defer c.Close()
		second := httptest.NewRecorder()
		go h.ServeHTTP(second, httptest.NewRequestWithContext(ctx, "GET", url, nil))
		synctest.Wait()
		if second.Code != http.StatusConflict || len(conns) != 0 {
			t.Fatal("second reader accepted", second.Code)
		}
		time.Sleep(31 * time.Second)
		s, ok := h.sessions.Load("session")
		if !ok {
			t.Fatal("active session removed")
		}
		if err := s.(*httpSession).uploadQueue.Push(Packet{Payload: []byte("ok")}); err != nil {
			t.Fatal(err)
		}
		data := make([]byte, 2)
		if _, err := io.ReadFull(c, data); err != nil || string(data) != "ok" {
			t.Fatal(err, data)
		}
		cancel()
		synctest.Wait()
		if _, ok := h.sessions.Load("session"); ok {
			t.Fatal("session leaked")
		}
		if _, err := c.Read(data); err != io.EOF {
			t.Fatal(err)
		}
	})
}

func TestUploadQueueExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, _ := newHandler()
		s := h.upsertSession("pending")
		time.Sleep(31 * time.Second)
		synctest.Wait()
		if _, ok := h.sessions.Load("pending"); ok || s.expiry.Stop() {
			t.Fatal("expired session still active")
		}
		if err := s.uploadQueue.Push(Packet{}); err == nil {
			t.Fatal("expired queue open")
		}
	})
}

// Exercise the real HTTP/2 request body. Closing the downlink must let the
// stream-up handler return and interrupt a concurrent blocked body read.
func TestUploadQueueStreamUpDisconnect(t *testing.T) {
	h, conns := newHandler()
	srv := httptest.NewUnstartedServer(h)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	url := srv.URL + "/stream?x_padding=" + strings.Repeat("X", 128)
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 || resp.ProtoMajor != 2 {
		t.Fatal(resp.Status)
	}
	var conn stat.Connection
	select {
	case conn = <-conns:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	defer conn.Close()
	body, writer := io.Pipe()
	defer writer.Close()
	post, err := http.NewRequestWithContext(ctx, "POST", url, body)
	if err != nil {
		t.Fatal(err)
	}
	posted := make(chan error, 1)
	go func() {
		res, err := srv.Client().Do(post)
		if err == nil {
			res.Body.Close()
			if res.StatusCode != http.StatusOK {
				err = fmt.Errorf("stream-up: %s", res.Status)
			}
		}
		posted <- err
	}()
	if _, err := io.WriteString(writer, "hello"); err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 5)
	if _, err := io.ReadFull(conn, data); err != nil || string(data) != "hello" {
		t.Fatal(err, data)
	}
	read := make(chan error, 1)
	go func() { _, err := conn.Read(data); read <- err }()
	resp.Body.Close()
	select {
	case err := <-read:
		if err == nil {
			t.Fatal("read succeeded after disconnect")
		}
	case <-ctx.Done():
		t.Fatal("body read still blocked")
	}
	select {
	case err := <-posted:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("stream-up handler still blocked")
	}
}
