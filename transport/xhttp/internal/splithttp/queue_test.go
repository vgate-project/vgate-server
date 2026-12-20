package splithttp

import (
	"io"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/xtls/xray-core/common/signal/done"
)

func TestUploadQueueBlockedOperations(t *testing.T) {
	for _, kind := range []string{"empty", "gap", "full"} {
		t.Run(kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				q := NewUploadQueue(1)
				if kind != "empty" {
					if err := q.Push(Packet{Seq: 1, Payload: []byte("x")}); err != nil {
						t.Fatal(err)
					}
				}
				result := make(chan error, 1)
				go func() {
					if kind == "full" {
						result <- q.Push(Packet{Seq: 2})
						return
					}
					_, err := q.Read(make([]byte, 1))
					result <- err
				}()
				synctest.Wait()
				if len(result) != 0 {
					t.Fatal("operation did not block")
				}
				if err := q.Close(); err != nil {
					t.Fatal(err)
				}
				err := <-result
				if err == nil || kind != "full" && err != io.EOF {
					t.Fatalf("unexpected result %v", err)
				}
				if q.Push(Packet{}) == nil {
					t.Fatal("accepted after close")
				}
				if err := q.Close(); err != nil {
					t.Fatal(err)
				}
			})
		})
	}
}

func TestUploadQueueReassembly(t *testing.T) {
	q := NewUploadQueue(3)
	defer q.Close()
	for _, p := range []Packet{{Seq: 1, Payload: []byte("cd")}, {Seq: 0, Payload: []byte("ab")}} {
		if err := q.Push(p); err != nil {
			t.Fatal(err)
		}
	}
	for _, want := range []byte("abcd") {
		var b [1]byte
		if n, err := q.Read(b[:]); err != nil || n != 1 || b[0] != want {
			t.Fatalf("%d %v %q", n, err, b)
		}
	}
}

func TestUploadQueueRace(t *testing.T) {
	for range 100 {
		q := NewUploadQueue(1)
		start := make(chan struct{})
		finished := make(chan struct{}, 3)
		r := &httpServerConn{Instance: done.New(), Reader: strings.NewReader("x")}
		go func() { <-start; q.Read(make([]byte, 1)); finished <- struct{}{} }()
		go func() {
			<-start
			if q.Push(Packet{Reader: r}) != nil {
				r.Close()
			}
			finished <- struct{}{}
		}()
		go func() { <-start; q.Close(); finished <- struct{}{} }()
		close(start)
		for range 3 {
			<-finished
		}
		if !r.Done() {
			t.Fatal("stream reader not released")
		}
	}
}
