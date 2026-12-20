package cmd

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/vgate-project/vgate-server/api"
	"github.com/vgate-project/vgate-server/model"
	"github.com/vgate-project/vgate-server/proxy"
)

type fakeInbound struct {
	proxy.Inbound
	drains int64
}

func (f *fakeInbound) GetAndResetTraffic() []model.UserTraffic {
	f.drains++
	return []model.UserTraffic{{Email: "a", Up: f.drains}}
}

func TestFrozenReport(t *testing.T) {
	type request struct{ id, body string }
	seen := make(chan request, 3)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		seen <- request{r.Header.Get("X-Report-ID"), string(body)}
		if len(seen) == 1 {
			w.WriteHeader(400)
		}
	}))
	defer srv.Close()
	c := api.NewClient(srv.URL, "node", "token")
	f := &fakeInbound{}
	p := pendingReport{}
	if p.flush(c, f) == nil || p.flush(c, f) != nil || p.flush(c, f) != nil {
		t.Fatal("unexpected status")
	}
	a, b, d := <-seen, <-seen, <-seen
	if a.id == "" || a != b || a.id == d.id || a.body == d.body || f.drains != 2 {
		t.Fatal(a, b, d)
	}
}
