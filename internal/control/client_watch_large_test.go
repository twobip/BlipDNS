package control

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A single SSE event larger than the old 1 MiB scanner cap used to end the
// watch stream (Scan returns ErrTooLong), dropping every event until the
// reconnect. The stream must survive a multi-megabyte line.
func TestWatchHandlesLargeEvent(t *testing.T) {
	big := strings.Repeat("x", 2<<20) // 2 MiB, past the old cap
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/watch" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		fl, _ := w.(http.Flusher)
		fmt.Fprintf(w, "data: {\"type\":\"pass\",\"msg\":%q}\n\n", big)
		fmt.Fprintf(w, "data: {\"type\":\"block\"}\n\n")
		if fl != nil {
			fl.Flush()
		}
		<-r.Context().Done()
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "tok")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var types []string
	err := c.Watch(ctx, func(e WatchEvent) {
		types = append(types, e.Type)
		if len(types) == 2 {
			cancel() // both events seen; stop the stream under test
		}
	})
	if len(types) != 2 || types[0] != "pass" || types[1] != "block" {
		t.Fatalf("events=%v err=%v; the stream died on a large event", types, err)
	}
}
