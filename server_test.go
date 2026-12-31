package hookeep

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func startServer(t *testing.T, ts *testSource) *httptest.Server {
	t.Helper()
	server := httptest.NewUnstartedServer(ts)
	server.Config.ReadTimeout = 30 * time.Second
	server.Start()
	t.Cleanup(server.Close)
	return server
}

func post(t *testing.T, url, body string) int {
	t.Helper()
	r, err := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("X-Secret", "s3cret")
	response, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, response.Body)
	return response.StatusCode
}

// stall opens a connection that promises a body, sends part of it and waits.
func stall(t *testing.T, server *httptest.Server, promise, sent int) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if _, err := fmt.Fprintf(conn, "POST / HTTP/1.1\r\nHost: test\r\nContent-Length: %d\r\n\r\n%s",
		promise, strings.Repeat("x", sent)); err != nil {
		t.Fatal(err)
	}
	return conn
}

func TestStalledClientsDoNotBlockWebhooks(t *testing.T) {
	ts := newTestSource(t, Config{MaxConcurrent: 5}, func(context.Context, Event) error { return nil })
	server := startServer(t, ts)
	for range 20 {
		stall(t, server, 1000, 10)
	}
	time.Sleep(100 * time.Millisecond)
	if code := post(t, server.URL, goodBody); code != http.StatusOK {
		t.Errorf("status = %d, want 200", code)
	}
}

func largeBody(size int) string {
	return `{"type":"paid","id":"evt_1","filler":"` + strings.Repeat("x", size) + `"}`
}

// waitFor polls until the condition holds, because the server notices some
// events a moment after they happen.
func waitFor(t *testing.T, what string, condition func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if condition() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

// Stalled large bodies use memory, so they are limited, but they must not
// affect small webhooks.
func TestStalledLargeBodies(t *testing.T) {
	ts := newTestSource(t, Config{MaxConcurrent: 2}, func(context.Context, Event) error { return nil })
	server := startServer(t, ts)
	var stalled []net.Conn
	for range 2 {
		stalled = append(stalled, stall(t, server, 2*smallBodyBytes, smallBodyBytes+1))
	}
	waitFor(t, "large bodies to fill the limit", func() bool { return len(ts.largeSlots) == 2 })

	if code := post(t, server.URL, goodBody); code != http.StatusOK {
		t.Errorf("small webhook: status = %d, want 200", code)
	}
	if code := post(t, server.URL, largeBody(smallBodyBytes)); code != http.StatusServiceUnavailable {
		t.Errorf("large webhook: status = %d, want 503", code)
	}

	for _, conn := range stalled { // The clients disconnect halfway through.
		conn.Close()
	}
	waitFor(t, "places to be given back", func() bool { return len(ts.largeSlots) == 0 })
	if code := post(t, server.URL, largeBody(smallBodyBytes)); code != http.StatusOK {
		t.Errorf("large webhook after they left: status = %d, want 200", code)
	}
	if len(ts.steps) != 8 {
		t.Errorf("a partial body was used: steps = %q", ts.steps)
	}
}

func TestLargePayloadIsComplete(t *testing.T) {
	for _, extra := range []int{-40, -39, -38, -37, 0, 1, 500_000} { // Around the 32 KiB boundary.
		body := largeBody(smallBodyBytes + extra)
		var got string
		ts := newTestSource(t, Config{}, func(_ context.Context, e Event) error { got = string(e.Payload); return nil })
		if w := send(ts, "POST", "s3cret", strings.NewReader(body)); w.Code != http.StatusOK || got != body {
			t.Errorf("%d byte body: status = %d, received %d bytes", len(body), w.Code, len(got))
		}
	}
}

func TestReadTimeoutEndsSlowRequests(t *testing.T) {
	ts := newTestSource(t, Config{}, func(context.Context, Event) error { return nil })
	server := httptest.NewUnstartedServer(ts)
	server.Config.ReadTimeout = 50 * time.Millisecond
	server.Start()
	defer server.Close()
	conn := stall(t, server, 1000, 10)
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	response, err := io.ReadAll(conn)
	if err != nil || !strings.HasPrefix(string(response), "HTTP/1.1 400 ") {
		t.Errorf("response = %q, %v, want a 400", response, err)
	}
	if len(ts.steps) != 0 {
		t.Errorf("a partial body was used: steps = %q", ts.steps)
	}
}

// A hanging handler is told when the provider gives up.
func TestHangingHandlerIsCancelled(t *testing.T) {
	started := make(chan struct{})
	ts := newTestSource(t, Config{}, func(ctx context.Context, _ Event) error {
		close(started)
		<-ctx.Done()
		return ctx.Err()
	})
	server := startServer(t, ts)
	ctx, cancel := context.WithCancel(t.Context())
	go func() { <-started; cancel() }()
	r, _ := http.NewRequestWithContext(ctx, http.MethodPost, server.URL, strings.NewReader(goodBody))
	r.Header.Set("X-Secret", "s3cret")
	if response, err := http.DefaultClient.Do(r); err == nil {
		response.Body.Close()
		t.Error("got a response, want a cancelled request")
	}
	waitFor(t, "the handler to stop", func() bool { return len(ts.slots) == 0 })
}

// R10: the standard library's shutdown waits for running handlers.
func TestShutdownWaitsForHandlers(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	ts := newTestSource(t, Config{}, func(context.Context, Event) error {
		close(started)
		<-release
		return nil
	})
	server := startServer(t, ts)
	status := make(chan int, 1)
	go func() { status <- post(t, server.URL, goodBody) }()
	<-started

	stopped := make(chan error, 1)
	go func() { stopped <- server.Config.Shutdown(context.Background()) }()
	select {
	case <-stopped:
		t.Fatal("shutdown finished while a handler was running")
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	if code := <-status; code != http.StatusOK {
		t.Errorf("status = %d, want 200", code)
	}
	if err := <-stopped; err != nil {
		t.Error(err)
	}
}

// Sends a mix of good and bad requests, then checks that no goroutines, places
// or memory are left behind.
func TestNoLeaksUnderMixedLoad(t *testing.T) {
	keeper, err := New(Config{MaxBodyBytes: 100_000, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	source, err := keeper.Source(SourceConfig{
		Name:     "load",
		Verifier: SharedSecret{Header: "X-Secret", Secrets: NewSecrets("s3cret")},
		Type:     FromJSON("type"),
		Key:      FromJSON("id"),
	})
	if err != nil {
		t.Fatal(err)
	}
	source.Handle("paid", func(context.Context, Event) error { return nil })
	source.Handle("fails", func(context.Context, Event) error { return errors.New("no") })
	source.Handle("panics", func(context.Context, Event) error { panic("no") })
	server := httptest.NewServer(source)
	defer server.Close()
	client := server.Client()

	cases := []struct {
		secret, body string
		status       int
	}{
		{"s3cret", goodBody, 200},
		{"s3cret", largeBody(50_000), 200},
		{"s3cret", `{"type":"fails","id":"1"}`, 500},
		{"s3cret", `{"type":"panics","id":"1"}`, 500},
		{"s3cret", `{`, 400},
		{"wrong", goodBody, 401},
		{"s3cret", largeBody(100_000), 413},
	}
	run := func(requests int) {
		var wg sync.WaitGroup
		for worker := range 10 {
			wg.Go(func() {
				for i := range requests / 10 {
					c := cases[(worker+i)%len(cases)]
					r, _ := http.NewRequest(http.MethodPost, server.URL, strings.NewReader(c.body))
					r.Header.Set("X-Secret", c.secret)
					response, err := client.Do(r)
					if err != nil {
						// The server may close the connection while an
						// oversized body is still being sent.
						if c.status != 413 {
							t.Error(err)
						}
						continue
					}
					_, _ = io.Copy(io.Discard, response.Body)
					response.Body.Close()
					if response.StatusCode != c.status {
						t.Errorf("status = %d, want %d", response.StatusCode, c.status)
					}
				}
			})
		}
		wg.Wait()
		client.CloseIdleConnections()
	}
	heap := func() uint64 {
		runtime.GC()
		runtime.GC()
		var stats runtime.MemStats
		runtime.ReadMemStats(&stats)
		return stats.HeapAlloc
	}

	run(500) // Lets caches and pools fill first.
	waitFor(t, "connections to close", func() bool { return runtime.NumGoroutine() < 20 })
	goroutines, before := runtime.NumGoroutine(), heap()
	run(5000)
	waitFor(t, "goroutines to finish", func() bool { return runtime.NumGoroutine() <= goroutines })
	if len(source.slots) != 0 || len(source.largeSlots) != 0 {
		t.Errorf("places still held: %d and %d", len(source.slots), len(source.largeSlots))
	}
	if after := heap(); after > before+2<<20 {
		t.Errorf("heap grew from %d to %d bytes", before, after)
	}
}

// The client declares a body that is too large, and then stalls.
func TestDeclaredSizeIsCheckedFirst(t *testing.T) {
	for _, tt := range []struct {
		method   string
		declared int
		timeout  time.Duration
		status   string
	}{
		{"POST", 1 << 30, time.Hour, "413"}, // Rejected without waiting.
		// net/http waits for small leftovers, so the timeout must end that.
		{"POST", 1000, 100 * time.Millisecond, "413"},
		{"PUT", 1000, 100 * time.Millisecond, "405"},
	} {
		ts := newTestSource(t, Config{MaxBodyBytes: 100, ReadTimeout: tt.timeout}, func(context.Context, Event) error { return nil })
		conn, err := net.Dial("tcp", startServerWithoutTimeout(t, ts).Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		fmt.Fprintf(conn, "%s / HTTP/1.1\r\nHost: test\r\nContent-Length: %d\r\n\r\n", tt.method, tt.declared)
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		response, err := io.ReadAll(conn)
		if err != nil || !strings.HasPrefix(string(response), "HTTP/1.1 "+tt.status) {
			t.Errorf("%s, %d bytes declared: response = %q, %v, want a %s", tt.method, tt.declared, response, err, tt.status)
		}
	}
}

func startServerWithoutTimeout(t *testing.T, h http.Handler) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(h)
	t.Cleanup(server.Close)
	return server
}

// hidden is a ResponseWriter from middleware that forgot the Unwrap method.
type hidden struct{ http.ResponseWriter }

func TestSlowClientsAreDisconnected(t *testing.T) {
	const short, long = 100 * time.Millisecond, time.Hour
	for name, tt := range map[string]struct {
		ours, servers time.Duration
		hide          bool
		disconnected  bool
		warnings      int
	}{
		"ours":                        {short, 0, false, true, 0},
		"server's is longer":          {short, long, false, true, 0},
		"server's is shorter":         {long, short, false, true, 0},
		"hidden, server has none":     {short, 0, true, false, 1},
		"hidden, server has a longer": {short, long, true, false, 0},
	} {
		t.Run(name, func(t *testing.T) {
			ts := newTestSource(t, Config{ReadTimeout: tt.ours, MaxConcurrent: 1}, func(context.Context, Event) error { return nil })
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tt.hide {
					w = hidden{w}
				}
				ts.ServeHTTP(w, r)
			}))
			server.Config.ReadTimeout = tt.servers
			server.Start()
			t.Cleanup(server.Close)

			conn := stall(t, server, 2*smallBodyBytes, smallBodyBytes+1)
			if tt.disconnected {
				_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
				response, err := io.ReadAll(conn)
				if err != nil || !strings.HasPrefix(string(response), "HTTP/1.1 400 ") {
					t.Errorf("response = %q, %v, want a 400", response, err)
				}
				waitFor(t, "the place to be given back", func() bool { return len(ts.largeSlots) == 0 })
				if code := post(t, server.URL, largeBody(smallBodyBytes)); code != http.StatusOK {
					t.Errorf("large webhook afterwards: status = %d, want 200", code)
				}
			} else {
				waitFor(t, "the stalled body to take a place", func() bool { return len(ts.largeSlots) == 1 })
				time.Sleep(3 * short)
				if len(ts.largeSlots) != 1 {
					t.Error("the client was disconnected, so this case no longer needs a warning")
				}
				for range 2 { // The warning isn't repeated.
					post(t, server.URL, goodBody)
				}
				conn.Close()
				waitFor(t, "the place to be given back", func() bool { return len(ts.largeSlots) == 0 })
			}
			server.Close() // Waits, so the logs can be read.
			if n := strings.Count(ts.logs.String(), "can't disconnect slow clients"); n != tt.warnings {
				t.Errorf("%d warnings, want %d", n, tt.warnings)
			}
		})
	}
}

// The limit is only for the body: a handler may take longer, and must still
// be told when the provider disconnects.
func TestReadTimeoutDoesNotAffectHandlers(t *testing.T) {
	for _, http2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("http2=%v", http2), func(t *testing.T) {
			const timeout = 100 * time.Millisecond
			var early error
			started := make(chan struct{})
			ts := newTestSource(t, Config{ReadTimeout: timeout}, func(ctx context.Context, _ Event) error {
				time.Sleep(3 * timeout)
				early = ctx.Err()
				close(started)
				<-ctx.Done()
				return ctx.Err()
			})
			server := httptest.NewUnstartedServer(ts)
			server.EnableHTTP2 = http2
			server.StartTLS()
			t.Cleanup(server.Close)

			ctx, cancel := context.WithCancel(t.Context())
			go func() { <-started; cancel() }()
			r, _ := http.NewRequestWithContext(ctx, http.MethodPost, server.URL, strings.NewReader(goodBody))
			r.Header.Set("X-Secret", "s3cret")
			if response, err := server.Client().Do(r); err == nil {
				response.Body.Close()
				t.Error("got a response, want a cancelled request")
			}
			waitFor(t, "the handler to stop", func() bool { return len(ts.slots) == 0 })
			if early != nil {
				t.Errorf("the handler was cancelled early: %v", early)
			}
		})
	}
}

func benchmarkSource(b *testing.B) *Source {
	keeper, err := New(Config{Logger: slog.New(slog.DiscardHandler), MaxBodyBytes: 2 << 20})
	if err != nil {
		b.Fatal(err)
	}
	source, err := keeper.Source(SourceConfig{
		Name:     "bench",
		Verifier: HMAC{Header: "X-Sig", Algorithm: SHA256, Encoding: Hex, Secrets: NewSecrets("s3cret")},
		Type:     FromJSON("type"),
		Key:      FromJSON("id"),
	})
	if err != nil {
		b.Fatal(err)
	}
	source.Handle("paid", func(context.Context, Event) error { return nil })
	return source
}

func signed(url, body string) *http.Request {
	mac := hmac.New(sha256.New, []byte("s3cret"))
	mac.Write([]byte(body))
	r, _ := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
	r.Header.Set("X-Sig", hex.EncodeToString(mac.Sum(nil)))
	return r
}

// BenchmarkSource measures hookeep alone, without a network.
func BenchmarkSource(b *testing.B) {
	source := benchmarkSource(b)
	for _, size := range []int{1 << 10, 20 << 10, 1 << 20} {
		b.Run(fmt.Sprintf("%dKiB", size>>10), func(b *testing.B) {
			body := largeBody(size - len(largeBody(0)))
			r := signed("/", body)
			b.SetBytes(int64(size))
			b.ReportAllocs()
			for b.Loop() {
				r.Body = io.NopCloser(strings.NewReader(body))
				w := httptest.NewRecorder()
				source.ServeHTTP(w, r)
				if w.Code != http.StatusOK {
					b.Fatal(w.Code)
				}
			}
		})
	}
}

// BenchmarkServer sends 1 KiB webhooks over local connections. The client and
// server share the CPU. "plain" is a net/http handler that only reads the body.
func BenchmarkServer(b *testing.B) {
	plain := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.Copy(io.Discard, r.Body) })
	for _, target := range []struct {
		name    string
		handler http.Handler
	}{{"plain", plain}, {"hookeep", benchmarkSource(b)}} {
		b.Run(target.name, func(b *testing.B) {
			server := httptest.NewServer(target.handler)
			defer server.Close()
			client := server.Client()
			client.Transport.(*http.Transport).MaxIdleConnsPerHost = 100
			body := largeBody(1<<10 - len(largeBody(0)))
			var mu sync.Mutex
			var times []time.Duration
			b.SetParallelism(8)
			b.RunParallel(func(pb *testing.PB) {
				var mine []time.Duration
				for pb.Next() {
					r := signed(server.URL, body)
					start := time.Now()
					response, err := client.Do(r)
					if err != nil {
						b.Error(err)
						return
					}
					_, _ = io.Copy(io.Discard, response.Body)
					response.Body.Close()
					mine = append(mine, time.Since(start))
					if response.StatusCode != http.StatusOK {
						b.Error(response.StatusCode)
						return
					}
				}
				mu.Lock()
				times = append(times, mine...)
				mu.Unlock()
			})
			slices.Sort(times)
			b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "req/s")
			b.ReportMetric(float64(times[len(times)/2].Microseconds()), "p50-µs")
			b.ReportMetric(float64(times[len(times)*99/100].Microseconds()), "p99-µs")
		})
	}
}
