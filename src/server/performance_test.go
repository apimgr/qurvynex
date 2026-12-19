package server

import (
	"bufio"
	"container/heap"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apimgr/shortner/src/config"
	"github.com/apimgr/shortner/src/db"
)

type performanceConnection struct {
	conn         net.Conn
	reader       *bufio.Reader
	mu           sync.Mutex
	lastHealthAt time.Time
	probeIndex   int
}

type scheduledPerformanceProbe struct {
	connection *performanceConnection
	dueAt      time.Time
}

type performanceProbeHeap []scheduledPerformanceProbe

func (probes performanceProbeHeap) Len() int { return len(probes) }
func (probes performanceProbeHeap) Less(i, j int) bool {
	return probes[i].dueAt.Before(probes[j].dueAt)
}
func (probes performanceProbeHeap) Swap(i, j int) { probes[i], probes[j] = probes[j], probes[i] }

func (probes *performanceProbeHeap) Push(value any) {
	*probes = append(*probes, value.(scheduledPerformanceProbe))
}

func (probes *performanceProbeHeap) Pop() any {
	old := *probes
	last := len(old) - 1
	value := old[last]
	old[last] = scheduledPerformanceProbe{}
	*probes = old[:last]
	return value
}

func performanceProbeDueAt(now, lastHealthAt time.Time, index, count, shardIndex, shardCount int, interval time.Duration) time.Time {
	if count < 1 {
		count = 1
	}
	if shardCount < 1 {
		shardCount = 1
	}
	phaseIndex := (index*shardCount + shardIndex) % count
	phase := time.Duration(phaseIndex) * interval / time.Duration(count)
	available := interval - now.Sub(lastHealthAt) - time.Second
	if available <= 0 {
		return now
	}
	if phase > available {
		phase = available
	}
	return now.Add(phase)
}

func runPerformanceProbeScheduler(ctx context.Context, connections []*performanceConnection, additions <-chan *performanceConnection, targetCount int, address string, workers, shardIndex, shardCount int, interval time.Duration) <-chan error {
	result := make(chan error, 1)
	go func() {
		defer close(result)
		if workers < 1 || targetCount < 1 || interval <= 0 {
			result <- errors.New("performance probe scheduler requires positive workers, target, and interval")
			return
		}
		probes := make(performanceProbeHeap, 0, len(connections)+workers)
		added := 0
		addConnection := func(connection *performanceConnection) error {
			if connection == nil {
				return fmt.Errorf("performance probe connection %d is nil", added)
			}
			connection.probeIndex = added
			connection.mu.Lock()
			lastHealthAt := connection.lastHealthAt
			connection.mu.Unlock()
			now := time.Now()
			dueAt := performanceProbeDueAt(now, lastHealthAt, added, targetCount, shardIndex, shardCount, interval)
			heap.Push(&probes, scheduledPerformanceProbe{connection: connection, dueAt: dueAt})
			added++
			return nil
		}
		for _, connection := range connections {
			if err := addConnection(connection); err != nil {
				result <- err
				return
			}
		}
		jobs := make(chan scheduledPerformanceProbe, workers)
		type probeResult struct {
			connection *performanceConnection
			lastHealth time.Time
			dueAt      time.Time
			startedAt  time.Time
			err        error
		}
		completed := make(chan probeResult, workers)
		var pool sync.WaitGroup
		pool.Add(workers)
		for range workers {
			go func() {
				defer pool.Done()
				for probe := range jobs {
					connection := probe.connection
					startedAt := time.Now()
					connection.mu.Lock()
					err := connection.conn.SetDeadline(time.Now().Add(10 * time.Second))
					if err == nil {
						err = exchangePerformanceRequest(connection, address)
					}
					if resetErr := connection.conn.SetDeadline(time.Time{}); err == nil {
						err = resetErr
					}
					lastHealth := connection.lastHealthAt
					if err != nil {
						err = fmt.Errorf("connection %d last healthy %s ago local=%s remote=%s: %w", connection.probeIndex, time.Since(lastHealth).Round(time.Millisecond), connection.conn.LocalAddr(), connection.conn.RemoteAddr(), err)
					}
					connection.mu.Unlock()
					completed <- probeResult{connection: connection, lastHealth: lastHealth, dueAt: probe.dueAt, startedAt: startedAt, err: err}
				}
			}()
		}
		defer func() {
			close(jobs)
			pool.Wait()
		}()
		inflight := 0
		for len(probes) > 0 || inflight > 0 || additions != nil {
			if err := ctx.Err(); err != nil {
				return
			}
			for inflight < workers && len(probes) > 0 && !probes[0].dueAt.After(time.Now()) {
				probe := heap.Pop(&probes).(scheduledPerformanceProbe)
				select {
				case jobs <- probe:
					inflight++
				case <-ctx.Done():
					return
				}
			}
			var timer *time.Timer
			var timerC <-chan time.Time
			if inflight < workers && len(probes) > 0 {
				delay := time.Until(probes[0].dueAt)
				if delay < 0 {
					delay = 0
				}
				timer = time.NewTimer(delay)
				timerC = timer.C
			}
			select {
			case connection, ok := <-additions:
				if !ok {
					additions = nil
					continue
				}
				if err := addConnection(connection); err != nil {
					result <- err
					return
				}
			case completedProbe := <-completed:
				inflight--
				if completedProbe.err != nil {
					result <- fmt.Errorf("%w; probe_started_late_by=%s inflight=%d queued=%d registered=%d", completedProbe.err, completedProbe.startedAt.Sub(completedProbe.dueAt).Round(time.Millisecond), inflight, len(probes), added)
					return
				}
				heap.Push(&probes, scheduledPerformanceProbe{connection: completedProbe.connection, dueAt: completedProbe.lastHealth.Add(interval)})
			case <-timerC:
			case <-ctx.Done():
				if timer != nil {
					timer.Stop()
				}
				return
			}
			if timer != nil {
				timer.Stop()
			}
		}
	}()
	return result
}

func TestPerformanceProbeDueAtStaggersWithoutExceedingTheInterval(t *testing.T) {
	now := time.Now()
	lastHealthAt := now.Add(-time.Minute)
	interval := 14*time.Minute + 59*time.Second
	first := performanceProbeDueAt(now, lastHealthAt, 0, 100, 0, 1, interval)
	last := performanceProbeDueAt(now, lastHealthAt, 99, 100, 0, 1, interval)
	if !last.After(first) {
		t.Fatalf("probe schedule did not stagger connections: first=%s last=%s", first, last)
	}
	if last.Sub(lastHealthAt) >= interval {
		t.Fatalf("last staggered probe is %s after its previous health request, want less than %s", last.Sub(lastHealthAt), interval)
	}
	overdue := performanceProbeDueAt(now, now.Add(-interval), 99, 100, 0, 1, interval)
	if !overdue.Equal(now) {
		t.Fatalf("overdue connection probe scheduled at %s, want immediate at %s", overdue, now)
	}
	shardZero := performanceProbeDueAt(now, lastHealthAt, 0, 500000, 0, 3, interval)
	shardOne := performanceProbeDueAt(now, lastHealthAt, 0, 500000, 1, 3, interval)
	shardTwo := performanceProbeDueAt(now, lastHealthAt, 0, 500000, 2, 3, interval)
	secondShardZero := performanceProbeDueAt(now, lastHealthAt, 1, 500000, 0, 3, interval)
	if !shardZero.Before(shardOne) || !shardOne.Before(shardTwo) || !shardTwo.Before(secondShardZero) {
		t.Fatalf("generator shard probes are not globally interleaved: %s, %s, %s, %s", shardZero, shardOne, shardTwo, secondShardZero)
	}
}

func TestPerformanceProbeSchedulerAddsConnectionsDuringRamp(t *testing.T) {
	client, server := net.Pipe()
	defer func() {
		if err := client.Close(); err != nil {
			t.Errorf("close test client connection: %v", err)
		}
	}()
	defer func() {
		if err := server.Close(); err != nil {
			t.Errorf("close test server connection: %v", err)
		}
	}()
	var requests atomic.Int32
	requestSeen := make(chan struct{}, 3)
	go func() {
		reader := bufio.NewReader(server)
		for {
			request, err := http.ReadRequest(reader)
			if err != nil {
				return
			}
			_ = request.Body.Close()
			if _, err := io.WriteString(server, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok"); err != nil {
				return
			}
			requests.Add(1)
			requestSeen <- struct{}{}
		}
	}()
	connection := &performanceConnection{conn: client, reader: bufio.NewReader(client)}
	if err := exchangePerformanceRequest(connection, "performance.test"); err != nil {
		t.Fatalf("send initial health request: %v", err)
	}
	<-requestSeen
	additions := make(chan *performanceConnection, 1)
	ctx, cancel := context.WithCancel(context.Background())
	done := runPerformanceProbeScheduler(ctx, nil, additions, 1, "performance.test", 1, 0, 1, 2*time.Second)
	additions <- connection
	close(additions)
	defer func() {
		cancel()
		for range done {
		}
	}()
	select {
	case <-requestSeen:
	case <-time.After(3 * time.Second):
		t.Fatal("scheduler did not probe a connection added during ramp")
	}
	cancel()
	for probeErr := range done {
		if probeErr != nil {
			t.Fatalf("scheduler returned an error after cancellation: %v", probeErr)
		}
	}
	if got := requests.Load(); got < 2 {
		t.Fatalf("scheduler sent %d requests, want the initial request and a ramp-time probe", got)
	}
}

type performanceSample struct {
	open       int64
	goroutines int
	runtimeSys uint64
	rssBytes   uint64
	openFDs    int
}

type performanceSchedulerReporter struct{}

func (performanceSchedulerReporter) Healthy() bool { return true }

func TestPerformanceConnectionServerProcess(t *testing.T) {
	standalone := os.Getenv("SHORTNER_PERF_SERVER_STANDALONE") == "1"
	if os.Getenv("SHORTNER_PERF_SERVER_CHILD") != "1" && !standalone {
		return
	}

	dataDir := t.TempDir()
	cfg := config.Default(filepath.Join(dataDir, "performance.sqlite"))
	cfg.Server.Listen = "127.0.0.1"
	cfg.Server.Port = "8090"
	cfg.Server.Limits.IdleTimeout = os.Getenv("SHORTNER_PERF_IDLE_TIMEOUT")
	allowlistCIDR := "127.0.0.0/8"
	listenAddress := "127.0.0.1:0"
	if standalone {
		allowlistCIDR = os.Getenv("SHORTNER_PERF_ALLOWLIST_CIDR")
		if allowlistCIDR == "" {
			allowlistCIDR = "172.16.0.0/12"
		}
		cfg.Server.Listen = "0.0.0.0"
		listenAddress = ":8090"
	}
	cfg.Server.Security.Allowlist = []config.AllowlistEntry{{CIDR: allowlistCIDR, Description: "isolated performance generator"}}
	if cfg.Server.Limits.IdleTimeout == "" {
		cfg.Server.Limits.IdleTimeout = "26h"
	}

	store, err := db.Open(filepath.Join(dataDir, "performance.sqlite"), db.DefaultPool(), nil)
	if err != nil {
		t.Fatalf("open performance database: %v", err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close performance database: %v", err)
		}
	}()
	app := New(Options{
		Config: cfg, DataDir: dataDir, ConfigDir: t.TempDir(),
		DB: store, Store: store, CacheHealth: func(context.Context) string { return "ok" },
		Scheduler: performanceSchedulerReporter{},
	})
	expectedIdleTimeout, err := config.ParseDuration(cfg.Server.Limits.IdleTimeout, 120*time.Second)
	if err != nil {
		t.Fatalf("parse performance server idle timeout: %v", err)
	}
	if app.httpServer == nil {
		t.Fatal("performance server did not create its HTTP server")
	}
	if app.httpServer.IdleTimeout != expectedIdleTimeout {
		t.Fatalf("performance server idle timeout = %s, want %s", app.httpServer.IdleTimeout, expectedIdleTimeout)
	}
	if app.runtimeDeps != nil && app.runtimeDeps.rateLimiter != nil {
		app.runtimeDeps.rateLimiter.store = nil
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if err := app.runtimeDeps.rateLimiter.stopPersistence(ctx); err != nil {
			cancel()
			t.Fatalf("stop rate-limit persistence for the capacity fixture: %v", err)
		}
		cancel()
	}
	if app.reportLimiter != nil {
		app.reportLimiter.store = nil
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if err := app.reportLimiter.stopPersistence(ctx); err != nil {
			cancel()
			t.Fatalf("stop report rate-limit persistence for the capacity fixture: %v", err)
		}
		cancel()
	}
	listener, err := net.Listen("tcp4", listenAddress)
	if err != nil {
		t.Fatalf("listen for the performance server: %v", err)
	}
	var openConnections atomic.Int64
	app.httpServer.ConnState = func(_ net.Conn, state http.ConnState) {
		switch state {
		case http.StateNew:
			openConnections.Add(1)
		case http.StateClosed, http.StateHijacked:
			openConnections.Add(-1)
		}
	}
	serveDone := make(chan error, 1)
	go func() { serveDone <- app.httpServer.Serve(listener) }()
	fmt.Printf("READY\t%s\t%d\tread=%s,write=%s,idle=%s\n", listener.Addr().String(), app.activeRequests.limit.Load(), app.httpServer.ReadTimeout, app.httpServer.WriteTimeout, app.httpServer.IdleTimeout)

	if standalone {
		runStandalonePerformanceServer(t, openConnections.Load)
	} else {
		commands := make(chan string)
		go func() {
			scanner := bufio.NewScanner(os.Stdin)
			for scanner.Scan() {
				commands <- scanner.Text()
			}
			close(commands)
		}()
		for command := range commands {
			if command == "STOP" {
				break
			}
			if command == "SAMPLE" {
				emitPerformanceSample(openConnections.Load())
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := app.httpServer.Shutdown(ctx); err != nil {
		t.Fatalf("shut down performance server: %v", err)
	}
	if err := <-serveDone; err != nil && err != http.ErrServerClosed {
		t.Fatalf("serve performance server: %v", err)
	}
}

func runStandalonePerformanceServer(t *testing.T, open func() int64) {
	t.Helper()
	target, err := strconv.ParseInt(os.Getenv("SHORTNER_PERF_TARGET_CONNECTIONS"), 10, 64)
	if err != nil || target < 1 {
		t.Fatalf("invalid performance target connection count %q", os.Getenv("SHORTNER_PERF_TARGET_CONNECTIONS"))
	}
	hold, err := time.ParseDuration(os.Getenv("SHORTNER_PERF_SERVER_HOLD"))
	if err != nil || hold <= 0 {
		t.Fatalf("invalid performance server hold %q", os.Getenv("SHORTNER_PERF_SERVER_HOLD"))
	}
	reportDir := os.Getenv("SHORTNER_PERF_REPORT_DIR")
	if reportDir == "" {
		t.Fatal("SHORTNER_PERF_REPORT_DIR is required for the standalone server")
	}
	shards, err := strconv.Atoi(os.Getenv("SHORTNER_PERF_SHARDS"))
	if err != nil || shards < 1 {
		t.Fatalf("invalid performance generator shard count %q", os.Getenv("SHORTNER_PERF_SHARDS"))
	}
	if err := os.MkdirAll(reportDir, 0o700); err != nil {
		t.Fatalf("create performance report directory: %v", err)
	}
	threshold := target * 999 / 1000
	startedName, completeName, readyName := "capacity-started", "capacity-complete", "capacity-ready"
	if os.Getenv("SHORTNER_PERF_MODE") == "soak" {
		startedName, completeName, readyName = "soak-started", "soak-complete", "soak-ready"
	}
	startedAt := time.Time{}
	warmupEnd := time.Time{}
	var baseline performanceSample
	baselineSet := false
	var history []performanceSample
	ticker := time.NewTicker(time.Second)
	sampleTicker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	defer sampleTicker.Stop()
	for {
		select {
		case <-sampleTicker.C:
			sample := readPerformanceSample(open())
			fmt.Printf("SERVER_SAMPLE\topen=%d\tconnections_target=%d\trss_bytes=%d\topen_fds=%d\tgoroutines=%d\n", sample.open, target, sample.rssBytes, sample.openFDs, sample.goroutines)
			if startedAt.IsZero() {
				continue
			}
			if sample.open < threshold {
				t.Fatalf("connection criterion failed: server has %d open connections, requires at least %d", sample.open, threshold)
			}
			if time.Now().Before(warmupEnd) {
				continue
			}
			if !baselineSet {
				baseline, baselineSet = sample, true
				writePerformanceMarker(t, reportDir, "resource-baseline", time.Now())
				continue
			}
			if err := checkPerformanceResourceStability(baseline, sample, history); err != nil {
				t.Fatalf("server %v", err)
			}
			history = append(history, sample)
		case <-ticker.C:
			if startedAt.IsZero() && open() >= target && performanceShardsReady(reportDir, readyName, shards) {
				startedAt = time.Now()
				warmupEnd = startedAt.Add(hold / 10)
				writePerformanceMarker(t, reportDir, startedName, startedAt)
				fmt.Printf("SERVER_HOLD_STARTED\ttarget=%d\topen=%d\thold=%s\n", target, open(), hold)
			}
			if !startedAt.IsZero() && time.Since(startedAt) >= hold {
				if open() < threshold {
					t.Fatalf("connection criterion failed at hold completion: server has %d open connections, requires at least %d", open(), threshold)
				}
				writePerformanceMarker(t, reportDir, completeName, time.Now())
				fmt.Printf("SERVER_HOLD_COMPLETE\ttarget=%d\topen=%d\tduration=%s\n", target, open(), hold)
				time.Sleep(time.Minute)
				return
			}
		}
	}
}

func writePerformanceMarker(t *testing.T, directory, name string, value time.Time) {
	t.Helper()
	path := filepath.Join(directory, name)
	if err := os.WriteFile(path, []byte(value.UTC().Format(time.RFC3339Nano)+"\n"), 0o600); err != nil {
		t.Fatalf("write performance marker %s: %v", name, err)
	}
}

func writePerformanceShardReadyMarker(t *testing.T, name string) {
	t.Helper()
	if os.Getenv("SHORTNER_PERF_SERVER_ADDRESS") == "" {
		return
	}
	shardIndex, err := strconv.Atoi(os.Getenv("SHORTNER_PERF_SHARD_INDEX"))
	if err != nil || shardIndex < 0 {
		t.Fatalf("invalid performance shard index %q", os.Getenv("SHORTNER_PERF_SHARD_INDEX"))
	}
	reportDir := os.Getenv("SHORTNER_PERF_REPORT_DIR")
	if reportDir == "" {
		t.Fatal("SHORTNER_PERF_REPORT_DIR is required for shard readiness")
	}
	writePerformanceMarker(t, reportDir, fmt.Sprintf("%s-%d", name, shardIndex), time.Now())
}

func performanceShardsReady(directory, name string, shards int) bool {
	if shards < 1 {
		return false
	}
	for shardIndex := range shards {
		if _, err := os.Stat(filepath.Join(directory, fmt.Sprintf("%s-%d", name, shardIndex))); err != nil {
			return false
		}
	}
	return true
}

func waitForPerformanceShards(t *testing.T, name string, shards int, maximumWait time.Duration) {
	t.Helper()
	directory := os.Getenv("SHORTNER_PERF_REPORT_DIR")
	if directory == "" {
		t.Fatal("SHORTNER_PERF_REPORT_DIR is required to coordinate generator shards")
	}
	deadline := time.Now().Add(maximumWait)
	for time.Now().Before(deadline) {
		if performanceShardsReady(directory, name, shards) {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for all %d performance shards at %s", shards, name)
}

func TestPerformanceShardsReadyRequiresEveryShard(t *testing.T) {
	directory := t.TempDir()
	if performanceShardsReady(directory, "capacity-ready", 2) {
		t.Fatal("readiness passed before any generator shard was ready")
	}
	writePerformanceMarker(t, directory, "capacity-ready-0", time.Now())
	if performanceShardsReady(directory, "capacity-ready", 2) {
		t.Fatal("readiness passed before every generator shard was ready")
	}
	writePerformanceMarker(t, directory, "capacity-ready-1", time.Now())
	if !performanceShardsReady(directory, "capacity-ready", 2) {
		t.Fatal("readiness failed after every generator shard was ready")
	}
}

func performanceLoadPlan(localCount int) (int, int, error) {
	target := localCount
	shards := 1
	if value := os.Getenv("SHORTNER_PERF_TARGET_CONNECTIONS"); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed <= 0 {
			return 0, 0, fmt.Errorf("invalid SHORTNER_PERF_TARGET_CONNECTIONS %q", value)
		}
		target = parsed
	}
	if value := os.Getenv("SHORTNER_PERF_SHARDS"); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed <= 0 {
			return 0, 0, fmt.Errorf("invalid SHORTNER_PERF_SHARDS %q", value)
		}
		shards = parsed
	}
	minimumShard := target / shards
	if localCount != minimumShard && (target%shards == 0 || localCount != minimumShard+1) {
		return 0, 0, fmt.Errorf("local shard size %d across %d shards does not cover target %d", localCount, shards, target)
	}
	return target, shards, nil
}

func performanceWorkerCount(activeRequests, shards, divisor int) (int, error) {
	if activeRequests < 1 || shards < 1 || divisor < 1 {
		return 0, fmt.Errorf("active request limit, shard count, and divisor must be positive")
	}
	budget := activeRequests / divisor
	if budget < shards {
		return 0, fmt.Errorf("%d generator shards exceed the shared request-worker budget of %d", shards, budget)
	}
	return min(2048, budget/shards), nil
}

func performanceCapacityWorkerCounts(activeRequests, shards int) (health, dial, latency int, err error) {
	if activeRequests < 1 || shards < 1 {
		return 0, 0, 0, fmt.Errorf("active request limit and shard count must be positive")
	}
	dial, err = performanceWorkerCount(activeRequests, shards, 16)
	if err != nil {
		return 0, 0, 0, err
	}
	latency, err = performanceWorkerCount(activeRequests, shards, 64)
	if err != nil {
		return 0, 0, 0, err
	}
	health = min(2048, activeRequests/shards-dial-latency)
	if health < 1 {
		return 0, 0, 0, fmt.Errorf("no active request capacity remains for health probes across %d shards", shards)
	}
	return health, dial, latency, nil
}

func TestPerformanceCapacityWorkerCountsShareActiveRequestLimit(t *testing.T) {
	health, dial, latency, err := performanceCapacityWorkerCounts(1024, 3)
	if err != nil {
		t.Fatalf("performanceCapacityWorkerCounts() error = %v", err)
	}
	if health != 315 || dial != 21 || latency != 5 {
		t.Fatalf("performanceCapacityWorkerCounts() = (%d, %d, %d), want (315, 21, 5)", health, dial, latency)
	}
	if total := (health + dial + latency) * 3; total > 1024 {
		t.Fatalf("capacity workers across 3 shards = %d, exceeds active request limit 1024", total)
	}
}

func TestPerformanceWorkerCountSharesRequestBudget(t *testing.T) {
	tests := []struct {
		name          string
		activeRequest int
		shards        int
		divisor       int
		want          int
		wantErr       bool
	}{
		{name: "one shard preserves the current budget", activeRequest: 1024, shards: 1, divisor: 2, want: 512},
		{name: "capacity dial workers divide across shards", activeRequest: 1024, shards: 3, divisor: 16, want: 21},
		{name: "capacity latency samples use a bounded request budget", activeRequest: 1024, shards: 3, divisor: 64, want: 5},
		{name: "rejects shards exceeding the budget", activeRequest: 32, shards: 18, divisor: 2, wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := performanceWorkerCount(test.activeRequest, test.shards, test.divisor)
			if (err != nil) != test.wantErr {
				t.Fatalf("performanceWorkerCount() error = %v, wantErr %t", err, test.wantErr)
			}
			if err != nil {
				return
			}
			if got != test.want {
				t.Fatalf("performanceWorkerCount() = %d, want %d", got, test.want)
			}
			if got*test.shards > test.activeRequest/test.divisor {
				t.Fatalf("workers across %d shards = %d, exceeds budget %d", test.shards, got*test.shards, test.activeRequest/test.divisor)
			}
		})
	}
}

func performanceLatencySampleCount(connections, shards int) int {
	const maximumGlobalSamples = 1000
	if connections < 1 {
		return 0
	}
	if shards < 1 {
		shards = 1
	}
	return min(connections, max(1, maximumGlobalSamples/shards))
}

func TestPerformanceLatencySampleCountBoundsGlobalSamples(t *testing.T) {
	tests := []struct {
		name        string
		connections int
		shards      int
		want        int
	}{
		{name: "capacity shard sample", connections: 27778, shards: 18, want: 55},
		{name: "single shard sample cap", connections: 10000, shards: 1, want: 1000},
		{name: "small shard uses all connections", connections: 100, shards: 3, want: 100},
		{name: "empty shard", connections: 0, shards: 18, want: 0},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := performanceLatencySampleCount(test.connections, test.shards); got != test.want {
				t.Fatalf("performanceLatencySampleCount() = %d, want %d", got, test.want)
			}
		})
	}
}

func TestPerformanceP99UsesTheFullSamplePopulation(t *testing.T) {
	samples := make([]time.Duration, 100)
	for index := range samples {
		samples[index] = time.Millisecond
	}
	samples[0] = 100 * time.Millisecond
	if got := performanceP99(samples); got != time.Millisecond {
		t.Fatalf("performanceP99() = %s, want 1ms with one outlier among 100 samples", got)
	}
}

func TestPerformanceTwentyFourHourSoak(t *testing.T) {
	if os.Getenv("SHORTNER_PERF_SERVER_CHILD") == "1" {
		return
	}
	connectionCount, err := strconv.Atoi(os.Getenv("SHORTNER_PERF_CONNECTIONS"))
	if err != nil || connectionCount <= 0 {
		t.Skip("set SHORTNER_PERF_CONNECTIONS to run the isolated 24-hour soak")
	}
	if connectionCount < 500000 && os.Getenv("SHORTNER_PERF_ALLOW_SMALL") != "1" {
		if os.Getenv("SHORTNER_PERF_TARGET_CONNECTIONS") == "" {
			t.Fatalf("SHORTNER_PERF_CONNECTIONS=%d is below the required 500000", connectionCount)
		}
	}
	targetCount, shardCount, planErr := performanceLoadPlan(connectionCount)
	if planErr != nil {
		t.Fatal(planErr)
	}
	if targetCount < 500000 && os.Getenv("SHORTNER_PERF_ALLOW_SMALL") != "1" {
		t.Fatalf("soak target %d is below the required 500000", targetCount)
	}
	hold := 24 * time.Hour
	if value := os.Getenv("SHORTNER_PERF_SOAK_HOLD"); value != "" {
		hold, err = time.ParseDuration(value)
		if err != nil || hold != 24*time.Hour {
			t.Fatal("SHORTNER_PERF_SOAK_HOLD must be 24h for acceptance")
		}
	}
	idleTimeout := 26 * time.Hour
	if value := os.Getenv("SHORTNER_PERF_IDLE_TIMEOUT"); value != "" {
		idleTimeout, err = time.ParseDuration(value)
		if err != nil || idleTimeout <= hold {
			t.Fatalf("SHORTNER_PERF_IDLE_TIMEOUT must exceed the hold duration")
		}
	}

	command, lines, stdin := startPerformanceServer(t, idleTimeout)
	connections := make([]*performanceConnection, connectionCount)
	workers, err := performanceWorkerCount(lines.activeRequests, shardCount, 2)
	if err != nil {
		t.Fatalf("set shared soak health-request budget: %v", err)
	}
	shardIndex, _ := strconv.Atoi(os.Getenv("SHORTNER_PERF_SHARD_INDEX"))
	probeCtx, stopProbes := context.WithCancel(context.Background())
	probeAdditions := make(chan *performanceConnection, workers*2)
	probeDone := runPerformanceProbeScheduler(probeCtx, nil, probeAdditions, targetCount, lines.address, workers, shardIndex, shardCount, 30*time.Second)
	var opened atomic.Int64
	var firstError atomic.Pointer[error]
	probeFailed := make(chan struct{})
	var probeFailureOnce sync.Once
	signalProbeFailure := func(err error) {
		firstError.CompareAndSwap(nil, &err)
		probeFailureOnce.Do(func() { close(probeFailed) })
		stopProbes()
	}
	probeMonitorDone := make(chan struct{})
	go func() {
		defer close(probeMonitorDone)
		for probeErr := range probeDone {
			if probeErr != nil {
				signalProbeFailure(probeErr)
			}
		}
	}()
	t.Cleanup(func() {
		stopProbes()
		for _, connection := range connections {
			if connection != nil {
				_ = connection.conn.Close()
			}
		}
		<-probeMonitorDone
		if stdin != nil {
			_, _ = io.WriteString(stdin, "STOP\n")
			_ = stdin.Close()
		}
		if command != nil {
			if err := command.Wait(); err != nil {
				t.Errorf("performance server process exited with an error: %v", err)
			}
		}
	})
	dialWorkers := runtime.GOMAXPROCS(0)
	jobs := make(chan int)
	var dialers sync.WaitGroup
	dialers.Add(dialWorkers)
	for range dialWorkers {
		go func() {
			defer dialers.Done()
			for index := range jobs {
				conn, err := dialPerformanceConnection(lines.address)
				if err == nil {
					perfConn := performanceConnection{conn: conn, reader: bufio.NewReaderSize(conn, 1024)}
					err = conn.SetDeadline(time.Now().Add(30 * time.Second))
					if err == nil {
						err = exchangePerformanceRequest(&perfConn, lines.address)
					}
					if resetErr := conn.SetDeadline(time.Time{}); err == nil {
						err = resetErr
					}
					if err == nil {
						connections[index] = &perfConn
						opened.Add(1)
						select {
						case probeAdditions <- &perfConn:
						case <-probeFailed:
							return
						}
						continue
					}
					_ = conn.Close()
				}
				signalProbeFailure(err)
				return
			}
		}()
	}
sendSoakJobs:
	for index := range connectionCount {
		if firstError.Load() != nil {
			break
		}
		select {
		case jobs <- index:
		case <-probeFailed:
			break sendSoakJobs
		}
	}
	close(jobs)
	dialers.Wait()
	close(probeAdditions)
	if failure := firstError.Load(); failure != nil {
		t.Fatalf("opened %d of %d idle connections: %v", opened.Load(), connectionCount, *failure)
	}

	initial := requestPerformanceSample(t, stdin, lines.samples, opened.Load())
	if initial.open != int64(connectionCount) {
		t.Fatalf("server reports %d open connections, want %d", initial.open, connectionCount)
	}
	t.Logf("generator shard opened %d of %d target connections; shards=%d goroutines=%d rss=%d bytes open_fds=%d; timeouts=%s", opened.Load(), targetCount, shardCount, initial.goroutines, initial.rssBytes, initial.openFDs, lines.timeouts)
	remoteServer := os.Getenv("SHORTNER_PERF_SERVER_ADDRESS") != ""
	openBaseline := requestPerformanceSample(t, stdin, lines.samples, opened.Load())
	if openBaseline.open != int64(connectionCount) {
		t.Fatalf("server reports %d open connections after warm-up, want %d", openBaseline.open, connectionCount)
	}
	holdStarted := time.Now()
	if remoteServer {
		writePerformanceShardReadyMarker(t, "soak-ready")
		holdStarted = waitForPerformanceMarker(t, "soak-started", 2*time.Hour)
	}
	t.Logf("steady-load start: open=%d generator_goroutines=%d generator_rss=%d bytes generator_open_fds=%d generator_runtime_sys=%d bytes", openBaseline.open, openBaseline.goroutines, openBaseline.rssBytes, openBaseline.openFDs, openBaseline.runtimeSys)
	warmupEnd := holdStarted.Add(hold / 10)
	var resourceBaseline performanceSample
	resourceBaselineSet := false
	var resourceHistory []performanceSample
	var lastRequestRate float64
	const soakProbeInterval = 30 * time.Second
	deadlineDuration := hold
	if remoteServer {
		deadlineDuration += 2 * time.Minute
	}
	deadline := time.NewTimer(deadlineDuration)
	defer deadline.Stop()
	sampleTicker := time.NewTicker(soakProbeInterval)
	defer sampleTicker.Stop()
	for {
		select {
		case <-probeFailed:
			if failure := firstError.Load(); failure != nil {
				t.Fatalf("staggered soak health probe failed: %v", *failure)
			}
		case <-sampleTicker.C:
			lastRequestRate = float64(connectionCount) / soakProbeInterval.Seconds()
			sample := requestPerformanceSample(t, stdin, lines.samples, opened.Load())
			t.Logf("soak sample: open=%d request_rate=%.2f/s generator_goroutines=%d generator_rss=%d bytes generator_open_fds=%d generator_runtime_sys=%d bytes", sample.open, lastRequestRate, sample.goroutines, sample.rssBytes, sample.openFDs, sample.runtimeSys)
			if sample.open != openBaseline.open {
				t.Fatalf("open connections changed from %d to %d during soak", openBaseline.open, sample.open)
			}
			if time.Now().Before(warmupEnd) {
				continue
			}
			if remoteServer {
				if performanceMarkerExists("soak-complete") {
					final := requestPerformanceSample(t, stdin, lines.samples, opened.Load())
					if final.open != int64(connectionCount) {
						t.Fatalf("final shard open connections = %d, want %d", final.open, connectionCount)
					}
					t.Logf("soak shard complete: duration=%s open=%d request_rate=%.2f/s", hold, final.open, lastRequestRate)
					return
				}
				continue
			}
			if !resourceBaselineSet {
				resourceBaseline = sample
				resourceBaselineSet = true
				resourceHistory = append(resourceHistory, sample)
				t.Logf("soak resource baseline after warm-up: rss=%d bytes open_fds=%d goroutines=%d", sample.rssBytes, sample.openFDs, sample.goroutines)
				continue
			}
			if err := checkPerformanceResourceStability(resourceBaseline, sample, resourceHistory); err != nil {
				t.Fatal(err)
			}
			resourceHistory = append(resourceHistory, sample)
		case <-deadline.C:
			if remoteServer {
				t.Fatal("timed out waiting for the standalone server's soak completion marker")
			}
			final := requestPerformanceSample(t, stdin, lines.samples, opened.Load())
			if final.open != int64(connectionCount) {
				t.Fatalf("final open connections = %d, want %d", final.open, connectionCount)
			}
			t.Logf("soak complete: duration=%s open=%d request_rate=%.2f/s goroutines=%d rss=%d bytes open_fds=%d runtime_sys=%d bytes", hold, final.open, lastRequestRate, final.goroutines, final.rssBytes, final.openFDs, final.runtimeSys)
			return
		}
	}
}

func TestPerformanceConnectionCapacity(t *testing.T) {
	if os.Getenv("SHORTNER_PERF_SERVER_CHILD") == "1" {
		return
	}
	connectionCount, err := strconv.Atoi(os.Getenv("SHORTNER_PERF_CONNECTIONS"))
	if os.Getenv("SHORTNER_PERF_CONNECTIONS") == "" {
		t.Skip("capacity acceptance requires SHORTNER_PERF_CONNECTIONS=500000 or greater")
	}
	if err != nil || connectionCount <= 0 {
		t.Fatalf("capacity acceptance requires a positive shard size; got %q", os.Getenv("SHORTNER_PERF_CONNECTIONS"))
	}
	targetCount, shardCount, planErr := performanceLoadPlan(connectionCount)
	if planErr != nil || targetCount != 500000 {
		t.Fatalf("capacity acceptance requires a 500000-connection target: target=%d shards=%d error=%v", targetCount, shardCount, planErr)
	}
	hold, err := time.ParseDuration(os.Getenv("SHORTNER_PERF_CAPACITY_HOLD"))
	if err != nil || hold != 30*time.Minute {
		t.Fatal("SHORTNER_PERF_CAPACITY_HOLD must be 30m for capacity acceptance")
	}
	idleTimeout, err := time.ParseDuration(os.Getenv("SHORTNER_PERF_IDLE_TIMEOUT"))
	if err != nil || idleTimeout <= 0 {
		t.Fatal("SHORTNER_PERF_IDLE_TIMEOUT must be a positive duration")
	}
	interval := idleTimeout/2 - time.Second
	if interval <= 0 {
		t.Fatal("configured idle timeout must exceed two seconds")
	}
	remoteServer := os.Getenv("SHORTNER_PERF_SERVER_ADDRESS") != ""
	shardIndex, shardErr := strconv.Atoi(os.Getenv("SHORTNER_PERF_SHARD_INDEX"))
	if shardErr != nil || shardIndex < 0 {
		t.Fatalf("invalid performance shard index %q", os.Getenv("SHORTNER_PERF_SHARD_INDEX"))
	}
	command, lines, stdin := startPerformanceServer(t, idleTimeout)
	workers, dialWorkers, latencyWorkers, workerErr := performanceCapacityWorkerCounts(lines.activeRequests, shardCount)
	if workerErr != nil {
		t.Fatalf("allocate shared capacity request budget: %v", workerErr)
	}
	t.Logf("capacity generator shard setup: connections=%d target=%d shards=%d health_workers=%d dial_workers=%d latency_workers=%d active_request_cap=%d", connectionCount, targetCount, shardCount, workers, dialWorkers, latencyWorkers, lines.activeRequests)
	connections := make([]*performanceConnection, 0, connectionCount)
	var connectionsMu sync.RWMutex
	var opened atomic.Int64
	stopCtx, cancel := context.WithCancel(context.Background())
	monitorErr := make(chan error, 1)
	fullCapacity := make(chan struct{})
	monitorDone := make(chan struct{})
	probeAdditions := make(chan *performanceConnection, workers*2)
	probeStarted := make(chan struct{})
	var probeDone <-chan error
	var probeMonitorDone <-chan struct{}
	var closeProbeAdditions sync.Once
	closeProbes := func() {
		closeProbeAdditions.Do(func() { close(probeAdditions) })
	}
	var baselineP99 atomic.Int64
	go func() {
		defer close(monitorDone)
		for {
			if err := stopCtx.Err(); err != nil {
				return
			}
			connectionsMu.RLock()
			count := len(connections)
			connectionsMu.RUnlock()
			if count < connectionCount || opened.Load() < int64(connectionCount) {
				select {
				case <-time.After(100 * time.Millisecond):
					continue
				case <-stopCtx.Done():
					return
				}
			}
			if count == connectionCount && opened.Load() >= int64(connectionCount) {
				select {
				case <-fullCapacity:
				default:
					close(fullCapacity)
				}
			}
			return
		}
	}()

	dialJobs := make(chan int, workers*2)
	var dialers sync.WaitGroup
	dialers.Add(dialWorkers)
	for range dialWorkers {
		go func() {
			defer dialers.Done()
			for index := range dialJobs {
				if stopCtx.Err() != nil {
					return
				}
				conn, dialErr := dialPerformanceConnectionContext(stopCtx, lines.address)
				if dialErr == nil {
					perfConn := &performanceConnection{conn: conn, reader: bufio.NewReaderSize(conn, 1024)}
					dialErr = conn.SetDeadline(time.Now().Add(10 * time.Second))
					if dialErr == nil {
						dialErr = exchangePerformanceRequest(perfConn, lines.address)
					}
					_ = conn.SetDeadline(time.Time{})
					if dialErr == nil {
						connectionsMu.Lock()
						connections = append(connections, perfConn)
						opened.Add(1)
						connectionsMu.Unlock()
						select {
						case <-probeStarted:
							select {
							case probeAdditions <- perfConn:
							case <-stopCtx.Done():
								return
							}
						default:
						}
						continue
					}
					_ = conn.Close()
				}
				select {
				case monitorErr <- fmt.Errorf("open connection %d of %d: %w", index+1, connectionCount, dialErr):
				default:
				}
				cancel()
				return
			}
		}()
	}
	rampStarted := time.Now()
	rampBatchLimit := max(1, 5000/shardCount)
	for batchStart := 0; batchStart < connectionCount; batchStart += rampBatchLimit {
		batchEnd := min(batchStart+rampBatchLimit, connectionCount)
		for index := batchStart; index < batchEnd; index++ {
			select {
			case dialJobs <- index:
			case <-stopCtx.Done():
			}
			if stopCtx.Err() != nil {
				break
			}
		}
		if stopCtx.Err() != nil {
			break
		}
		if batchEnd < connectionCount {
			waitTicker := time.NewTicker(100 * time.Millisecond)
			for opened.Load() < int64(batchEnd) && stopCtx.Err() == nil {
				select {
				case <-waitTicker.C:
				case <-stopCtx.Done():
				}
			}
			waitTicker.Stop()
			if stopCtx.Err() != nil {
				break
			}
			if batchEnd == rampBatchLimit {
				if remoteServer {
					writePerformanceShardReadyMarker(t, "capacity-baseline-ready")
					waitForPerformanceShards(t, "capacity-baseline-ready", shardCount, 5*time.Minute)
				}
				connectionsMu.RLock()
				baselineConnections := append([]*performanceConnection(nil), connections...)
				connectionsMu.RUnlock()
				baselineSamples, measureErr := measurePerformanceLatencies(stopCtx, baselineConnections, lines.address, latencyWorkers, shardCount)
				if measureErr != nil {
					select {
					case monitorErr <- fmt.Errorf("measure 1%% connection latency baseline: %w", measureErr):
					default:
					}
					cancel()
					break
				}
				p99 := performanceP99(baselineSamples)
				baselineP99.Store(int64(p99))
				t.Logf("1%% connection baseline: connections=%d health_request_p99=%s", len(baselineConnections), p99)
				if remoteServer {
					writePerformanceShardReadyMarker(t, "capacity-baseline-complete")
					waitForPerformanceShards(t, "capacity-baseline-complete", shardCount, 5*time.Minute)
				}
				probeDone = runPerformanceProbeScheduler(stopCtx, baselineConnections, probeAdditions, targetCount, lines.address, workers, shardIndex, shardCount, interval)
				probeMonitorFinished := make(chan struct{})
				probeMonitorDone = probeMonitorFinished
				go func(done <-chan error) {
					defer close(probeMonitorFinished)
					for probeErr := range done {
						if probeErr != nil {
							select {
							case monitorErr <- fmt.Errorf("staggered capacity health probe failed: %w", probeErr):
							default:
							}
							cancel()
						}
					}
				}(probeDone)
				close(probeStarted)
			}
			time.Sleep(time.Second)
		}
	}
	close(dialJobs)
	dialers.Wait()
	closeProbes()
	t.Logf("connection ramp established %d of %d shard dials over %s (maximum %d per second across %d shards)", opened.Load(), connectionCount, time.Since(rampStarted), rampBatchLimit*shardCount, shardCount)

	var cleanupOnce sync.Once
	cleanup := func() {
		cleanupOnce.Do(func() {
			cancel()
			dialers.Wait()
			closeProbes()
			connectionsMu.RLock()
			for _, connection := range connections {
				if connection != nil {
					_ = connection.conn.Close()
				}
			}
			connectionsMu.RUnlock()
			<-monitorDone
			if probeMonitorDone != nil {
				<-probeMonitorDone
			}
			if stdin != nil {
				_, _ = io.WriteString(stdin, "STOP\n")
				_ = stdin.Close()
			}
			if command != nil {
				if err := command.Wait(); err != nil {
					t.Errorf("performance server process exited with an error: %v", err)
				}
			}
		})
	}
	t.Cleanup(cleanup)
	select {
	case err := <-monitorErr:
		cleanup()
		t.Fatal(err)
	case <-fullCapacity:
	case <-time.After(2 * time.Hour):
		cleanup()
		t.Fatal("timed out opening the required HTTP health connections")
	}
	baseline := requestPerformanceSample(t, stdin, lines.samples, opened.Load())
	if baseline.open != int64(connectionCount) {
		cleanup()
		t.Fatalf("server reports %d open connections after valid initial health responses, want %d", baseline.open, connectionCount)
	}
	if remoteServer {
		writePerformanceShardReadyMarker(t, "capacity-ready")
		waitForPerformanceMarker(t, "capacity-started", 2*time.Hour)
	}
	t.Logf("capacity target established: connections=%d idle_timeout=%s max_health_interval=%s generator_goroutines=%d generator_rss=%d bytes generator_open_fds=%d generator_runtime_sys=%d bytes", baseline.open, idleTimeout, interval, baseline.goroutines, baseline.rssBytes, baseline.openFDs, baseline.runtimeSys)

	deadlineDuration := hold
	if remoteServer {
		deadlineDuration += 2 * time.Minute
	}
	deadline := time.NewTimer(deadlineDuration)
	warmupEnd := time.Now().Add(hold / 10)
	var resourceBaseline performanceSample
	resourceBaselineSet := false
	var resourceHistory []performanceSample
	var holdLatencySamples []time.Duration
	sampleTicker := time.NewTicker(30 * time.Second)
	defer deadline.Stop()
	defer sampleTicker.Stop()
	for {
		select {
		case err := <-monitorErr:
			cleanup()
			t.Fatal(err)
		case <-sampleTicker.C:
			sample := requestPerformanceSample(t, stdin, lines.samples, opened.Load())
			if sample.open != int64(connectionCount) {
				cleanup()
				t.Fatalf("server reports %d established connections during capacity hold, want %d", sample.open, connectionCount)
			}
			latencies, measureErr := measurePerformanceLatencies(stopCtx, connections, lines.address, latencyWorkers, shardCount)
			if measureErr != nil {
				cleanup()
				t.Fatalf("health latency measurement failed during capacity hold: %v", measureErr)
			}
			holdLatencySamples = append(holdLatencySamples, latencies...)
			p99 := performanceP99(holdLatencySamples)
			baseline := time.Duration(baselineP99.Load())
			t.Logf("capacity latency sample: cumulative_health_request_p99=%s samples=%d baseline_p99=%s", p99, len(holdLatencySamples), baseline)
			if time.Now().Before(warmupEnd) {
				continue
			}
			if remoteServer {
				if performanceMarkerExists("capacity-complete") {
					if baseline <= 0 || p99 > 2*baseline {
						cleanup()
						t.Fatalf("capacity latency criterion failed: hold p99=%s, 1%% baseline p99=%s, maximum=%s", p99, baseline, 2*baseline)
					}
					final := requestPerformanceSample(t, stdin, lines.samples, opened.Load())
					cleanup()
					if final.open != int64(connectionCount) {
						t.Fatalf("final shard open connections = %d, want %d", final.open, connectionCount)
					}
					t.Logf("capacity shard passed: target=%d shard_connections=%d p99_baseline=%s", targetCount, final.open, time.Duration(baselineP99.Load()))
					return
				}
				continue
			}
			if !resourceBaselineSet {
				resourceBaseline = sample
				resourceBaselineSet = true
				resourceHistory = append(resourceHistory, sample)
				t.Logf("capacity resource baseline after warm-up: rss=%d bytes open_fds=%d goroutines=%d", sample.rssBytes, sample.openFDs, sample.goroutines)
				continue
			}
			if err := checkPerformanceResourceStability(resourceBaseline, sample, resourceHistory); err != nil {
				cleanup()
				t.Fatal(err)
			}
			resourceHistory = append(resourceHistory, sample)
		case <-deadline.C:
			baseline := time.Duration(baselineP99.Load())
			p99 := performanceP99(holdLatencySamples)
			if baseline <= 0 || p99 > 2*baseline {
				cleanup()
				t.Fatalf("capacity latency criterion failed: hold p99=%s, 1%% baseline p99=%s, maximum=%s", p99, baseline, 2*baseline)
			}
			if remoteServer {
				cleanup()
				t.Fatal("timed out waiting for the standalone server's capacity completion marker")
			}
			final := requestPerformanceSample(t, stdin, lines.samples, opened.Load())
			cleanup()
			if final.open != int64(connectionCount) {
				t.Fatalf("server reports %d established connections at capacity-check end, want %d", final.open, connectionCount)
			}
			t.Logf("capacity check passed: duration=%s established=%d", hold, final.open)
			return
		}
	}
}

func measurePerformanceLatencies(ctx context.Context, connections []*performanceConnection, address string, workers, shards int) ([]time.Duration, error) {
	if len(connections) == 0 {
		return nil, errors.New("no connections available for latency measurement")
	}
	sampleCount := performanceLatencySampleCount(len(connections), shards)
	selected := make([]*performanceConnection, sampleCount)
	for index := range sampleCount {
		selected[index] = connections[index*len(connections)/sampleCount]
	}
	workers = min(max(workers, 1), sampleCount)
	latencies := make([]time.Duration, sampleCount)
	jobs := make(chan int)
	var firstErr error
	var errOnce sync.Once
	var wait sync.WaitGroup
	wait.Add(workers)
	for range workers {
		go func() {
			defer wait.Done()
			for index := range jobs {
				if ctx.Err() != nil {
					continue
				}
				connection := selected[index]
				connection.mu.Lock()
				err := connection.conn.SetDeadline(time.Now().Add(10 * time.Second))
				started := time.Now()
				if err == nil {
					err = exchangePerformanceRequest(connection, address)
				}
				latencies[index] = time.Since(started)
				if resetErr := connection.conn.SetDeadline(time.Time{}); err == nil {
					err = resetErr
				}
				connection.mu.Unlock()
				if err != nil {
					errOnce.Do(func() { firstErr = err })
				}
			}
		}()
	}
jobsLoop:
	for index := range sampleCount {
		select {
		case jobs <- index:
		case <-ctx.Done():
			break jobsLoop
		}
	}
	close(jobs)
	wait.Wait()
	if firstErr != nil {
		return nil, firstErr
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return latencies, nil
}

func performanceP99(latencies []time.Duration) time.Duration {
	if len(latencies) == 0 {
		return 0
	}
	sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
	index := (len(latencies)*99+99)/100 - 1
	return latencies[index]
}

func checkPerformanceResourceStability(baseline, current performanceSample, history []performanceSample) error {
	values := []struct {
		name string
		base uint64
		now  uint64
	}{
		{name: "resident memory", base: baseline.rssBytes, now: current.rssBytes},
		{name: "open descriptors", base: uint64(baseline.openFDs), now: uint64(current.openFDs)},
		{name: "goroutines", base: uint64(baseline.goroutines), now: uint64(current.goroutines)},
	}
	for _, value := range values {
		if value.base == 0 {
			return fmt.Errorf("resource stability criterion cannot read baseline %s", value.name)
		}
		difference := value.base - value.now
		if value.now > value.base {
			difference = value.now - value.base
		}
		if difference > value.base/10 {
			return fmt.Errorf("resource stability criterion failed: %s changed more than 10%% from %d to %d", value.name, value.base, value.now)
		}
		if len(history) >= 2 {
			first := performanceResourceValue(history[len(history)-2], value.name)
			second := performanceResourceValue(history[len(history)-1], value.name)
			if first < second && second < value.now && value.now > value.base+value.base/20 {
				return fmt.Errorf("resource trend criterion failed: %s rose across three consecutive samples above 5%% of baseline", value.name)
			}
		}
	}
	return nil
}

func performanceResourceValue(sample performanceSample, name string) uint64 {
	switch name {
	case "resident memory":
		return sample.rssBytes
	case "open descriptors":
		return uint64(sample.openFDs)
	default:
		return uint64(sample.goroutines)
	}
}

func TestCheckPerformanceResourceStability(t *testing.T) {
	baseline := performanceSample{rssBytes: 1000, openFDs: 100, goroutines: 50}
	history := []performanceSample{
		baseline,
		{rssBytes: 1020, openFDs: 101, goroutines: 51},
	}
	if err := checkPerformanceResourceStability(baseline, performanceSample{rssBytes: 1060, openFDs: 103, goroutines: 53}, history); err == nil {
		t.Fatal("steadily rising resources passed the stability check")
	}
	if err := checkPerformanceResourceStability(baseline, performanceSample{rssBytes: 1050, openFDs: 109, goroutines: 54}, []performanceSample{baseline}); err != nil {
		t.Fatalf("resources within 10%% failed the stability check: %v", err)
	}
	if err := checkPerformanceResourceStability(baseline, performanceSample{rssBytes: 1110, openFDs: 100, goroutines: 50}, []performanceSample{baseline}); err == nil {
		t.Fatal("resident-memory growth above 10%% passed the stability check")
	}
}

type performanceServerProcess struct {
	address        string
	activeRequests int
	timeouts       string
	samples        chan performanceSample
}

func startPerformanceServer(t *testing.T, idleTimeout time.Duration) (*exec.Cmd, performanceServerProcess, io.WriteCloser) {
	t.Helper()
	if address := os.Getenv("SHORTNER_PERF_SERVER_ADDRESS"); address != "" {
		activeRequests := config.Default("").Server.Limits.MaxActiveRequests
		return nil, performanceServerProcess{
			address:        address,
			activeRequests: activeRequests,
			timeouts:       "remote-server",
		}, nil
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatalf("resolve test executable: %v", err)
	}
	command := exec.Command(executable, "-test.run=^TestPerformanceConnectionServerProcess$")
	command.Env = append(os.Environ(), "SHORTNER_PERF_SERVER_CHILD=1", "SHORTNER_PERF_IDLE_TIMEOUT="+idleTimeout.String())
	stdout, err := command.StdoutPipe()
	if err != nil {
		t.Fatalf("open performance server output: %v", err)
	}
	stdin, err := command.StdinPipe()
	if err != nil {
		t.Fatalf("open performance server input: %v", err)
	}
	command.Stderr = os.Stderr
	if err := command.Start(); err != nil {
		t.Fatalf("start performance server process: %v", err)
	}
	ready := false
	defer func() {
		if !ready {
			_ = stdin.Close()
			_ = command.Process.Kill()
			_ = command.Wait()
		}
	}()
	lines := make(chan string, 4096)
	go func() {
		scanner := bufio.NewScanner(stdout)
		for scanner.Scan() {
			lines <- scanner.Text()
		}
		close(lines)
	}()
	process := performanceServerProcess{samples: make(chan performanceSample, 4096)}
	for {
		select {
		case line, ok := <-lines:
			if !ok {
				t.Fatal("performance server process exited before it became ready")
			}
			if strings.HasPrefix(line, "READY\t") {
				fields := strings.SplitN(strings.TrimPrefix(line, "READY\t"), "\t", 3)
				if len(fields) != 3 {
					t.Fatalf("performance server reported malformed readiness: %q", line)
				}
				process.address = fields[0]
				process.activeRequests, err = strconv.Atoi(fields[1])
				if err != nil || process.activeRequests < 1 {
					t.Fatalf("performance server reported an invalid active-request limit: %q", fields[1])
				}
				process.timeouts = fields[2]
				go collectPerformanceSamples(lines, process.samples)
				ready = true
				return command, process, stdin
			}
		case <-time.After(30 * time.Second):
			t.Fatal("timed out waiting for performance server startup")
		}
	}
}

func collectPerformanceSamples(lines <-chan string, samples chan<- performanceSample) {
	defer close(samples)
	for line := range lines {
		fields := strings.Split(line, "\t")
		if len(fields) != 6 || fields[0] != "SAMPLE" {
			continue
		}
		open, err1 := strconv.ParseInt(fields[1], 10, 64)
		goroutines, err2 := strconv.Atoi(fields[2])
		runtimeSys, err3 := strconv.ParseUint(fields[3], 10, 64)
		rssBytes, err4 := strconv.ParseUint(fields[4], 10, 64)
		openFDs, err5 := strconv.Atoi(fields[5])
		if err1 == nil && err2 == nil && err3 == nil && err4 == nil && err5 == nil {
			samples <- performanceSample{open: open, goroutines: goroutines, runtimeSys: runtimeSys, rssBytes: rssBytes, openFDs: openFDs}
		}
	}
}

func emitPerformanceSample(open int64) {
	sample := readPerformanceSample(open)
	fmt.Printf("SAMPLE\t%d\t%d\t%d\t%d\t%d\n", sample.open, sample.goroutines, sample.runtimeSys, sample.rssBytes, sample.openFDs)
}

func readPerformanceSample(open int64) performanceSample {
	var memory runtime.MemStats
	runtime.ReadMemStats(&memory)
	rssBytes := uint64(0)
	if status, err := os.ReadFile("/proc/self/status"); err == nil {
		for _, line := range strings.Split(string(status), "\n") {
			if strings.HasPrefix(line, "VmRSS:") {
				if value, err := strconv.ParseUint(strings.Fields(line)[1], 10, 64); err == nil {
					rssBytes = value * 1024
				}
				break
			}
		}
	}
	openFDs := 0
	if files, err := os.ReadDir("/proc/self/fd"); err == nil {
		openFDs = len(files)
	}
	return performanceSample{open: open, goroutines: runtime.NumGoroutine(), runtimeSys: memory.Sys, rssBytes: rssBytes, openFDs: openFDs}
}

func TestReadPerformanceSampleDoesNotForceGarbageCollection(t *testing.T) {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_ = readPerformanceSample(1)
	runtime.ReadMemStats(&after)
	if after.NumForcedGC != before.NumForcedGC {
		t.Fatalf("performance sample forced %d garbage collections", after.NumForcedGC-before.NumForcedGC)
	}
}

func requestPerformanceSample(t *testing.T, stdin io.Writer, samples <-chan performanceSample, open int64) performanceSample {
	t.Helper()
	if os.Getenv("SHORTNER_PERF_SERVER_ADDRESS") != "" {
		return readPerformanceSample(open)
	}
	if _, err := io.WriteString(stdin, "SAMPLE\n"); err != nil {
		t.Fatalf("request server process metrics: %v", err)
	}
	select {
	case sample, ok := <-samples:
		if !ok {
			t.Fatal("performance server process stopped during sampling")
		}
		return sample
	case <-time.After(30 * time.Second):
		t.Fatal("timed out waiting for performance server metrics")
		return performanceSample{}
	}
}

func waitForPerformanceMarker(t *testing.T, marker string, maximumWait time.Duration) time.Time {
	t.Helper()
	directory := os.Getenv("SHORTNER_PERF_REPORT_DIR")
	if directory == "" {
		t.Fatal("SHORTNER_PERF_REPORT_DIR is required to coordinate the separate load generator")
	}
	path := filepath.Join(directory, marker)
	deadline := time.Now().Add(maximumWait)
	for time.Now().Before(deadline) {
		data, err := os.ReadFile(path)
		if err == nil {
			value, parseErr := time.Parse(time.RFC3339Nano, strings.TrimSpace(string(data)))
			if parseErr != nil {
				t.Fatalf("invalid %s marker: %v", marker, parseErr)
			}
			return value
		}
		time.Sleep(time.Second)
	}
	t.Fatalf("timed out waiting for performance marker %s", marker)
	return time.Time{}
}

func performanceMarkerExists(marker string) bool {
	directory := os.Getenv("SHORTNER_PERF_REPORT_DIR")
	if directory == "" {
		return false
	}
	_, err := os.Stat(filepath.Join(directory, marker))
	return err == nil
}

func dialPerformanceConnection(address string) (net.Conn, error) {
	return dialPerformanceConnectionContext(context.Background(), address)
}

func dialPerformanceConnectionContext(ctx context.Context, address string) (net.Conn, error) {
	remote, err := net.ResolveTCPAddr("tcp4", address)
	if err != nil {
		return nil, err
	}
	dialer := net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: -1,
	}
	if os.Getenv("SHORTNER_PERF_SERVER_ADDRESS") == "" {
		dialer.LocalAddr = &net.TCPAddr{IP: performanceSourceIP(int(openedPerformanceConnectionCount.Add(1)))}
	} else if sourceAddresses := strings.Split(os.Getenv("SHORTNER_PERF_SOURCE_ADDRESSES"), ","); len(sourceAddresses) > 0 && sourceAddresses[0] != "" {
		index := int(openedPerformanceConnectionCount.Add(1)) - 1
		dialer.LocalAddr = &net.TCPAddr{IP: performanceSourceIPFromAddresses(sourceAddresses, index)}
	}
	return dialer.DialContext(ctx, "tcp4", remote.String())
}

var openedPerformanceConnectionCount atomic.Int64

func performanceSourceIPFromAddresses(addresses []string, index int) net.IP {
	if len(addresses) == 0 {
		return nil
	}
	address := strings.TrimSpace(addresses[index%len(addresses)])
	return net.ParseIP(address)
}

func TestPerformanceSourceIPFromAddressesRotates(t *testing.T) {
	addresses := []string{"172.18.1.10", "172.18.1.11"}
	for index, want := range addresses {
		if got := performanceSourceIPFromAddresses(addresses, index); !got.Equal(net.ParseIP(want)) {
			t.Fatalf("performanceSourceIPFromAddresses(%d) = %s, want %s", index, got, want)
		}
	}
	if got := performanceSourceIPFromAddresses(addresses, 2); !got.Equal(net.ParseIP(addresses[0])) {
		t.Fatalf("performanceSourceIPFromAddresses(2) = %s, want %s", got, addresses[0])
	}
}

func performanceSourceIP(index int) net.IP {
	const addressesPerBlock = 254 * 256
	index %= addressesPerBlock
	return net.IPv4(127, 0, byte(index/254), byte(index%254+1))
}

func exchangePerformanceRequest(connection *performanceConnection, address string) error {
	if _, err := fmt.Fprintf(connection.conn, "GET /server/healthz HTTP/1.1\r\nHost: %s\r\nAccept: application/json\r\nConnection: keep-alive\r\n\r\n", address); err != nil {
		return err
	}
	response, err := http.ReadResponse(connection.reader, &http.Request{Method: http.MethodGet})
	if err != nil {
		return err
	}
	if response.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
		_ = response.Body.Close()
		return fmt.Errorf("health endpoint returned HTTP %d: %s", response.StatusCode, strings.TrimSpace(string(body)))
	}
	_, copyErr := io.Copy(io.Discard, response.Body)
	closeErr := response.Body.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	if response.Close {
		return fmt.Errorf("server closed the idle connection after HTTP %d", response.StatusCode)
	}
	connection.lastHealthAt = time.Now()
	return nil
}

func TestPerformanceHealthRequestUsesJSONNegotiation(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/server/healthz" {
			http.Error(w, "unexpected health path", http.StatusNotFound)
			return
		}
		if r.Header.Get("Accept") != "application/json" {
			http.Error(w, "health request did not select JSON", http.StatusNotAcceptable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{}"))
	}))
	defer server.Close()

	address := strings.TrimPrefix(server.URL, "http://")
	connection, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatalf("dial test health server: %v", err)
	}
	defer func() {
		if err := connection.Close(); err != nil {
			t.Errorf("close test health connection: %v", err)
		}
	}()
	performanceConn := performanceConnection{conn: connection, reader: bufio.NewReader(connection)}
	if err := exchangePerformanceRequest(&performanceConn, address); err != nil {
		t.Fatalf("exchange JSON health request: %v", err)
	}
}
