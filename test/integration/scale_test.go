// Scale benchmark for NFR-002 and NFR-003: 100 healthy targets at concurrency 16 must finish
// within 60 s, with peak memory under 150 MB. Run it with
// go test ./test/integration -run '^$' -bench Scan100Targets -benchtime 3x
// heap-MB is the largest heap seen by a sampler every 10 ms during the run, sys-MB the memory the
// Go runtime holds from the OS at the end. Both include the 100 mock servers, which run in the
// same process, so they overstate what the scanner alone uses.

package integration_test

import (
	"context"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/labibkamran/mcpwarden/internal/check"
	"github.com/labibkamran/mcpwarden/internal/engine"
	"github.com/labibkamran/mcpwarden/internal/probe"
	"github.com/labibkamran/mcpwarden/internal/target"
	"github.com/labibkamran/mcpwarden/test/mockserver"
)

const (
	benchTargets     = 100
	benchConcurrency = 16
	megabyte         = 1 << 20
)

func BenchmarkScan100Targets(b *testing.B) {
	targets := make([]target.Target, 0, benchTargets)
	for range benchTargets {
		srv := mockserver.New(mockserver.Secure())
		b.Cleanup(srv.Close)
		tgt, err := target.ParseURL(srv.URL + mockserver.Path)
		if err != nil {
			b.Fatalf("ParseURL: %v", err)
		}
		targets = append(targets, tgt)
	}
	opts := engine.Options{
		Concurrency: benchConcurrency,
		Probe:       probe.Options{Timeout: 10 * time.Second},
		Checks:      check.Catalog(),
	}
	stopSampling := sampleHeap()

	for b.Loop() {
		for _, r := range engine.Run(context.Background(), targets, opts) {
			if r.Status != engine.StatusScanned {
				b.Fatalf("%s: %s: %v", r.Target, r.Status, r.Err)
			}
		}
	}

	peakHeap := stopSampling()
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	b.ReportMetric(float64(peakHeap)/megabyte, "heap-MB")
	b.ReportMetric(float64(mem.Sys)/megabyte, "sys-MB")
}

func sampleHeap() (stop func() uint64) {
	var peak uint64
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		var mem runtime.MemStats
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				runtime.ReadMemStats(&mem)
				peak = max(peak, mem.HeapInuse)
			}
		}
	})
	return func() uint64 {
		close(done)
		wg.Wait()
		return peak
	}
}
