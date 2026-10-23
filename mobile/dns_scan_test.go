package mobile

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"whitedns-go/internal/dnsscan"
)

// The reported shortlist must survive input staging, fast concurrent result
// delivery, and the final reports, even when some probes do not pass.
func TestDNSShortlistKeepsEveryTargetAndBurstResult(t *testing.T) {
	const targets = `178.252.178.210
178.252.143.133
185.226.117.8
188.136.133.33
185.83.196.30
188.136.133.218
188.213.65.54
185.49.96.252
2.189.1.2
2.189.1.1
2.189.1.11
5.160.89.194
2.189.1.104
2.189.1.12
2.189.1.14
31.14.113.237
31.47.61.190
31.214.169.244
46.209.232.146
81.16.124.54
5.160.74.233
5.160.74.230
5.202.198.102
80.75.12.100
81.12.123.66
85.133.156.179
86.104.32.2
85.185.1.10
91.92.180.36
85.185.105.104
1.1.1.1`
	listener := newCaptureListener()
	cfg := &ScanConfig{Targets: targets, DNSProtocol: "udp", DNSTargetDomain: " allowed.example ", DNSTXTDomain: " txt.example "}
	var staged []string
	var scanOptions dnsscan.Options
	// Synthetic verdicts isolate bridge correctness from external DNS access.
	// They do not assert that any of these public resolvers currently works.
	run := func(_ context.Context, ips []string, opts dnsscan.Options, progress func(int, int, dnsscan.ResolverResult)) []dnsscan.ResolverResult {
		staged = append(staged, ips...)
		scanOptions = opts
		results := make([]dnsscan.ResolverResult, len(ips))
		for i, ip := range ips {
			r := dnsscan.ResolverResult{IP: ip, Status: dnsscan.StatusInvalid, TunnelReason: "no-response"}
			if i < 20 {
				r.Status = dnsscan.StatusValid
				r.Responded = true
				r.TunnelReady = true
				r.TunnelTransport = "udp"
				r.TunnelReason = "synthetic-clean-path"
			}
			results[i] = r
			progress(i+1, len(ips), r)
		}
		return results
	}
	startDNSScan(t.TempDir(), cfg, listener, run)
	select {
	case <-listener.done:
	case <-time.After(10 * time.Second):
		t.Fatal("DNS scan bridge did not finish")
	}
	if len(staged) != 31 {
		t.Fatalf("staged %d resolvers, want 31", len(staged))
	}
	for _, ip := range strings.Fields(targets) {
		if !slices.Contains(staged, ip) {
			t.Errorf("staging lost resolver %s", ip)
		}
	}
	if scanOptions.TargetDomain != "allowed.example" || scanOptions.TxtDomain != "txt.example" {
		t.Fatalf("custom DNS probe domains lost: %+v", scanOptions)
	}
	listener.mu.Lock()
	defer listener.mu.Unlock()
	if listener.doneErr != "" {
		t.Fatal(listener.doneErr)
	}
	if listener.progress != 31 || len(listener.results) != 20 {
		t.Fatalf("burst lost results: progress=%d, live hits=%d; want 31 and 20", listener.progress, len(listener.results))
	}
	for i, ip := range staged[:20] {
		if !strings.HasPrefix(listener.results[i], ip+" ") {
			t.Errorf("live hit %d missing resolver %s: %s", i, ip, listener.results[i])
		}
	}
	report, err := os.ReadFile(listener.savedPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, ip := range staged {
		if !strings.Contains(string(report), "\n"+ip+"  status=") {
			t.Errorf("detailed report lost resolver %s", ip)
		}
	}
	if !strings.Contains(string(report), "Total scanned: 31") || !strings.Contains(string(report), "[OTHER/FAILED] 11") {
		t.Errorf("report does not explain all target verdicts:\n%s", report)
	}
	raw, err := os.ReadFile(TunnelReadyIPsPath(listener.savedPath))
	if err != nil {
		t.Fatal(err)
	}
	// Reports sort results, so compare membership instead of input order.
	ips := strings.Fields(string(raw))
	if len(ips) != 20 {
		t.Fatalf("saved raw shortlist has %d entries, want 20", len(ips))
	}
	for _, ip := range staged[:20] {
		if !slices.Contains(ips, ip) {
			t.Errorf("saved raw shortlist lost passing resolver %s", ip)
		}
	}
}
