package dnsscan

import (
	"context"
	"encoding/binary"
	"net"
	"strconv"
	"testing"
	"time"
)

func TestDefaultTXTProbeUsesCompactPolicy(t *testing.T) {
	for _, target := range []string{"", "google.com", "GOOGLE.COM."} {
		if got := (Options{TargetDomain: target}).withDefaults().TxtDomain; got != "_spf.google.com" {
			t.Errorf("target %q uses TXT domain %q, want compact default", target, got)
		}
	}
	if got := (Options{TargetDomain: "tunnel.example"}).withDefaults().TxtDomain; got != "tunnel.example" {
		t.Fatalf("custom probe domain changed: %q", got)
	}
	if got := (Options{TxtDomain: "custom.example"}).withDefaults().TxtDomain; got != "custom.example" {
		t.Fatalf("explicit TXT probe domain changed: %q", got)
	}
}

func TestProbeDomainsNormalizeFQDN(t *testing.T) {
	got := (Options{TargetDomain: "  Tunnel.Example.  ", TxtDomain: "  TXT.Tunnel.Example.  "}).withDefaults()
	if got.TargetDomain != "tunnel.example" || got.TxtDomain != "txt.tunnel.example" {
		t.Fatalf("probe domains not normalized: target=%q TXT=%q", got.TargetDomain, got.TxtDomain)
	}
	got = (Options{TargetDomain: "  Tunnel.Example.  "}).withDefaults()
	if got.TxtDomain != "tunnel.example" {
		t.Fatalf("implicit TXT domain not normalized: %q", got.TxtDomain)
	}
}

// startUDPCompatibilityResolver can emulate an older EDNS-intolerant resolver
// or a UDP-only resolver whose large google.com TXT answer must be truncated.
func startUDPCompatibilityResolver(t *testing.T, respond func([]byte) []byte) (string, int) {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			if response := respond(buf[:n]); response != nil {
				_, _ = conn.WriteTo(response, addr)
			}
		}
	}()
	ip, portText, err := net.SplitHostPort(conn.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	return ip, port
}

func compactTXTResponse(query []byte) []byte {
	questionEnd := skipDnsName(query, 12) + 4
	response := append([]byte(nil), query[:questionEnd]...)
	binary.BigEndian.PutUint16(response[2:4], 0x8180)
	binary.BigEndian.PutUint16(response[6:8], 1)
	binary.BigEndian.PutUint16(response[10:12], 0)
	text := "v=spf1 include:_netblocks.google.com ~all"
	rr := []byte{0xc0, 0x0c, 0, 16, 0, 1, 0, 0, 0, 30}
	rr = binary.BigEndian.AppendUint16(rr, uint16(1+len(text)))
	rr = append(rr, byte(len(text)))
	return append(response, append(rr, text...)...)
}

func TestUDPScanPassesCompactDefaultWhenLargeTXTIsTruncated(t *testing.T) {
	ip, port := startUDPCompatibilityResolver(t, func(query []byte) []byte {
		name, end, err := readDnsName(query, 12)
		if err != nil || end+4 > len(query) {
			return nil
		}
		qtype := binary.BigEndian.Uint16(query[end : end+2])
		if qtype == 16 {
			if name == "_spf.google.com" {
				response := compactTXTResponse(query)
				binary.BigEndian.PutUint16(response[10:12], 1)
				return append(response, encodeEDNSOpt()...)
			}
			response := dnsAResponseForTest(query, 0, nil)
			response[2] |= 0x02 // TC=1: large TXT answer cannot fit
			return response
		}
		response := dnsAResponseForTest(query, 0, net.IPv4(142, 250, 80, 46))
		binary.BigEndian.PutUint16(response[10:12], 1)
		return append(response, encodeEDNSOpt()...)
	})
	truth := NewTruthTable("google.com")
	opts := Options{TargetDomain: " GOOGLE.COM. ", Protocol: "udp", Ports: []int{port}, ScanDepth: ScanDepthFast, Timeout: time.Second}
	got := ScanResolver(context.Background(), ip, opts, truth, nil, nil)
	if !got.Passed() || got.TunnelTransport != "udp" {
		t.Fatalf("compact default TXT should pass over UDP: %+v", got)
	}
	opts.TxtDomain = " GOOGLE.COM. "
	got = ScanResolver(context.Background(), ip, opts, truth, nil, nil)
	if got.Passed() || got.TxtPass || !got.TxtProbe.Header.TC {
		t.Fatalf("explicit truncated TXT must remain distinguishable: %+v", got)
	}
}

func TestUDPCompatibilityRetryHonorsQueryRate(t *testing.T) {
	for _, txt := range []bool{false, true} {
		t.Run(strconv.FormatBool(txt), func(t *testing.T) {
			requests := make(chan time.Time, 2)
			ip, port := startUDPCompatibilityResolver(t, func(query []byte) []byte {
				requests <- time.Now()
				if binary.BigEndian.Uint16(query[10:12]) != 0 {
					return dnsAResponseForTest(query, 1, nil) // EDNS FORMERR
				}
				if txt {
					return compactTXTResponse(query)
				}
				return dnsAResponseForTest(query, 0, net.IPv4(93, 184, 216, 34))
			})
			ctx := WithRateLimiter(context.Background(), NewRateLimiter(10, 0, 1, 0))
			var result DnsProbeResult
			if txt {
				result = ProbeTXTUDP(ctx, ip, "example.com", time.Second, nil, port)
			} else {
				result = ProbeUDP(ctx, ip, "example.com", nil, time.Second, nil, port)
			}
			if !result.Responded {
				t.Fatalf("bare compatibility retry failed: %+v", result)
			}
			first, second := <-requests, <-requests
			if gap := second.Sub(first); gap < 80*time.Millisecond {
				t.Fatalf("compatibility retry bypassed 10 queries/s limit: gap=%s", gap)
			}
		})
	}
}

func TestUDPCompatibilityRetryStopsAfterCancellation(t *testing.T) {
	for _, rate := range []float64{0, 10} {
		t.Run(strconv.FormatFloat(rate, 'f', 0, 64), func(t *testing.T) {
			ctx, cancel := context.WithCancel(WithRateLimiter(context.Background(), NewRateLimiter(rate, 0, 1, 0)))
			defer cancel()
			requests := make(chan struct{}, 2)
			ip, port := startUDPCompatibilityResolver(t, func(query []byte) []byte {
				requests <- struct{}{}
				cancel()
				return dnsAResponseForTest(query, 1, nil)
			})
			result := ProbeUDP(ctx, ip, "example.com", nil, time.Second, nil, port)
			if result.Responded || len(requests) != 1 {
				t.Fatalf("canceled scan continued compatibility queries: requests=%d result=%+v", len(requests), result)
			}
		})
	}
}
