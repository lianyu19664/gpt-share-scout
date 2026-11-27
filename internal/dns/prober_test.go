package dns

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
)

func startTestDNSServer(t *testing.T, handler mdns.Handler) (string, func()) {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen DNS: %v", err)
	}
	server := &mdns.Server{PacketConn: conn, Handler: handler}
	serveErrors := make(chan error, 1)
	go func() { serveErrors <- server.ActivateAndServe() }()
	cleanup := func() {
		if err := server.Shutdown(); err != nil {
			t.Errorf("shutdown DNS server: %v", err)
		}
		select {
		case err := <-serveErrors:
			if err != nil && !strings.Contains(err.Error(), "server already closed") {
				t.Errorf("serve DNS: %v", err)
			}
		case <-time.After(time.Second):
			t.Error("timed out waiting for DNS server")
		}
	}
	return conn.LocalAddr().String(), cleanup
}

func writeTestReply(t *testing.T, writer mdns.ResponseWriter, response *mdns.Msg) {
	t.Helper()
	if err := writer.WriteMsg(response); err != nil {
		t.Errorf("write DNS response: %v", err)
	}
}

func TestProbePrefersIPv4AndFiltersPrivateAddresses(t *testing.T) {
	var aQueries, aaaaQueries atomic.Int64
	server, cleanup := startTestDNSServer(t, mdns.HandlerFunc(func(writer mdns.ResponseWriter, request *mdns.Msg) {
		response := new(mdns.Msg)
		response.SetReply(request)
		question := request.Question[0]
		if question.Qtype == mdns.TypeA {
			aQueries.Add(1)
			response.Answer = append(response.Answer,
				&mdns.A{Hdr: mdns.RR_Header{Name: question.Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60}, A: net.ParseIP("10.1.2.3")},
				&mdns.A{Hdr: mdns.RR_Header{Name: question.Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60}, A: net.ParseIP("93.184.216.34")},
			)
		}
		if question.Qtype == mdns.TypeAAAA {
			aaaaQueries.Add(1)
			response.Answer = append(response.Answer, &mdns.AAAA{Hdr: mdns.RR_Header{Name: question.Name, Rrtype: mdns.TypeAAAA, Class: mdns.ClassINET, Ttl: 60}, AAAA: net.ParseIP("2001:db8::1")})
		}
		writeTestReply(t, writer, response)
	}))
	defer cleanup()
	prober, err := NewProber(Config{Servers: []string{server}, Timeout: time.Second, Concurrency: 2})
	if err != nil {
		t.Fatalf("new prober: %v", err)
	}
	result, err := prober.Probe(context.Background(), "www.example.com")
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	if len(result.Addresses) != 1 || result.Addresses[0].String() != "93.184.216.34" {
		t.Fatalf("addresses = %v, want one public IPv4", result.Addresses)
	}
	if got := aQueries.Load(); got != 1 {
		t.Fatalf("A queries = %d, want 1", got)
	}
	if got := aaaaQueries.Load(); got != 0 {
		t.Fatalf("AAAA queries = %d, want 0 when A succeeds", got)
	}
}

func TestProbeFallsBackToIPv6(t *testing.T) {
	server, cleanup := startTestDNSServer(t, mdns.HandlerFunc(func(writer mdns.ResponseWriter, request *mdns.Msg) {
		response := new(mdns.Msg)
		response.SetReply(request)
		question := request.Question[0]
		if question.Qtype == mdns.TypeA {
			response.Answer = append(response.Answer, &mdns.A{Hdr: mdns.RR_Header{Name: question.Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60}, A: net.ParseIP("192.168.1.8")})
		}
		if question.Qtype == mdns.TypeAAAA {
			response.Answer = append(response.Answer, &mdns.AAAA{Hdr: mdns.RR_Header{Name: question.Name, Rrtype: mdns.TypeAAAA, Class: mdns.ClassINET, Ttl: 60}, AAAA: net.ParseIP("2001:4860:4860::8888")})
		}
		writeTestReply(t, writer, response)
	}))
	defer cleanup()
	prober, err := NewProber(Config{Servers: []string{server}, Timeout: time.Second})
	if err != nil {
		t.Fatalf("new prober: %v", err)
	}
	result, err := prober.Probe(context.Background(), "ipv6.example.com")
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	if len(result.Addresses) != 1 || result.Addresses[0].String() != "2001:4860:4860::8888" {
		t.Fatalf("addresses = %v, want public IPv6", result.Addresses)
	}
}

func TestProbeDeadApexSkipsSiblings(t *testing.T) {
	var queries atomic.Int64
	server, cleanup := startTestDNSServer(t, mdns.HandlerFunc(func(writer mdns.ResponseWriter, request *mdns.Msg) {
		queries.Add(1)
		response := new(mdns.Msg)
		response.SetReply(request)
		response.Rcode = mdns.RcodeNameError
		writeTestReply(t, writer, response)
	}))
	defer cleanup()
	prober, err := NewProber(Config{Servers: []string{server}, Timeout: time.Second})
	if err != nil {
		t.Fatalf("new prober: %v", err)
	}
	first, err := prober.Probe(context.Background(), "example.com")
	if !errors.Is(err, ErrNXDomain) || !first.NXDomain {
		t.Fatalf("first result = %+v, err = %v, want NXDOMAIN", first, err)
	}
	second, err := prober.Probe(context.Background(), "second.example.com")
	if !errors.Is(err, ErrDeadApex) || !second.DeadApex {
		t.Fatalf("second result = %+v, err = %v, want dead apex", second, err)
	}
	if got := queries.Load(); got != 1 {
		t.Fatalf("DNS queries = %d, want 1", got)
	}
}

func TestProbeChildNXDomainDoesNotSkipSiblings(t *testing.T) {
	var queries atomic.Int64
	server, cleanup := startTestDNSServer(t, mdns.HandlerFunc(func(writer mdns.ResponseWriter, request *mdns.Msg) {
		queries.Add(1)
		response := new(mdns.Msg)
		response.SetReply(request)
		question := request.Question[0]
		if question.Name == "dead-sub.active-target.com." {
			response.Rcode = mdns.RcodeNameError
		} else {
			response.Answer = []mdns.RR{&mdns.A{
				Hdr: mdns.RR_Header{Name: question.Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60},
				A:   net.ParseIP("93.184.216.34"),
			}}
		}
		writeTestReply(t, writer, response)
	}))
	defer cleanup()
	prober, err := NewProber(Config{Servers: []string{server}, Timeout: time.Second})
	if err != nil {
		t.Fatalf("new prober: %v", err)
	}
	child, err := prober.Probe(context.Background(), "dead-sub.active-target.com")
	if !errors.Is(err, ErrNXDomain) || !child.NXDomain {
		t.Fatalf("child result = %+v, err = %v, want NXDOMAIN", child, err)
	}
	sibling, err := prober.Probe(context.Background(), "app.active-target.com")
	if err != nil {
		t.Fatalf("sibling probe: %v", err)
	}
	if sibling.DeadApex || len(sibling.Addresses) != 1 || sibling.Addresses[0].String() != "93.184.216.34" {
		t.Fatalf("sibling result = %+v, want public address", sibling)
	}
	if got := queries.Load(); got != 2 {
		t.Fatalf("DNS queries = %d, want child and sibling queries", got)
	}
}

func TestIsPublicUnicast(t *testing.T) {
	cases := []struct {
		address string
		public  bool
	}{
		{"93.184.216.34", true}, {"10.0.0.1", false}, {"100.64.0.1", false},
		{"192.0.2.1", false}, {"2001:db8::1", false}, {"fc00::1", false},
		{"2001:4860:4860::8888", true}, {"224.0.0.1", false},
	}
	for _, testCase := range cases {
		address, err := netip.ParseAddr(testCase.address)
		if err != nil {
			t.Fatalf("parse %q: %v", testCase.address, err)
		}
		if got := IsPublicUnicast(address); got != testCase.public {
			t.Errorf("IsPublicUnicast(%s) = %v, want %v", address, got, testCase.public)
		}
	}
}
