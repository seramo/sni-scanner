package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseTargets(t *testing.T) {
	got := parseTargets("\ufeff# note\r\na.test\r\nA.test\n\nb.test, c.test # note\nhttps://d.test:8443/path e.test:443;f.test/،\n1.1.1.1 2606:4700::1111")
	want := []string{"a.test", "b.test", "c.test", "d.test", "e.test", "f.test", "1.1.1.1", "2606:4700::1111"}
	if !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

func portOf(l net.Listener) string {
	_, port, _ := net.SplitHostPort(l.Addr().String())
	return port
}

// webServer fails its first requests, then answers. Its certificate is for example.com.
func webServer(t *testing.T, failures int) (port string, trusted *x509.CertPool) {
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if int(requests.Add(1)) <= failures {
			panic(http.ErrAbortHandler)
		}
		fmt.Fprint(w, "ok")
	}))
	t.Cleanup(server.Close)
	trusted = x509.NewCertPool()
	trusted.AddCert(server.Certificate())
	return portOf(server.Listener), trusted
}

func TestScanIP(t *testing.T) {
	working, trusted := webServer(t, 0)
	failsOnce, _ := webServer(t, 1)
	failsTwice, _ := webServer(t, 2)

	silent, err := net.Listen("tcp", "127.0.0.1:0") // accepts but never answers, like a VPN can
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()

	refusing := httptest.NewUnstartedServer(nil)
	refusing.TLS = &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		return nil, errors.New("unknown domain")
	}}
	refusing.StartTLS()
	defer refusing.Close()

	for _, test := range []struct {
		name   string
		ports  []string
		sni    string
		roots  *x509.CertPool
		open   int
		reason string
	}{
		{"working", []string{working}, "example.com", trusted, 1, ""},
		{"other domain", []string{working}, "other.test", trusted, 0, "wrong certificate"},
		{"untrusted", []string{working}, "example.com", x509.NewCertPool(), 0, "wrong certificate"},
		{"refused domain", []string{portOf(refusing.Listener)}, "example.com", trusted, 0, "wrong certificate"},
		{"silent", []string{portOf(silent)}, "example.com", trusted, 0, "no reply"},
		{"closed", []string{"1"}, "example.com", trusted, 0, "cannot connect"},
		{"works on retry", []string{failsOnce}, "example.com", trusted, 1, ""},
		{"glitch on one port", []string{working, failsTwice}, "example.com", trusted, 2, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			s := &scanner{ports: test.ports, sni: test.sni, timeout: 3 * time.Second, attempts: 2, slots: make(chan struct{}, 10), roots: test.roots}
			if test.name == "silent" {
				s.timeout = 200 * time.Millisecond
			}
			got := s.scanIP("127.0.0.1", net.ParseIP("127.0.0.1"))
			if len(got.open) != test.open || got.reason != test.reason {
				t.Errorf("got %+v", got)
			}
		})
	}
}

// An IP is tested with the sni domain, in whatever form it is written.
func TestOtherIPForm(t *testing.T) {
	port, trusted := webServer(t, 0)
	s := &scanner{ports: []string{port}, sni: "other.test", roots: trusted, timeout: 3 * time.Second, attempts: 1, slots: make(chan struct{}, 2)}
	if got := s.scanTarget("::ffff:127.0.0.1"); got[0].reason != "wrong certificate" {
		t.Errorf("got %+v", got)
	}
}

func TestScan(t *testing.T) {
	s := &scanner{ports: []string{"443"}, timeout: time.Second, attempts: 1, slots: make(chan struct{}, 2)}
	got := map[string]string{}
	for ips := range s.scan([]string{"10.10.34.35", "bad..name"}) {
		got[ips[0].target] = ips[0].reason
	}
	if len(got) != 2 || got["10.10.34.35"] != "blocked" || got["bad..name"] == "" {
		t.Errorf("got %v", got)
	}
}

func TestReport(t *testing.T) {
	r := &report{start: time.Now()}
	r.add([]result{
		{target: "a.test", ip: "1.1.1.1", open: []string{"443", "8443"}, latency: 30 * time.Millisecond},
		{target: "a.test", ip: "1.1.1.2", open: []string{"443"}, latency: 10 * time.Millisecond},
		{target: "a.test", ip: "1.1.1.3", reason: "no reply"},
	})
	r.add([]result{{target: "1.1.1.4", ip: "1.1.1.4", open: []string{"443"}, latency: 20 * time.Millisecond}})
	r.add([]result{{target: "b.test", reason: "domain not found"}})
	got := r.workingTable()
	want := `ADDRESS  IP       TIME    PORTS

a.test   1.1.1.2  10ms    443
         1.1.1.1  30ms    443 8443

1.1.1.4  1.1.1.4  20ms    443
`
	if got != want || len(r.failed) != 1 || r.checked != 3 {
		t.Errorf("got %s, failed %v, checked %d", got, r.failed, r.checked)
	}
	if targets := parseTargets(r.text(true)); !slices.Equal(targets, []string{"a.test", "1.1.1.2", "1.1.1.1", "1.1.1.4", "b.test"}) {
		t.Errorf("read back as %q", targets)
	}
	for range 10 {
		r.add([]result{{target: "c.test", reason: "no reply"}})
	}
	if strings.Contains(r.text(false), "c.test") || !strings.Contains(r.text(true), "c.test") {
		t.Error("only the saved report should list many failed addresses")
	}
}

func TestCheckIP(t *testing.T) {
	for _, test := range []struct {
		userIP, trace string
		want          error
	}{
		{"1.2.3.4", "fl=1\nip=1.2.3.4\nts=1\n", nil},
		{"1.2.3.4", "fl=1\nip=5.6.7.8\nts=1\n", errDifferentIP},
		{"1.2.3.4", "ip=2001:db8::1\n", nil},
		{"2001:db8::2", "ip=2001:db8::1\n", errDifferentIP},
		{"1.2.3.4", "<html>", errNoIP},
		{"", "<html>", nil},
	} {
		s := &scanner{userIP: net.ParseIP(test.userIP)}
		if got := s.checkIP(test.trace); got != test.want {
			t.Errorf("user %q, trace %q: got %v, want %v", test.userIP, test.trace, got, test.want)
		}
	}
}

func TestDifferentIP(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ip=5.6.7.8\n")
	}))
	defer server.Close()
	trusted := x509.NewCertPool()
	trusted.AddCert(server.Certificate())
	s := &scanner{ports: []string{portOf(server.Listener)}, sni: "example.com", roots: trusted, userIP: net.ParseIP("1.2.3.4"), timeout: 3 * time.Second, attempts: 2, slots: make(chan struct{}, 2)}
	if got := s.scanTarget("127.0.0.1"); len(got[0].open) != 0 || got[0].reason != "different IP" {
		t.Errorf("got %+v", got)
	}
}

func TestFindUserIP(t *testing.T) {
	reply := `{"ip": "1.2.3.4", "country": "x"}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, reply)
	}))
	defer server.Close()
	if got := findUserIP(server.URL); got.String() != "1.2.3.4" {
		t.Errorf("got %v", got)
	}
	reply = "<html>"
	if got := findUserIP(server.URL); got != nil {
		t.Errorf("got %v from a wrong reply", got)
	}
}