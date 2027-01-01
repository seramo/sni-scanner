package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
)

var (
	cdnPorts = []string{"443", "2053", "2083", "2087", "2096", "8443"}

	errPending     = errors.New("not checked yet")
	errDifferentIP = errors.New("different IP")
	errNoIP        = errors.New("no IP in reply")
)

type scanner struct {
	ports    []string
	sni      string // domain to test targets that are IPs with
	userIP   net.IP // the IP that Cloudflare should see, nil if unknown
	timeout  time.Duration
	attempts int
	slots    chan struct{}  // one per simultaneous connection
	roots    *x509.CertPool // nil means the system's
}

// result is the outcome for one IP of a target.
type result struct {
	target, ip string
	open       []string // working ports
	latency    time.Duration
	reason     string // why no port works
}

// scan checks all targets and delivers each target's results together.
func (s *scanner) scan(targets []string) <-chan []result {
	queue := make(chan string)
	results := make(chan []result)
	var wg sync.WaitGroup
	// Dead IPs need few connections for their retry, so run twice as many as fit
	for range 2*cap(s.slots)/len(s.ports) + 1 {
		wg.Go(func() {
			for target := range queue {
				results <- s.scanTarget(target)
			}
		})
	}
	go func() {
		for _, target := range targets {
			queue <- target
		}
		close(queue)
		wg.Wait()
		close(results)
	}()
	return results
}

func (s *scanner) scanTarget(target string) []result {
	ips, err := s.resolve(target)
	if err != nil {
		return []result{{target: target, reason: reason(err)}}
	}
	results := make([]result, len(ips))
	var wg sync.WaitGroup
	for i, ip := range ips {
		wg.Go(func() { results[i] = s.scanIP(target, ip) })
	}
	wg.Wait()
	return results
}

func (s *scanner) resolve(target string) (ips []net.IP, err error) {
	if ip := net.ParseIP(target); ip != nil {
		return []net.IP{ip}, nil
	}
	resolver := newResolver()
	for range s.attempts {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		ips, err = resolver.LookupIP(ctx, "ip4", target)
		cancel()
		if err == nil || notFound(err) {
			break
		}
	}
	return ips, err
}

func newResolver() *net.Resolver {
	if runtime.GOOS != "android" {
		return net.DefaultResolver
	}
	// Android has no resolv.conf for Go to read
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, network, "1.1.1.1:53")
	}}
}

func (s *scanner) scanIP(target string, ip net.IP) result {
	res := result{target: target, ip: ip.String()}
	if ip4 := ip.To4(); ip4 != nil && ip4[0] == 10 { // filtered domains resolve to 10.10.34.x
		res.reason = "blocked"
		return res
	}

	probes := make([]probe, len(s.ports))
	for i := range probes {
		probes[i].err = errPending
	}
	check := func(ports []string) {
		var wg sync.WaitGroup
		for i, port := range ports {
			if retryable(probes[i].err) {
				wg.Go(func() { probes[i] = s.probe(target, res.ip, port) })
			}
		}
		wg.Wait()
	}
	alive := func() bool {
		return slices.ContainsFunc(probes, func(p probe) bool { return p.err == nil })
	}

	check(s.ports)
	for range s.attempts - 1 {
		if !alive() {
			check(s.ports[:1]) // one port is enough to see if the IP is dead
		}
		if alive() {
			check(s.ports)
		}
	}
	if alive() {
		check(s.ports) // a port failing on a working IP is often a short glitch
	}

	for i, p := range probes {
		if p.err != nil {
			continue
		}
		if len(res.open) == 0 || p.latency < res.latency {
			res.latency = p.latency
		}
		res.open = append(res.open, s.ports[i])
	}
	if len(res.open) == 0 {
		res.reason = reason(probes[0].err)
	}
	return res
}

// probe is the outcome of checking one port.
type probe struct {
	err     error
	latency time.Duration
}

// probe sends a real web request through ip. An open port alone proves nothing,
// because VPNs and firewalls may accept any connection.
func (s *scanner) probe(target, ip, port string) probe {
	s.slots <- struct{}{}
	defer func() { <-s.slots }()

	host := target
	if net.ParseIP(target) != nil {
		host = s.sni
	}
	client := http.Client{
		Timeout: 3 * s.timeout,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				dialer := net.Dialer{Timeout: s.timeout}
				return dialer.DialContext(ctx, network, net.JoinHostPort(ip, port))
			},
			TLSClientConfig:       &tls.Config{RootCAs: s.roots},
			TLSHandshakeTimeout:   s.timeout,
			ResponseHeaderTimeout: s.timeout,
			DisableKeepAlives:     true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	start := time.Now()
	resp, err := client.Get("https://" + net.JoinHostPort(host, port) + "/cdn-cgi/trace")
	if err != nil {
		return probe{err: err}
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return probe{err: err}
	}
	latency := time.Since(start)
	if err := s.checkIP(string(body)); err != nil {
		return probe{err: err}
	}
	return probe{latency: latency}
}

// checkIP finds relays: they pass the real certificate on, but Cloudflare sees their IP.
func (s *scanner) checkIP(trace string) error {
	if s.userIP == nil {
		return nil
	}
	for line := range strings.Lines(trace) {
		value, found := strings.CutPrefix(line, "ip=")
		seen := net.ParseIP(strings.TrimSpace(value))
		if !found || seen == nil {
			continue
		}
		// An IPv4 and an IPv6 address of the same user cannot be compared
		if (seen.To4() == nil) == (s.userIP.To4() == nil) && !seen.Equal(s.userIP) {
			return errDifferentIP
		}
		return nil
	}
	return errNoIP
}

func notFound(err error) bool {
	dnsErr, ok := errors.AsType[*net.DNSError](err)
	return ok && dnsErr.IsNotFound
}

// failedAt tells if err is a network error of the given operation.
func failedAt(op string, err error) bool {
	opErr, ok := errors.AsType[*net.OpError](err)
	return ok && opErr.Op == op
}

// wrongCertificate also covers servers that refuse the domain during the handshake.
func wrongCertificate(err error) bool {
	_, ok := errors.AsType[*tls.CertificateVerificationError](err)
	return ok || failedAt("remote error", err)
}

func retryable(err error) bool {
	return err != nil && !wrongCertificate(err) && err != errDifferentIP && err != errNoIP
}

func reason(err error) string {
	if err == errDifferentIP || err == errNoIP {
		return err.Error()
	}
	if notFound(err) {
		return "domain not found"
	}
	if _, ok := errors.AsType[*net.DNSError](err); ok {
		return "DNS error"
	}
	if wrongCertificate(err) {
		return "wrong certificate"
	}
	if failedAt("dial", err) {
		return "cannot connect"
	}
	if netErr, ok := errors.AsType[net.Error](err); ok && netErr.Timeout() {
		return "no reply"
	}
	return "connection dropped"
}