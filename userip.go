package main

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"time"
)

const userIPService = "http://chabokan.net/ip/"

// findUserIP asks a web service for the user's public IP. It returns nil if that fails.
func findUserIP(service string) net.IP {
	dialer := net.Dialer{Resolver: newResolver()}
	client := http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{DialContext: dialer.DialContext}, // no proxy, like the scan
	}
	for range 3 {
		resp, err := client.Get(service)
		if err != nil {
			continue
		}
		var reply struct{ IP string }
		err = json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&reply)
		resp.Body.Close()
		if ip := net.ParseIP(reply.IP); err == nil && ip != nil {
			return ip
		}
	}
	return nil
}