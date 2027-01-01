package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	defaultTargets = "targets.txt"
	connections    = 100 // at the same time; more makes weak networks drop some
)

var version = "dev" // set by the release build

func main() {
	err := run()
	if err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
	}
	if runtime.GOOS == "windows" && len(os.Args) == 1 { // a double click: keep the window open
		fmt.Print("\nPress Enter to close")
		<-inputLines()
	}
	if err != nil {
		os.Exit(1)
	}
}

func run() error {
	targetsFile := flag.String("targets", defaultTargets, "`file` with domains and IPs")
	resultFile := flag.String("result", "result.txt", "`file` to save the result")
	sni := flag.String("sni", "www.cloudflare.com", "`domain` to test IPs with")
	ip := flag.String("ip", "auto", "your public `IP`, to find addresses that change it")
	timeout := flag.Int("timeout", 2, "`seconds` to wait for a reply")
	retry := flag.Int("retry", 1, "`times` to retry a failed port")
	showVersion := flag.Bool("version", false, "show the version")

	flag.Usage = func() {
		fmt.Fprintln(flag.CommandLine.Output(), "Usage: sni-scanner [options] [address ...]")
		flag.VisitAll(func(f *flag.Flag) {
			value, usage := flag.UnquoteUsage(f)
			if value != "" {
				usage += " (default " + f.DefValue + ")"
			}
			fmt.Fprintf(flag.CommandLine.Output(), "  %-19s %s\n", "--"+f.Name+" "+value, usage)
		})
	}
	flag.Parse()
	if *showVersion {
		fmt.Println("sni-scanner", version)
		return nil
	}

	if *timeout < 1 || *retry < 0 {
		return errors.New("--timeout must be 1 or more, --retry 0 or more")
	}
	if filepath.Clean(*targetsFile) == filepath.Clean(*resultFile) {
		return errors.New("--targets and --result must be different files")
	}
	for _, arg := range flag.Args() {
		if strings.HasPrefix(arg, "-") {
			return fmt.Errorf("put %s before the addresses", arg)
		}
	}
	var userIP net.IP
	if *ip != "auto" {
		if userIP = net.ParseIP(*ip); userIP == nil {
			return fmt.Errorf("--ip %s is not an IP", *ip)
		}
	}
	targets, err := readTargets(*targetsFile, flag.Args())
	if err != nil {
		return err
	}

	if userIP == nil {
		fmt.Println("Finding your IP...")
		userIP = findUserIP(userIPService)
	}
	if userIP != nil {
		fmt.Printf("Your IP: %s\n\n", userIP)
	} else {
		fmt.Print("Your IP: not found, so IP changes are not checked. Use --ip to set it.\n\n")
	}

	s := &scanner{
		userIP:   userIP,
		ports:    cdnPorts,
		sni:      hostOf(*sni),
		timeout:  time.Duration(*timeout) * time.Second,
		attempts: *retry + 1,
		slots:    make(chan struct{}, connections),
	}
	r := &report{total: len(targets), start: time.Now()}

	// Ctrl+C ends the scan and shows what was found so far
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	results := s.scan(targets)
	for {
		r.progress()
		select {
		case ips, open := <-results:
			if !open {
				return r.finish(*resultFile)
			}
			r.add(ips)
		case <-ctx.Done():
			return r.finish(*resultFile)
		}
	}
}