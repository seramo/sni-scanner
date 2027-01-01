package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
	"unicode"
)

// readTargets takes addresses from the command line, a file or the keyboard.
func readTargets(file string, args []string) ([]string, error) {
	var text string
	var err error
	if len(args) > 0 {
		text = strings.Join(args, "\n")
	} else {
		var data []byte
		data, err = os.ReadFile(file)
		text = string(data)
		if errors.Is(err, os.ErrNotExist) && file == defaultTargets {
			text, err = askTargets()
		}
	}
	if err != nil {
		return nil, err
	}
	if strings.Contains(text, "\x00") {
		return nil, fmt.Errorf("%s is not plain text, save it as UTF-8", file)
	}
	targets := parseTargets(text)
	if len(targets) == 0 {
		return nil, errors.New("no addresses given")
	}
	return targets, nil
}

func askTargets() (string, error) {
	if !isTerminal(os.Stdin) {
		data, err := io.ReadAll(os.Stdin)
		return string(data), err
	}
	fmt.Println("Enter domains or IPs, then press Enter on an empty line:")
	var lines []string
	for {
		line, open := <-inputLines()
		if line == "" && len(lines) > 0 {
			// A pasted list may contain empty lines, so stop only if nothing follows
			select {
			case line, open = <-inputLines():
			case <-time.After(200 * time.Millisecond):
				open = false
			}
		}
		lines = append(lines, line)
		if !open {
			return strings.Join(lines, "\n"), nil
		}
	}
}

// inputLines delivers the lines typed by the user.
var inputLines = sync.OnceValue(func() <-chan string {
	lines := make(chan string)
	go func() {
		defer close(lines)
		for input := bufio.NewScanner(os.Stdin); input.Scan(); {
			lines <- strings.TrimSpace(input.Text())
		}
	}()
	return lines
})

func isTerminal(f *os.File) bool {
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

// parseTargets returns the unique hosts in text, separated by spaces, commas or lines.
func parseTargets(text string) []string {
	text = strings.TrimPrefix(text, "\ufeff") // added by Windows Notepad
	var targets []string
	seen := map[string]bool{}
	for line := range strings.Lines(text) {
		line, _, _ = strings.Cut(line, "#")
		for word := range strings.FieldsFuncSeq(line, isSeparator) {
			host := strings.ToLower(hostOf(word))
			// Times and ports in a saved result are not addresses
			if strings.ContainsAny(host, ".:") && !seen[host] {
				seen[host] = true
				targets = append(targets, host)
			}
		}
	}
	return targets
}

func isSeparator(r rune) bool {
	return unicode.IsSpace(r) || strings.ContainsRune(",;،؛", r)
}

// hostOf accepts links and host:port as well.
func hostOf(address string) string {
	if u, err := url.Parse(address); err == nil && u.Hostname() != "" {
		return u.Hostname()
	}
	if host, _, err := net.SplitHostPort(address); err == nil {
		return host
	}
	return strings.TrimSuffix(address, "/")
}