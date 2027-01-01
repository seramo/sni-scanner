package main

import (
	"cmp"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"text/tabwriter"
	"time"
)

type report struct {
	total, checked int // targets
	start          time.Time
	working        [][]result // working IPs of each working target, fastest first
	failed         []result   // one per failed target
}

func (r *report) add(ips []result) {
	r.checked++
	working := slices.DeleteFunc(slices.Clone(ips), func(res result) bool { return len(res.open) == 0 })
	if len(working) == 0 {
		r.failed = append(r.failed, ips[0])
		return
	}
	slices.SortFunc(working, func(a, b result) int { return cmp.Compare(a.latency, b.latency) })
	r.working = append(r.working, working)
}

func (r *report) progress() {
	r.status(fmt.Sprintf("%d/%d checked, %d working", r.checked, r.total, len(r.working)))
}

// status replaces the current line, padded to cover the previous text.
func (r *report) status(text string) {
	if isTerminal(os.Stdout) {
		fmt.Printf("\r%-40s\r%s", "", text)
	}
}

// finish prints the report and saves it with every failed address listed.
func (r *report) finish(output string) error {
	r.status("")
	fmt.Print(r.text(false))
	if r.checked == 0 {
		return nil
	}
	if err := os.WriteFile(output, []byte(r.text(true)), 0o644); err != nil {
		return err
	}
	fmt.Println("Saved to", output)
	return nil
}

func (r *report) text(full bool) string {
	end := "Done"
	if r.checked < r.total {
		end = fmt.Sprintf("Stopped at %d of %d", r.checked, r.total)
	}
	text := fmt.Sprintf("Working (%d)\n%s\n", len(r.working), r.workingTable())
	if len(r.failed) > 0 {
		text += fmt.Sprintf("Not working (%d)\n%s\n", len(r.failed), r.failedTable(full))
	}
	return text + fmt.Sprintf("%s in %s, %s\n", end, time.Since(r.start).Round(time.Second), r.start.Format("2006-01-02 15:04"))
}

// workingTable groups the working IPs by address, fastest first.
func (r *report) workingTable() string {
	if len(r.working) == 0 {
		return ""
	}
	slices.SortFunc(r.working, func(a, b []result) int { return cmp.Compare(a[0].latency, b[0].latency) })
	addressWidth, ipWidth := len("ADDRESS"), len("IP")
	for _, ips := range r.working {
		addressWidth = max(addressWidth, len(ips[0].target))
		for _, res := range ips {
			ipWidth = max(ipWidth, len(res.ip))
		}
	}
	var text strings.Builder
	line := func(address, ip, latency, ports string) {
		fmt.Fprintf(&text, "%-*s  %-*s  %-6s  %s\n", addressWidth, address, ipWidth, ip, latency, ports)
	}
	line("ADDRESS", "IP", "TIME", "PORTS")
	for _, ips := range r.working {
		text.WriteString("\n")
		address := ips[0].target
		for _, res := range ips {
			line(address, res.ip, fmt.Sprintf("%dms", res.latency.Milliseconds()), strings.Join(res.open, " "))
			address = "" // once per group
		}
	}
	return text.String()
}

// failedTable counts the reasons of a long list, unless full is set.
func (r *report) failedTable(full bool) string {
	var text strings.Builder
	table := tabwriter.NewWriter(&text, 0, 0, 2, ' ', 0)
	if full || len(r.failed) <= 10 {
		for _, res := range r.failed {
			fmt.Fprintf(table, "%s\t%s\n", res.target, res.reason)
		}
	} else {
		counts := map[string]int{}
		for _, res := range r.failed {
			counts[res.reason]++
		}
		for _, reason := range slices.Sorted(maps.Keys(counts)) {
			fmt.Fprintf(table, "%s\t%d\n", reason, counts[reason])
		}
	}
	table.Flush()
	return text.String()
}