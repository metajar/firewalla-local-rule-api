package main

import (
	"flag"
	"fmt"
	"log"
	"os"
)

const version = "0.1.0"

func main() {
	// Subcommand: serve (API server) or direct CLI commands
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	switch os.Args[1] {
	case "serve":
		runServe(os.Args[2:])
	case "list":
		runList(os.Args[2:])
	case "get":
		runGet(os.Args[2:])
	case "pause":
		runPauseResume(os.Args[2:], true)
	case "resume":
		runPauseResume(os.Args[2:], false)
	case "tags":
		runTags(os.Args[2:])
	case "version":
		fmt.Println("fwctl", version)
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n\n", os.Args[1])
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Fprintf(os.Stderr, `fwctl %s - Firewalla policy manager

Usage:
  fwctl serve   [--listen :8080] [--redis localhost:6379]
  fwctl list    [--redis addr] [--paused] [--action block] [--type category] [--app youtube]
  fwctl get     [--redis addr] <pid>
  fwctl pause   [--redis addr] <pid> [pid...]
  fwctl resume  [--redis addr] <pid> [pid...]
  fwctl tags    [--redis addr]
  fwctl version

API endpoints (serve mode):
  GET  /api/v1/health
  GET  /api/v1/policies
  GET  /api/v1/policies?paused=true|false
  GET  /api/v1/policies?action=block
  GET  /api/v1/policies?type=category
  GET  /api/v1/policies?app=youtube
  GET  /api/v1/policies/{pid}
  POST /api/v1/policies/{pid}/pause
  POST /api/v1/policies/{pid}/resume
  POST /api/v1/policies/{pid}/toggle
  GET  /api/v1/tags
`, version)
}

func defaultRedis() string {
	if v := os.Getenv("FWCTL_REDIS"); v != "" {
		return v
	}
	return "localhost:6379"
}

// ---- serve ----

func runServe(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	listen := fs.String("listen", ":8080", "address to listen on")
	redisAddr := fs.String("redis", defaultRedis(), "Redis address")
	fs.Parse(args)

	store := NewPolicyStore(NewRedisClient(*redisAddr))
	srv := NewAPIServer(store, *listen)
	if err := srv.Start(); err != nil {
		log.Fatal(err)
	}
}

// ---- list ----

func runList(args []string) {
	fs := flag.NewFlagSet("list", flag.ExitOnError)
	redisAddr := fs.String("redis", defaultRedis(), "Redis address")
	paused := fs.Bool("paused", false, "show only paused policies")
	active := fs.Bool("active", false, "show only active policies")
	action := fs.String("action", "", "filter by action (block|allow|qos)")
	typ := fs.String("type", "", "filter by type (category|mac|ip|dns)")
	app := fs.String("app", "", "filter by app name")
	fs.Parse(args)

	store := NewPolicyStore(NewRedisClient(*redisAddr))
	policies, err := store.ListPolicies()
	if err != nil {
		log.Fatal(err)
	}

	for _, p := range policies {
		if *paused && !p.Paused {
			continue
		}
		if *active && p.Paused {
			continue
		}
		if *action != "" && p.Action != *action {
			continue
		}
		if *typ != "" && p.Type != *typ {
			continue
		}
		if *app != "" && !containsCI(p.AppName, *app) {
			continue
		}
		status := "active"
		if p.Paused {
			status = "PAUSED"
		}
		fmt.Printf("%-4s  %-8s  %-10s  %-12s  %-8s  %s\n",
			p.PID, status, p.Action, p.Type, p.AppName, p.Summary)
	}
}

// ---- get ----

func runGet(args []string) {
	fs := flag.NewFlagSet("get", flag.ExitOnError)
	redisAddr := fs.String("redis", defaultRedis(), "Redis address")
	fs.Parse(args)

	if fs.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "usage: fwctl get <pid>")
		os.Exit(1)
	}

	store := NewPolicyStore(NewRedisClient(*redisAddr))
	p, err := store.GetPolicy(fs.Arg(0))
	if err != nil {
		log.Fatal(err)
	}

	printPolicy(p)
}

func printPolicy(p Policy) {
	status := "active"
	if p.Paused {
		status = "PAUSED"
	}
	fmt.Printf("PID:       %s\n", p.PID)
	fmt.Printf("Status:    %s\n", status)
	fmt.Printf("Summary:   %s\n", p.Summary)
	fmt.Printf("Action:    %s\n", p.Action)
	fmt.Printf("Type:      %s\n", p.Type)
	fmt.Printf("Target:    %s\n", p.Target)
	fmt.Printf("Direction: %s\n", p.Direction)
	if p.AppName != "" {
		fmt.Printf("App:       %s\n", p.AppName)
	}
	if p.Scope != "" {
		fmt.Printf("Scope:     %s\n", p.Scope)
	}
	if len(p.ScopeDevices) > 0 {
		for _, d := range p.ScopeDevices {
			label := d.MAC
			if d.Name != "" {
				label = d.Name + " (" + d.MAC + ")"
			}
			if d.IP != "" {
				label += " " + d.IP
			}
			fmt.Printf("  Device:  %s\n", label)
		}
	}
	if p.Tag != "" {
		fmt.Printf("Tag:       %s\n", p.Tag)
	}
	if len(p.TagGroups) > 0 {
		for _, g := range p.TagGroups {
			label := g.Ref
			if g.Name != "" {
				label = g.Name + " (" + g.Ref + ")"
			}
			fmt.Printf("  Group:   %s\n", label)
		}
	}
	if p.Purpose != "" {
		fmt.Printf("Purpose:   %s\n", p.Purpose)
	}
	if p.HitCount > 0 {
		fmt.Printf("Hits:      %d\n", p.HitCount)
	}
	if p.Raw != nil {
		fmt.Printf("Extra:\n")
		for k, v := range p.Raw {
			fmt.Printf("  %s: %s\n", k, v)
		}
	}
}

// ---- pause / resume ----

func runPauseResume(args []string, pause bool) {
	fs := flag.NewFlagSet("pause", flag.ExitOnError)
	redisAddr := fs.String("redis", defaultRedis(), "Redis address")
	fs.Parse(args)

	if fs.NArg() == 0 {
		op := "pause"
		if !pause {
			op = "resume"
		}
		fmt.Fprintf(os.Stderr, "usage: fwctl %s <pid> [pid...]\n", op)
		os.Exit(1)
	}

	store := NewPolicyStore(NewRedisClient(*redisAddr))
	op := "Paused"
	if !pause {
		op = "Resumed"
	}

	for _, pid := range fs.Args() {
		var err error
		if pause {
			err = store.PausePolicy(pid)
		} else {
			err = store.ResumePolicy(pid)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "  %-4s  ERROR: %s\n", pid, err)
			continue
		}
		fmt.Printf("  %-4s  %s\n", pid, op)
	}
}

// ---- tags ----

func runTags(args []string) {
	fs := flag.NewFlagSet("tags", flag.ExitOnError)
	redisAddr := fs.String("redis", defaultRedis(), "Redis address")
	fs.Parse(args)

	store := NewPolicyStore(NewRedisClient(*redisAddr))
	tags, err := store.ListTags()
	if err != nil {
		log.Fatal(err)
	}

	for ref, h := range tags {
		name := h["name"]
		if name == "" {
			name = ref
		}
		fmt.Printf("%-40s  %s\n", ref, name)
	}
}

func containsCI(s, substr string) bool {
	sl := len(s)
	subl := len(substr)
	if subl > sl {
		return false
	}
	for i := 0; i <= sl-subl; i++ {
		match := true
		for j := 0; j < subl; j++ {
			a, b := s[i+j], substr[j]
			if a >= 'A' && a <= 'Z' {
				a += 32
			}
			if b >= 'A' && b <= 'Z' {
				b += 32
			}
			if a != b {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}
