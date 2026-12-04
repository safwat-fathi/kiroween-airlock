package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"airlock/internal/capfs"
	"airlock/internal/policy"
	"airlock/internal/proto"
)

func cmdPolicy(args []string) int {
	if len(args) == 0 || args[0] != "check" {
		fmt.Fprintln(os.Stderr, "Usage: airlock policy check --phase <pkg:install|agent:code> [--project DIR] [--permit FILE] <read|write> <path>...")
		return 2
	}
	return cmdPolicyCheck(args[1:])
}

func cmdPolicyCheck(args []string) int {
	fsFlags := flag.NewFlagSet("policy check", flag.ContinueOnError)
	phaseStr := fsFlags.String("phase", "pkg:install", "phase (pkg:install or agent:code)")
	project := fsFlags.String("project", ".", "project directory")
	permitFile := fsFlags.String("permit", "", "permit file path")
	if err := fsFlags.Parse(args); err != nil {
		return 2
	}
	ph, err := policy.ParsePhase(*phaseStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock policy check: %v\n", err)
		return 2
	}
	rest := fsFlags.Args()
	if len(rest) < 2 {
		fmt.Fprintln(os.Stderr, "airlock policy check: expected <read|write> <path>...")
		return 2
	}
	opWord := rest[0]
	var op policy.Op
	switch opWord {
	case "read":
		op = policy.OpRead
	case "write":
		op = policy.OpWrite
	default:
		fmt.Fprintf(os.Stderr, "airlock policy check: operation must be read or write, got %q\n", opWord)
		return 2
	}
	paths := rest[1:]
	for _, p := range paths {
		if strings.HasPrefix(p, "-") {
			fmt.Fprintf(os.Stderr, "airlock policy check: unexpected flag %q after operation\n", p)
			return 2
		}
	}

	realProj, err := resolveProjectDir(*project)
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock policy check: %v\n", err)
		return 2
	}
	root, err := capfs.Open(realProj)
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock policy check: %v\n", err)
		return 2
	}
	defer root.Close()

	permit, opts, _, err := loadPolicy(realProj, *permitFile, root)
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock policy check: %v\n", err)
		return 2
	}
	dec, err := permit.Decider(opts...)
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock policy check: %v\n", err)
		return 2
	}

	exitCode := 0
	for _, raw := range paths {
		v := checkPathVerdict(dec, root, realProj, ph, op, raw)
		fmt.Printf("%s %s %s\n", verdictString(v), opWord, proto.OneLine(raw))
		if v != policy.Allow {
			exitCode = 1
		}
	}
	return exitCode
}

func checkPathVerdict(dec *policy.Decider, root *capfs.Root, realProj string, ph policy.Phase, op policy.Op, raw string) policy.Verdict {
	if raw == "" {
		return policy.Deny
	}
	rel := raw
	if filepath.IsAbs(raw) {
		r, err := filepath.Rel(realProj, raw)
		if err != nil || strings.HasPrefix(r, "..") {
			return policy.Deny
		}
		if r == "." {
			rel = ""
		} else {
			rel = filepath.ToSlash(r)
		}
	}
	for _, seg := range strings.Split(rel, "/") {
		if seg == ".." {
			return policy.Deny
		}
	}
	lexical := dec.Decide(ph, op, rel)
	if lexical == policy.Deny {
		return policy.Deny
	}
	resolved, ok := resolveHostSymlinkRel(root, rel)
	if !ok {
		return policy.Deny
	}
	physical := dec.Decide(ph, op, resolved)
	return stricterVerdict(lexical, physical)
}

// resolveHostSymlinkRel walks rel component-by-component through capfs so dangling/escaping links fail closed.
func resolveHostSymlinkRel(root *capfs.Root, rel string) (string, bool) {
	if rel == "" {
		return "", true
	}
	parts := strings.Split(rel, "/")
	cur := ""
	for i := 0; i < len(parts); i++ {
		if i > 40 {
			return "", false
		}
		seg := parts[i]
		if seg == "" || seg == "." || seg == ".." {
			return "", false
		}
		next := seg
		if cur != "" {
			next = cur + "/" + seg
		}
		info, err := root.Stat(next)
		if err != nil {
			// Absent tail is allowed for lexical check if parent exists/didn't escape.
			cur = next
			continue
		}
		if info.Mode()&os.ModeSymlink == 0 {
			cur = next
			continue
		}
		target, err := root.Readlink(next)
		if err != nil || target == "" || strings.HasPrefix(target, "/") {
			return "", false
		}
		joined := target
		if cur != "" {
			joined = cur + "/" + target
		}
		var resolved []string
		for _, p := range strings.Split(joined, "/") {
			switch p {
			case "", ".":
				return "", false
			case "..":
				if len(resolved) == 0 {
					return "", false
				}
				resolved = resolved[:len(resolved)-1]
			default:
				resolved = append(resolved, p)
			}
		}
		// Replace prefix with resolved components and restart check from the new base.
		rem := parts[i+1:]
		parts = append(resolved, rem...)
		cur = ""
		i = -1
	}
	return cur, true
}

func stricterVerdict(a, b policy.Verdict) policy.Verdict {
	if a == policy.Deny || b == policy.Deny {
		return policy.Deny
	}
	if a == policy.Canary || b == policy.Canary {
		return policy.Canary
	}
	return policy.Allow
}

func verdictString(v policy.Verdict) string {
	switch v {
	case policy.Allow:
		return "allow"
	case policy.Canary:
		return "canary"
	default:
		return "deny"
	}
}
