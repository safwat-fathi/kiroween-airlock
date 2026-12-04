package main

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"airlock/internal/capfs"
	"airlock/internal/policy"
)

func cmdInit(args []string) int {
	fsFlags := flag.NewFlagSet("init", flag.ContinueOnError)
	project := fsFlags.String("project", ".", "project directory")
	yes := fsFlags.Bool("yes", false, "write airlock.toml without prompting")
	force := fsFlags.Bool("force", false, "overwrite existing airlock.toml")
	regs := fsFlags.String("registries", "", "comma-separated registries to allow (e.g. npm,pypi,packagist)")
	agents := fsFlags.String("agents", "", "comma-separated agents to allow (e.g. claude,opencode)")
	providers := fsFlags.String("providers", "", "comma-separated providers to allow (e.g. anthropic)")
	if err := fsFlags.Parse(args); err != nil {
		return 2
	}
	if !*yes && !isTerminal(os.Stdin) {
		fmt.Fprintln(os.Stderr, "airlock init: pass --yes when stdin is not a terminal")
		return 2
	}
	realProj, err := resolveProjectDir(*project)
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock init: %v\n", err)
		return 1
	}
	root, err := capfs.Open(realProj)
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock init: %v\n", err)
		return 1
	}
	defer root.Close()

	if !*force {
		if _, err := root.Stat("airlock.toml"); err == nil {
			fmt.Fprintln(os.Stderr, "airlock init: airlock.toml already exists (use --force to overwrite)")
			return 1
		}
	}

	var regList []string
	hasRegs := *regs != ""
	if hasRegs {
		regList = splitCSV(*regs)
	} else {
		regList = detectRegistries(root)
		hasRegs = len(regList) > 0
	}

	var buf bytes.Buffer
	buf.WriteString("# Project-local airlock narrowing config (can only remove registries, agents, or providers).\n")
	if hasRegs {
		fmt.Fprintf(&buf, "registries = %s\n", formatTOMLStringList(regList))
	}
	if *agents != "" {
		fmt.Fprintf(&buf, "agents = %s\n", formatTOMLStringList(splitCSV(*agents)))
	}
	if *providers != "" {
		fmt.Fprintf(&buf, "providers = %s\n", formatTOMLStringList(splitCSV(*providers)))
	}

	// Validate generated TOML against the host user's permit before writing.
	base, _, _, err := loadPolicy(realProj, "", root)
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock init: %v\n", err)
		return 1
	}
	if _, err := policy.Narrow(base, buf.Bytes()); err != nil {
		fmt.Fprintf(os.Stderr, "airlock init: invalid narrowing config: %v\n", err)
		return 1
	}

	// Atomic temp file + rename replaces any existing airlock.toml symlink instead of following it.
	// airlock:allow-host-fs atomic CreateTemp+Rename writes project airlock.toml without following symlinks
	tmp, err := os.CreateTemp(realProj, ".airlock-toml-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock init: %v\n", err)
		return 1
	}
	tmpName := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			// airlock:allow-host-fs cleaning up temporary airlock.toml staging file on error
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(buf.Bytes()); err != nil {
		_ = tmp.Close()
		fmt.Fprintf(os.Stderr, "airlock init: %v\n", err)
		return 1
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		fmt.Fprintf(os.Stderr, "airlock init: %v\n", err)
		return 1
	}
	if err := tmp.Close(); err != nil {
		fmt.Fprintf(os.Stderr, "airlock init: %v\n", err)
		return 1
	}
	dst := filepath.Join(realProj, "airlock.toml")
	// airlock:allow-host-fs atomic rename replaces airlock.toml or symlink without following it
	if err := os.Rename(tmpName, dst); err != nil {
		fmt.Fprintf(os.Stderr, "airlock init: %v\n", err)
		return 1
	}
	cleanupTmp = false
	fmt.Printf("wrote %s\n", dst)
	return 0
}

func detectRegistries(root *capfs.Root) []string {
	var regs []string
	hasAny := func(names ...string) bool {
		for _, n := range names {
			if _, err := root.Stat(n); err == nil {
				return true
			}
		}
		return false
	}
	if hasAny("package.json", "pnpm-lock.yaml", "yarn.lock", "package-lock.json") {
		regs = append(regs, "npm")
	}
	if hasAny("requirements.txt", "pyproject.toml", "Pipfile", "setup.py") {
		regs = append(regs, "pypi")
	}
	if hasAny("composer.json", "composer.lock") {
		regs = append(regs, "packagist")
	}
	return regs
}

func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func formatTOMLStringList(items []string) string {
	quoted := make([]string, len(items))
	for i, it := range items {
		quoted[i] = fmt.Sprintf("%q", it)
	}
	return "[" + strings.Join(quoted, ", ") + "]"
}
