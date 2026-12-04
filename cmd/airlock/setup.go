package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"airlock/internal/policy"
)

type setupConfig struct {
	Languages     []string `toml:"languages"`
	Agents        []string `toml:"agents"`
	Providers     []string `toml:"providers"`
	CanaryInstall string   `toml:"canary_install"`
	CanaryAgent   string   `toml:"canary_agent"`
	CPUs          uint     `toml:"cpus"`
	MemMiB        uint64   `toml:"mem_mib"`
	TTL           string   `toml:"ttl"`
	DiskGB        int      `toml:"disk_gb"`
	SeedClaude    bool     `toml:"seed_claude"`
}

func defaultSetupConfig() setupConfig {
	return setupConfig{
		Languages:     []string{"node"},
		Agents:        []string{"claude"},
		Providers:     []string{"anthropic"},
		CanaryInstall: "kill",
		CanaryAgent:   "alert",
		CPUs:          4,
		MemMiB:        2048,
		DiskGB:        6,
		SeedClaude:    true,
	}
}

func loadSetupConfig() setupConfig {
	cfg := defaultSetupConfig()
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return cfg
	}
	p := filepath.Join(home, ".config", "airlock", "setup.toml")
	// airlock:allow-host-fs reading host user setup.toml outside project
	data, err := os.ReadFile(p)
	if err != nil {
		return cfg
	}
	dec := toml.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var parsed setupConfig
	if dec.Decode(&parsed) != nil {
		return cfg
	}
	if parsed.CPUs > 0 {
		cfg.CPUs = parsed.CPUs
	}
	if parsed.MemMiB >= 256 {
		cfg.MemMiB = parsed.MemMiB
	}
	if parsed.TTL != "" {
		cfg.TTL = parsed.TTL
	}
	if parsed.DiskGB >= 3 {
		cfg.DiskGB = parsed.DiskGB
	}
	cfg.SeedClaude = parsed.SeedClaude
	if parsed.Languages != nil {
		cfg.Languages = parsed.Languages
	}
	if parsed.Agents != nil {
		cfg.Agents = parsed.Agents
	}
	if parsed.Providers != nil {
		cfg.Providers = parsed.Providers
	}
	return cfg
}

// trustedPath drops relative/empty/".."/package-output entries before shelling out during setup.
func trustedPath(rawPath string) string {
	var clean []string
	for _, entry := range strings.Split(rawPath, ":") {
		if entry == "" || !filepath.IsAbs(entry) || hasDotDotSegment(entry) {
			continue
		}
		cleaned := filepath.Clean(entry)
		if hasPkgOutputSegment(cleaned) {
			continue
		}
		// airlock:allow-host-fs checking PATH entry outside project for symlink into package-output trees
		if resolved, err := filepath.EvalSymlinks(cleaned); err == nil {
			if hasPkgOutputSegment(resolved) {
				continue
			}
		}
		clean = append(clean, cleaned)
	}
	if len(clean) == 0 {
		return "/usr/bin:/bin"
	}
	return strings.Join(clean, ":")
}

func hasDotDotSegment(p string) bool {
	for _, seg := range strings.Split(filepath.ToSlash(p), "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func hasPkgOutputSegment(absPath string) bool {
	for _, seg := range strings.Split(filepath.ToSlash(absPath), "/") {
		if seg == "" {
			continue
		}
		canon, err := policy.Canonical(seg)
		if err != nil {
			return true
		}
		if canon == "node_modules" || canon == "vendor" || canon == ".venv" {
			return true
		}
	}
	return false
}

func findAirlockRepo(repoFlag string) (string, error) {
	var candidates []string
	if repoFlag != "" {
		candidates = append(candidates, repoFlag)
	} else {
		if cwd, err := os.Getwd(); err == nil {
			candidates = append(candidates, cwd)
		}
		if exe, err := os.Executable(); err == nil {
			// airlock:allow-host-fs resolving executable location for airlock repo root
			if realExe, rerr := filepath.EvalSymlinks(exe); rerr == nil {
				exe = realExe
			}
			candidates = append(candidates, filepath.Join(filepath.Dir(exe), ".."))
		}
	}
	for _, dir := range candidates {
		marker := filepath.Join(dir, "image", "build-rootfs.py")
		// airlock:allow-host-fs checking repo marker outside project under test
		if _, err := os.Stat(marker); err == nil {
			return dir, nil
		}
	}
	return "", errors.New("cannot locate airlock repository (pass --repo DIR)")
}

func cmdSetup(args []string) int {
	def := defaultSetupConfig()
	fsFlags := flag.NewFlagSet("setup", flag.ContinueOnError)
	yes := fsFlags.Bool("yes", false, "apply configuration without prompting")
	dryRun := fsFlags.Bool("dry-run", false, "print generated configs and build plan without changing files")
	repoFlag := fsFlags.String("repo", "", "path to airlock repository")
	binDir := fsFlags.String("bin", "", "install binary dir (default ~/.local/bin)")
	dataDir := fsFlags.String("data", "", "install guest asset dir (default ~/.local/share/airlock)")
	langFlag := fsFlags.String("lang", strings.Join(def.Languages, ","), "comma-separated languages (node,python,php)")
	agentFlag := fsFlags.String("agent", strings.Join(def.Agents, ","), "comma-separated agents (claude,opencode)")
	provFlag := fsFlags.String("provider", strings.Join(def.Providers, ","), "comma-separated providers")
	cpus := fsFlags.Uint("cpus", def.CPUs, "default VM vCPUs")
	mem := fsFlags.Uint64("mem", def.MemMiB, "default VM memory in MiB")
	diskGB := fsFlags.Int("disk-gb", def.DiskGB, "rootfs image size in GiB (min 3)")
	ttl := fsFlags.String("ttl", def.TTL, "default session TTL")
	seedClaude := fsFlags.Bool("seed-claude", def.SeedClaude, "seed safe ~/.claude preferences")
	if err := fsFlags.Parse(args); err != nil {
		return 2
	}
	if !*yes && !*dryRun && !isTerminal(os.Stdin) {
		fmt.Fprintln(os.Stderr, "airlock setup: pass --yes or --dry-run when stdin is not a terminal")
		return 2
	}
	if *diskGB < 3 {
		fmt.Fprintln(os.Stderr, "airlock setup: --disk-gb must be at least 3")
		return 2
	}

	cfg := setupConfig{
		Languages:     splitCSV(*langFlag),
		Agents:        splitCSV(*agentFlag),
		Providers:     splitCSV(*provFlag),
		CanaryInstall: "kill",
		CanaryAgent:   "alert",
		CPUs:          *cpus,
		MemMiB:        *mem,
		TTL:           *ttl,
		DiskGB:        *diskGB,
		SeedClaude:    *seedClaude,
	}

	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		fmt.Fprintln(os.Stderr, "airlock setup: cannot resolve user home directory")
		return 1
	}
	if *binDir == "" {
		*binDir = filepath.Join(home, ".local", "bin")
	}
	if *dataDir == "" {
		*dataDir = filepath.Join(home, ".local", "share", "airlock")
	}

	// Build permit from DefaultPermitBytes and verify round-trip.
	permit, err := policy.Parse(policy.DefaultPermitBytes())
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock setup: parse default permit: %v\n", err)
		return 1
	}
	permitBytes, err := policy.Print(permit)
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock setup: print permit: %v\n", err)
		return 1
	}
	var setupBuf bytes.Buffer
	if err := toml.NewEncoder(&setupBuf).Encode(cfg); err != nil {
		fmt.Fprintf(os.Stderr, "airlock setup: encode setup.toml: %v\n", err)
		return 1
	}

	if *dryRun {
		fmt.Println("# ~/.config/airlock/setup.toml")
		fmt.Print(setupBuf.String())
		fmt.Println("# ~/.config/airlock/permit.toml (validated)")
		fmt.Printf("# (%d bytes)\n", len(permitBytes))
		fmt.Printf("# make rootfs SIZE_GB=%d && make install BIN=%s DATA=%s\n", cfg.DiskGB, *binDir, *dataDir)
		return 0
	}

	confDir := filepath.Join(home, ".config", "airlock")
	// airlock:allow-host-fs creating ~/.config/airlock outside any project
	if err := os.MkdirAll(confDir, 0o700); err != nil {
		fmt.Fprintf(os.Stderr, "airlock setup: %v\n", err)
		return 1
	}
	setupPath := filepath.Join(confDir, "setup.toml")
	// airlock:allow-host-fs writing ~/.config/airlock/setup.toml outside any project
	if err := os.WriteFile(setupPath, setupBuf.Bytes(), 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "airlock setup: %v\n", err)
		return 1
	}
	permitPath := filepath.Join(confDir, "permit.toml")
	// airlock:allow-host-fs checking existing ~/.config/airlock/permit.toml outside project
	if _, err := os.Stat(permitPath); errors.Is(err, fs.ErrNotExist) {
		// airlock:allow-host-fs writing initial ~/.config/airlock/permit.toml outside project
		if werr := os.WriteFile(permitPath, policy.DefaultPermitBytes(), 0o600); werr != nil {
			fmt.Fprintf(os.Stderr, "airlock setup: %v\n", werr)
			return 1
		}
	}

	repoDir, err := findAirlockRepo(*repoFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock setup: %v\n", err)
		return 1
	}

	cleanEnv := append(os.Environ(), "PATH="+trustedPath(os.Getenv("PATH")))
	makeBin := "/usr/bin/make"
	pkgs := buildPackageList(cfg.Languages)
	sizeArg := fmt.Sprintf("SIZE_GB=%d", cfg.DiskGB)
	pkgsArg := "PKGS=" + strings.Join(pkgs, " ")

	for _, makeArgs := range [][]string{
		{"rootfs", sizeArg, pkgsArg},
		{"install", "BIN=" + *binDir, "DATA=" + *dataDir},
	} {
		cmd := exec.Command(makeBin, makeArgs...)
		cmd.Dir = repoDir
		cmd.Env = cleanEnv
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			fmt.Fprintf(os.Stderr, "airlock setup: make %s failed: %v\n", makeArgs[0], err)
			return 1
		}
	}
	fmt.Printf("setup complete (%s, %s)\n", setupPath, permitPath)
	return 0
}

func buildPackageList(langs []string) []string {
	pkgs := []string{"git", "ripgrep", "bash", "grep", "findutils", "diffutils"}
	seen := map[string]struct{}{}
	for _, p := range pkgs {
		seen[p] = struct{}{}
	}
	add := func(list ...string) {
		for _, p := range list {
			if _, ok := seen[p]; !ok {
				seen[p] = struct{}{}
				pkgs = append(pkgs, p)
			}
		}
	}
	for _, l := range langs {
		switch l {
		case "node":
			add("nodejs", "npm")
		case "python":
			add("python3", "py3-pip")
		case "php":
			add("composer", "php85-dom", "php85-xml", "php85-simplexml", "php85-xmlwriter",
				"php85-tokenizer", "php85-fileinfo", "php85-ctype", "php85-pdo", "php85-session", "php85-intl")
		}
	}
	return pkgs
}
