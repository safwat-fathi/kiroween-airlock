package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/sys/unix"

	"airlock/internal/audit"
	"airlock/internal/capfs"
	"airlock/internal/journal"
	"airlock/internal/policy"
	"airlock/internal/proto"
)

const oNofollowAny = 0x20000000

func resolveProjectDir(projectFlag string) (string, error) {
	if projectFlag == "" {
		projectFlag = "."
	}
	abs, err := filepath.Abs(projectFlag)
	if err != nil {
		return "", err
	}
	// airlock:allow-host-fs resolving project root itself before opening capfs.Root
	realPath, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", err
	}
	return realPath, nil
}

func stateBaseDir() (string, error) {
	if env := os.Getenv("AIRLOCK_STATE"); env != "" {
		return env, nil
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "", errors.New("cannot resolve user home directory for state")
	}
	return filepath.Join(home, ".local", "state", "airlock"), nil
}

func projectStateDir(realProject string) (string, error) {
	base, err := stateBaseDir()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(realProject))
	return filepath.Join(base, hex.EncodeToString(sum[:8])), nil
}

func ensureProjectStateDir(realProject string) (string, error) {
	dir, err := projectStateDir(realProject)
	if err != nil {
		return "", err
	}
	// airlock:allow-host-fs session state directory lives outside the project
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	// airlock:allow-host-fs recording project path metadata inside state directory
	_ = os.WriteFile(filepath.Join(dir, "project.txt"), []byte(realProject+"\n"), 0o600)
	return dir, nil
}

func acquireLock(stateDir string) (*os.File, error) {
	dirFD, err := unix.Open(stateDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open state dir %s: %w", stateDir, err)
	}
	defer unix.Close(dirFD)

	lockPath := filepath.Join(stateDir, "lock")
	fd, err := unix.Openat(dirFD, "lock", unix.O_CREAT|unix.O_RDWR|unix.O_CLOEXEC|oNofollowAny, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock %s: %w", lockPath, err)
	}
	f := os.NewFile(uintptr(fd), lockPath)
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, errors.New("another airlock session is already running on this project")
		}
		return nil, fmt.Errorf("flock %s: %w", lockPath, err)
	}
	return f, nil
}

func listSessions(stateDir string) ([]string, error) {
	sessRoot := filepath.Join(stateDir, "sessions")
	// airlock:allow-host-fs reading host session state directory outside project
	entries, err := os.ReadDir(sessRoot)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, e := range entries {
		if !e.IsDir() || e.Type()&os.ModeSymlink != 0 {
			continue
		}
		ids = append(ids, e.Name())
	}
	sort.Strings(ids)
	return ids, nil
}

func pickSession(stateDir, sessionFlag string) (string, error) {
	if sessionFlag != "" {
		if strings.ContainsRune(sessionFlag, '/') || sessionFlag == "." || sessionFlag == ".." {
			return "", fmt.Errorf("invalid session id %q", sessionFlag)
		}
		p := filepath.Join(stateDir, "sessions", sessionFlag)
		// airlock:allow-host-fs checking session directory outside project
		info, err := os.Lstat(p)
		if err != nil {
			return "", err
		}
		if !info.IsDir() {
			return "", fmt.Errorf("session %q is not a directory", sessionFlag)
		}
		return sessionFlag, nil
	}
	ids, err := listSessions(stateDir)
	if err != nil {
		return "", err
	}
	if len(ids) == 0 {
		return "", errors.New("no sessions found for this project")
	}
	return ids[len(ids)-1], nil
}

func loadPolicy(projectDir, permitFlag string, root *capfs.Root) (policy.Permit, []policy.Option, []string, error) {
	var notices []string
	if root != nil {
		if _, err := root.Stat("permit.toml"); err == nil {
			notices = append(notices, "notice: ignoring project permit.toml (policy comes only from host config or --permit)")
		}
	}

	var doc []byte
	var srcPath string
	if permitFlag != "" {
		srcPath = permitFlag
		// airlock:allow-host-fs explicit --permit path chosen by host user
		b, err := os.ReadFile(permitFlag)
		if err != nil {
			return policy.Permit{}, nil, notices, fmt.Errorf("read permit %q: %w", permitFlag, err)
		}
		doc = b
	} else {
		home, _ := os.UserHomeDir()
		if home != "" {
			userPermit := filepath.Join(home, ".config", "airlock", "permit.toml")
			// airlock:allow-host-fs reading user host permit outside project
			b, err := os.ReadFile(userPermit)
			if err == nil {
				doc = b
				srcPath = userPermit
			} else if !errors.Is(err, fs.ErrNotExist) {
				return policy.Permit{}, nil, notices, fmt.Errorf("read %s: %w", userPermit, err)
			}
		}
	}
	if doc == nil {
		doc = policy.DefaultPermitBytes()
	}

	permit, err := policy.Parse(doc)
	if err != nil {
		return policy.Permit{}, nil, notices, err
	}

	var opts []policy.Option
	if srcPath != "" && projectDir != "" {
		if absPermit, aerr := filepath.Abs(srcPath); aerr == nil {
			if rel, rerr := filepath.Rel(projectDir, absPermit); rerr == nil && rel != "." && !strings.HasPrefix(rel, "..") {
				opts = append(opts, policy.WithProtected(filepath.ToSlash(rel)))
			}
			// airlock:allow-host-fs checking if explicit --permit resolves inside project directory
			if realPermit, eerr := filepath.EvalSymlinks(absPermit); eerr == nil {
				if rel, rerr := filepath.Rel(projectDir, realPermit); rerr == nil && rel != "." && !strings.HasPrefix(rel, "..") {
					opts = append(opts, policy.WithProtected(filepath.ToSlash(rel)))
				}
			}
		}
	}
	return permit, opts, notices, nil
}

func applyProjectNarrowing(root *capfs.Root, base policy.Permit) (policy.Permit, bool, error) {
	data, err := root.BoundedRead("airlock.toml", 64<<10)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return base, false, nil
		}
		return policy.Permit{}, false, fmt.Errorf("read airlock.toml: %w", err)
	}
	narrowed, err := policy.Narrow(base, data)
	if err != nil {
		return policy.Permit{}, false, err
	}
	return narrowed, true, nil
}

func cmdState(args []string) int {
	fsFlags := flag.NewFlagSet("state", flag.ContinueOnError)
	project := fsFlags.String("project", ".", "project directory")
	if err := fsFlags.Parse(args); err != nil {
		return 2
	}
	realProj, err := resolveProjectDir(*project)
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock state: %v\n", err)
		return 1
	}
	dir, err := projectStateDir(realProj)
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock state: %v\n", err)
		return 1
	}
	fmt.Println(dir)
	return 0
}

func cmdDiff(args []string) int {
	fsFlags := flag.NewFlagSet("diff", flag.ContinueOnError)
	project := fsFlags.String("project", ".", "project directory")
	session := fsFlags.String("session", "", "session id")
	full := fsFlags.Bool("full", false, "list individual files inside package output trees")
	if err := fsFlags.Parse(args); err != nil {
		return 2
	}
	realProj, err := resolveProjectDir(*project)
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock diff: %v\n", err)
		return 1
	}
	stateDir, err := projectStateDir(realProj)
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock diff: %v\n", err)
		return 1
	}
	sessID, err := pickSession(stateDir, *session)
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock diff: %v\n", err)
		return 1
	}
	root, err := capfs.Open(realProj)
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock diff: %v\n", err)
		return 1
	}
	defer root.Close()

	permit, _, _, err := loadPolicy(realProj, "", root)
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock diff: %v\n", err)
		return 1
	}
	sessDir := filepath.Join(stateDir, "sessions", sessID)
	j, err := journal.Open(root, sessDir, permit, nil)
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock diff: %v\n", err)
		return 1
	}
	defer j.Close()

	entries, err := j.Diff(journal.DiffOptions{Summarize: !*full})
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock diff: %v\n", err)
		return 1
	}
	for _, entry := range entries {
		switch v := entry.(type) {
		case journal.Summary:
			fmt.Printf("inside %s/: %d added, %d removed, %d renamed, %d other (--full lists them)\n",
				proto.OneLine(v.Tree), v.Added, v.Removed, v.Renamed, v.Other)
		case journal.Item:
			switch v.Kind {
			case journal.KindRenamed:
				fmt.Printf("renamed %s -> %s\n", proto.OneLine(v.Orig), proto.OneLine(v.Path))
			case journal.KindRemoved:
				fmt.Printf("removed %s\n", proto.OneLine(v.Path))
			default:
				fmt.Printf("%s %s\n", v.Kind, proto.OneLine(v.Path))
				if v.Text != "" {
					fmt.Print(proto.SanitizeReview(v.Text))
					if !strings.HasSuffix(v.Text, "\n") {
						fmt.Println()
					}
				}
			}
		}
	}
	return 0
}

func cmdRollback(args []string) int {
	fsFlags := flag.NewFlagSet("rollback", flag.ContinueOnError)
	project := fsFlags.String("project", ".", "project directory")
	session := fsFlags.String("session", "", "session id")
	if err := fsFlags.Parse(args); err != nil {
		return 2
	}
	realProj, err := resolveProjectDir(*project)
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock rollback: %v\n", err)
		return 1
	}
	stateDir, err := ensureProjectStateDir(realProj)
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock rollback: %v\n", err)
		return 1
	}
	lockFile, err := acquireLock(stateDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock rollback: %v\n", err)
		return 1
	}
	defer lockFile.Close()

	sessID, err := pickSession(stateDir, *session)
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock rollback: %v\n", err)
		return 1
	}
	root, err := capfs.Open(realProj)
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock rollback: %v\n", err)
		return 1
	}
	defer root.Close()

	permit, _, _, err := loadPolicy(realProj, "", root)
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock rollback: %v\n", err)
		return 1
	}
	sessDir := filepath.Join(stateDir, "sessions", sessID)
	j, err := journal.Open(root, sessDir, permit, nil)
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock rollback: %v\n", err)
		return 1
	}
	defer j.Close()

	if err := j.Rollback(); err != nil {
		fmt.Fprintf(os.Stderr, "airlock rollback: %v\n", err)
		return 1
	}
	fmt.Printf("rolled back session %s\n", sessID)
	return 0
}

func cmdVerify(args []string) int {
	fsFlags := flag.NewFlagSet("verify", flag.ContinueOnError)
	project := fsFlags.String("project", ".", "project directory")
	session := fsFlags.String("session", "", "session id (default: all)")
	if err := fsFlags.Parse(args); err != nil {
		return 2
	}
	realProj, err := resolveProjectDir(*project)
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock verify: %v\n", err)
		return 1
	}
	stateDir, err := projectStateDir(realProj)
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock verify: %v\n", err)
		return 1
	}

	var ids []string
	if *session != "" {
		id, err := pickSession(stateDir, *session)
		if err != nil {
			fmt.Fprintf(os.Stderr, "airlock verify: %v\n", err)
			return 1
		}
		ids = []string{id}
	} else {
		ids, err = listSessions(stateDir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "airlock verify: %v\n", err)
			return 1
		}
	}
	if len(ids) == 0 {
		fmt.Println("no sessions")
		return 0
	}

	exitCode := 0
	for _, id := range ids {
		auditPath := filepath.Join(stateDir, "sessions", id, "audit.jsonl")
		n, torn, verr := audit.Verify(auditPath)
		if verr != nil {
			fmt.Printf("%s BAD (%v)\n", id, verr)
			exitCode = 1
			continue
		}
		if torn {
			fmt.Printf("%s ok (%d records, torn tail)\n", id, n)
		} else {
			fmt.Printf("%s ok (%d records)\n", id, n)
		}
	}
	return exitCode
}
