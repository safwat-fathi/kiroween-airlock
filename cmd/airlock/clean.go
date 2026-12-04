package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
)

func cmdClean(args []string) int {
	fsFlags := flag.NewFlagSet("clean", flag.ContinueOnError)
	project := fsFlags.String("project", ".", "project directory")
	keep := fsFlags.Int("keep", 5, "number of newest sessions to keep (min 1)")
	yes := fsFlags.Bool("yes", false, "delete old session directories (dry-run without --yes)")
	if err := fsFlags.Parse(args); err != nil {
		return 2
	}
	if *keep < 1 {
		fmt.Fprintln(os.Stderr, "airlock clean: --keep must be at least 1")
		return 2
	}
	realProj, err := resolveProjectDir(*project)
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock clean: %v\n", err)
		return 1
	}
	stateDir, err := projectStateDir(realProj)
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock clean: %v\n", err)
		return 1
	}
	// airlock:allow-host-fs checking if host state dir exists without creating it
	if _, err := os.Stat(stateDir); err != nil {
		fmt.Println("no state directory")
		return 0
	}
	lockFile, err := acquireLock(stateDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock clean: %v\n", err)
		return 1
	}
	defer lockFile.Close()

	ids, err := listSessions(stateDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock clean: %v\n", err)
		return 1
	}
	if len(ids) <= *keep {
		fmt.Printf("nothing to clean (%d session(s), keeping %d)\n", len(ids), *keep)
		return 0
	}

	victims := ids[:len(ids)-*keep]
	for _, id := range victims {
		p := filepath.Join(stateDir, "sessions", id)
		if !*yes {
			fmt.Printf("would remove %s\n", id)
			continue
		}
		// airlock:allow-host-fs removing old session state outside project directory
		if err := os.RemoveAll(p); err != nil {
			fmt.Fprintf(os.Stderr, "airlock clean %s: %v\n", id, err)
			return 1
		}
		fmt.Printf("removed %s\n", id)
	}
	return 0
}
