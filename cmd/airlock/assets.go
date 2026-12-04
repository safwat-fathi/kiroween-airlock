package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

var requiredAssets = []string{"Image", "initramfs.gz", "rootfs.img"}

// resolveAssets finds guest boot assets from $AIRLOCK_HOME, ~/.local/share/airlock, or <exe>/../image/cache.
// It never searches the current working directory.
func resolveAssets() (string, error) {
	if env := os.Getenv("AIRLOCK_HOME"); env != "" {
		if err := checkAssetsDir(env); err != nil {
			return "", fmt.Errorf("AIRLOCK_HOME %q: %w", env, err)
		}
		return env, nil
	}
	var candidates []string
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		candidates = append(candidates, filepath.Join(home, ".local", "share", "airlock"))
	}
	if exe, err := os.Executable(); err == nil {
		// airlock:allow-host-fs resolving executable location for sibling image/cache, never project files
		if realExe, rerr := filepath.EvalSymlinks(exe); rerr == nil {
			exe = realExe
		}
		candidates = append(candidates, filepath.Join(filepath.Dir(exe), "..", "image", "cache"))
	}
	for _, dir := range candidates {
		if err := checkAssetsDir(dir); err == nil {
			return dir, nil
		}
	}
	return "", errors.New("guest assets (Image, initramfs.gz, rootfs.img) not found; run `airlock setup` or set AIRLOCK_HOME")
}

func checkAssetsDir(dir string) error {
	for _, name := range requiredAssets {
		p := filepath.Join(dir, name)
		// airlock:allow-host-fs checking host guest asset files outside project directory
		info, err := os.Stat(p)
		if err != nil {
			return err
		}
		if info.IsDir() {
			return fmt.Errorf("%s is a directory", p)
		}
	}
	return nil
}
