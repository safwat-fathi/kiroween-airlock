package main

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"airlock/internal/policy"
	"airlock/internal/proto"
)

const (
	maxSeedFileBytes  = 2 << 20
	maxSeedTotalBytes = proto.MaxSeedHost
)

var blockedHomeDirs = map[string]struct{}{
	".ssh":                  {},
	".aws":                  {},
	".gnupg":                {},
	".kube":                 {},
	".docker":               {},
	".azure":                {},
	".gcloud":               {},
	".config/gcloud":        {},
	".config/gh":            {},
	".local/share/opencode": {},
	"Library":               {},
}

var claudeAllowedSettingsKeys = []string{
	"permissions",
	"model",
	"theme",
	"effortLevel",
	"modelSettings",
	"advisorModel",
	"attribution",
	"skillOverrides",
}

func buildHomeSeed(ph policy.Phase, setupCfg setupConfig, permit policy.Permit) ([]byte, error) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	var total int64

	addFile := func(name string, body []byte, mode int64) error {
		if int64(len(body)) > maxSeedFileBytes {
			return nil
		}
		if total+int64(len(body)) > maxSeedTotalBytes {
			return errors.New("seed total size limit reached")
		}
		total += int64(len(body))
		if err := tw.WriteHeader(&tar.Header{
			Name:     name,
			Mode:     mode,
			Size:     int64(len(body)),
			Typeflag: tar.TypeReg,
		}); err != nil {
			return err
		}
		_, err := tw.Write(body)
		return err
	}

	if ph == policy.PkgInstall {
		composerCfg := map[string]any{
			"config": map[string]any{
				"secure-http": false,
			},
			"repositories": map[string]any{
				"packagist.org": map[string]any{
					"type": "composer",
					"url":  "http://" + proto.ProxyListen + "/pkg/packagist",
				},
			},
		}
		b, err := json.Marshal(composerCfg)
		if err != nil {
			return nil, err
		}
		if err := addFile(".config/composer/config.json", b, 0o644); err != nil {
			return nil, err
		}
		if err := addFile(".composer/config.json", b, 0o644); err != nil {
			return nil, err
		}
		if err := tw.Close(); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil
	}

	// agent:code seeding.
	claudeJSON := map[string]any{
		"hasCompletedOnboarding": true,
		"installMethod":          "native",
		"autoUpdates":            false,
		"customApiKeyResponses": map[string]any{
			"approved": []string{placeholderKey[len(placeholderKey)-20:]},
		},
		"projects": map[string]any{
			"/workspace": map[string]any{
				"hasTrustDialogAccepted": true,
			},
		},
	}
	if b, err := json.Marshal(claudeJSON); err == nil {
		_ = addFile(".claude.json", b, 0o600)
	}

	home, _ := os.UserHomeDir()
	if home != "" && setupCfg.SeedClaude {
		// airlock:allow-host-fs resolving user home directory for safe preference seeding outside project
		if realHome, err := filepath.EvalSymlinks(home); err == nil {
			claudeDir := filepath.Join(realHome, ".claude")
			// Filtered settings.json
			// airlock:allow-host-fs reading user's ~/.claude/settings.json outside project
			if rawSettings, rerr := os.ReadFile(filepath.Join(claudeDir, "settings.json")); rerr == nil {
				var parsed map[string]any
				if json.Unmarshal(rawSettings, &parsed) == nil {
					filtered := make(map[string]any)
					for _, k := range claudeAllowedSettingsKeys {
						if v, ok := parsed[k]; ok {
							filtered[k] = v
						}
					}
					if len(filtered) > 0 {
						if b, merr := json.Marshal(filtered); merr == nil {
							_ = addFile(".claude/settings.json", b, 0o600)
						}
					}
				}
			}
			// airlock:allow-host-fs reading user's ~/.claude/CLAUDE.md outside project
			if claudeMD, rerr := os.ReadFile(filepath.Join(claudeDir, "CLAUDE.md")); rerr == nil {
				_ = addFile(".claude/CLAUDE.md", claudeMD, 0o644)
			}
			for _, sub := range []string{"skills", "agents", "commands"} {
				seedSafeTree(realHome, filepath.Join(claudeDir, sub), ".claude/"+sub, addFile)
			}
		}
	}

	// OpenCode config pointing enabled providers at Factotum.
	ocProviders := make(map[string]any)
	for _, rt := range permit.ProviderRoutes() {
		baseURL := "http://" + proto.ProxyListen + strings.TrimSuffix(rt.Prefix, "/")
		if rt.Provider == "google" {
			baseURL += "/v1beta"
		} else {
			baseURL += "/v1"
		}
		ocProviders[rt.Provider] = map[string]any{
			"options": map[string]any{
				"baseURL": baseURL,
				"apiKey":  placeholderKey,
			},
		}
	}
	ocCfg := map[string]any{
		"autoupdate": false,
		"share":      "disabled",
		"mcp":        map[string]any{},
		"plugin":     []string{},
		"provider":   ocProviders,
	}
	if b, err := json.Marshal(ocCfg); err == nil {
		_ = addFile(".config/opencode/opencode.json", b, 0o600)
	}
	if home != "" {
		// airlock:allow-host-fs reading user's ~/.config/opencode/AGENTS.md outside project
		if agentsMD, rerr := os.ReadFile(filepath.Join(home, ".config", "opencode", "AGENTS.md")); rerr == nil {
			_ = addFile(".config/opencode/AGENTS.md", agentsMD, 0o644)
		}
	}

	if err := tw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func seedSafeTree(realHome, srcDir, dstPrefix string, addFile func(string, []byte, int64) error) {
	// airlock:allow-host-fs seeding user preferences from ~/.claude outside project directory
	info, err := os.Stat(srcDir)
	if err != nil || !info.IsDir() {
		return
	}
	// airlock:allow-host-fs walking user ~/.claude subdirectories outside project directory
	_ = filepath.WalkDir(srcDir, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return nil
		}
		rel, rerr := filepath.Rel(srcDir, p)
		if rerr != nil || rel == "." {
			return nil
		}
		base := d.Name()
		if _, blocked := blockedHomeDirs[base]; blocked || strings.HasPrefix(base, ".") || base == "node_modules" {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			// airlock:allow-host-fs checking symlink inside user home preference dir stays in realHome
			target, eerr := filepath.EvalSymlinks(p)
			if eerr != nil {
				return nil
			}
			hr, herr := filepath.Rel(realHome, target)
			if herr != nil || strings.HasPrefix(hr, "..") {
				return nil
			}
			// airlock:allow-host-fs stat resolved preference file inside user home
			tinfo, serr := os.Stat(target)
			if serr != nil || tinfo.IsDir() {
				return nil
			}
			// airlock:allow-host-fs reading resolved preference file inside user home
			data, derr := os.ReadFile(target)
			if derr == nil && !isCredentialFilename(base) {
				_ = addFile(dstPrefix+"/"+filepath.ToSlash(rel), data, 0o644)
			}
			return nil
		}
		if d.IsDir() || isCredentialFilename(base) {
			return nil
		}
		// airlock:allow-host-fs reading user preference file outside project directory
		data, rerr := os.ReadFile(p)
		if rerr == nil {
			_ = addFile(dstPrefix+"/"+filepath.ToSlash(rel), data, 0o644)
		}
		return nil
	})
}

func isCredentialFilename(name string) bool {
	lower := strings.ToLower(name)
	for _, ext := range []string{".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".token"} {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	for _, exact := range []string{"auth.json", ".pypirc", ".git-credentials", ".dev.vars", "token.json", "secrets.json", ".netrc", ".npmrc"} {
		if lower == exact {
			return true
		}
	}
	for _, pref := range []string{".env", "id_", "credentials", ".credentials"} {
		if strings.HasPrefix(lower, pref) {
			return true
		}
	}
	return false
}
