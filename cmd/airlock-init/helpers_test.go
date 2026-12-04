package main

import (
	"archive/tar"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"

	"airlock/internal/proto"
)

func TestCmdlineHelpers(t *testing.T) {
	cmd := "console=hvc0 rdinit=/init quiet airlock.rootfs airlock.run airlock.cache=loose airlock.msize=262144"
	if !cmdlineHas(cmd, "airlock.rootfs") || !cmdlineHas(cmd, "airlock.run") {
		t.Fatalf("expected flags in cmdline")
	}
	if cmdlineHas(cmd, "airlock.clone") {
		t.Fatalf("unexpected airlock.clone")
	}
	if v, ok := cmdlineValue(cmd, "airlock.cache"); !ok || v != "loose" {
		t.Fatalf("airlock.cache = (%q, %v)", v, ok)
	}
	if v, ok := cmdlineValue(cmd, "airlock.msize"); !ok || v != "262144" {
		t.Fatalf("airlock.msize = (%q, %v)", v, ok)
	}
	if _, ok := cmdlineValue(cmd, "missing"); ok {
		t.Fatalf("unexpected match for missing key")
	}
}

func TestLookPathIn(t *testing.T) {
	rootfs := t.TempDir()
	binDir := filepath.Join(rootfs, "usr", "local", "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(binDir, "pnpm")
	if err := os.WriteFile(exe, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/usr/local/bin/pnpm", filepath.Join(binDir, "pn")); err != nil {
		t.Fatal(err)
	}

	got, err := lookPathIn(rootfs, "pnpm", "")
	if err != nil || got != "/usr/local/bin/pnpm" {
		t.Fatalf("lookPathIn(pnpm) = (%q, %v)", got, err)
	}
	got, err = lookPathIn(rootfs, "pn", "/usr/local/bin:/bin")
	if err != nil || got != "/usr/local/bin/pn" {
		t.Fatalf("lookPathIn(pn symlink) = (%q, %v)", got, err)
	}
	got, err = lookPathIn(rootfs, "/usr/local/bin/pnpm", "")
	if err != nil || got != "/usr/local/bin/pnpm" {
		t.Fatalf("lookPathIn(abs) = (%q, %v)", got, err)
	}
	if _, err := lookPathIn(rootfs, "nonexistent", ""); err == nil {
		t.Fatalf("expected error for missing binary")
	}
}

func TestMapToEnviron(t *testing.T) {
	got := mapToEnviron(map[string]string{"Z": "1", "A": "2"})
	want := []string{"A=2", "Z=1"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("mapToEnviron = %v, want %v", got, want)
	}
	if got := mapToEnviron(nil); got != nil {
		t.Fatalf("expected nil for empty env, got %v", got)
	}
}

func TestFrameWriterAndSendExit(t *testing.T) {
	var buf bytes.Buffer
	var mu sync.Mutex
	fw := &frameWriter{mu: &mu, w: &buf, t: proto.FrameType('O')}
	big := bytes.Repeat([]byte("a"), proto.MaxFrame+17)
	n, err := fw.Write(big)
	if err != nil || n != len(big) {
		t.Fatalf("frameWriter.Write = (%d, %v)", n, err)
	}
	if err := sendExit(&buf, &mu, 42); err != nil {
		t.Fatalf("sendExit: %v", err)
	}

	var got bytes.Buffer
	var exitCode int32
	for {
		ft, payload, rerr := proto.ReadFrame(&buf)
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			t.Fatalf("ReadFrame: %v", rerr)
		}
		switch ft {
		case proto.FrameType('O'):
			got.Write(payload)
		case proto.FrameType('X'):
			exitCode = int32(binary.BigEndian.Uint32(payload))
		default:
			t.Fatalf("unexpected frame %q", ft)
		}
	}
	if !bytes.Equal(got.Bytes(), big) {
		t.Fatalf("payload mismatch")
	}
	if exitCode != 42 {
		t.Fatalf("exitCode = %d, want 42", exitCode)
	}
}

func buildTarStream(t *testing.T, entries []struct {
	name string
	body []byte
	typ  byte
	link string
}) []byte {
	t.Helper()
	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	for _, e := range entries {
		hdr := &tar.Header{
			Name:     e.name,
			Mode:     0o644,
			Size:     int64(len(e.body)),
			Typeflag: e.typ,
			Linkname: e.link,
		}
		if e.typ == tar.TypeDir {
			hdr.Mode = 0o755
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if len(e.body) > 0 {
			if _, err := tw.Write(e.body); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return tarBuf.Bytes()
}

func packSeedFrames(t *testing.T, raw []byte) []byte {
	t.Helper()
	var frames bytes.Buffer
	if err := proto.WriteFrame(&frames, proto.FrameType('S'), raw); err != nil {
		t.Fatal(err)
	}
	return frames.Bytes()
}

func TestReceiveSeed(t *testing.T) {
	raw := buildTarStream(t, []struct {
		name string
		body []byte
		typ  byte
		link string
	}{
		{name: ".claude", typ: tar.TypeDir},
		{name: ".claude/CLAUDE.md", body: []byte("# hi\n"), typ: tar.TypeReg},
	})
	home := t.TempDir()
	if err := receiveSeed(bytes.NewReader(packSeedFrames(t, raw)), home, int64(len(raw))); err != nil {
		t.Fatalf("receiveSeed valid: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(home, ".claude", "CLAUDE.md"))
	if err != nil || string(got) != "# hi\n" {
		t.Fatalf("seeded file = (%q, %v)", got, err)
	}

	// Escaping path rejected.
	badEscape := buildTarStream(t, []struct {
		name string
		body []byte
		typ  byte
		link string
	}{
		{name: "../escape", body: []byte("x"), typ: tar.TypeReg},
	})
	if err := receiveSeed(bytes.NewReader(packSeedFrames(t, badEscape)), t.TempDir(), int64(len(badEscape))); err == nil {
		t.Fatalf("expected error for escaping seed path")
	}

	// Symlink entry rejected.
	badLink := buildTarStream(t, []struct {
		name string
		body []byte
		typ  byte
		link string
	}{
		{name: "link", typ: tar.TypeSymlink, link: "/etc/passwd"},
	})
	if err := receiveSeed(bytes.NewReader(packSeedFrames(t, badLink)), t.TempDir(), int64(len(badLink))); err == nil {
		t.Fatalf("expected error for symlink seed entry")
	}

	// Existing symlink target at destination rejected via O_NOFOLLOW.
	linkHome := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(outside, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(linkHome, "CLAUDE.md")); err != nil {
		t.Fatal(err)
	}
	overLink := buildTarStream(t, []struct {
		name string
		body []byte
		typ  byte
		link string
	}{
		{name: "CLAUDE.md", body: []byte("pwnd"), typ: tar.TypeReg},
	})
	if err := receiveSeed(bytes.NewReader(packSeedFrames(t, overLink)), linkHome, int64(len(overLink))); err == nil {
		t.Fatalf("expected error overwriting symlink")
	}

	// Over-limit rejected.
	if err := receiveSeed(bytes.NewReader(nil), t.TempDir(), proto.MaxSeedGuest+1); err == nil {
		t.Fatalf("expected error for oversized seed")
	}
}
