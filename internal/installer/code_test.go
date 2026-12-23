// Copyright (c) 2026 anonysec
// SPDX-License-Identifier: MIT

package installer

import (
	"archive/tar"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
)

func TestSnapshotCodeCarriesVersionAndMode(t *testing.T) {
	root := t.TempDir()
	app := filepath.Join(root, "ovnode")
	if err := os.MkdirAll(app, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(app, "VERSION"), []byte("2.0.22\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(app, "ovnode-server"), []byte("bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	snap, err := SnapshotCode(app, filepath.Join(root, "backups"), "node")
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(snap)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	modes := map[string]int64{}
	for {
		hdr, err := tr.Next()
		if err != nil {
			break
		}
		modes[hdr.Name] = hdr.Mode
	}
	if modes["ovnode/VERSION"] == 0 {
		t.Fatalf("snapshot missing ovnode/VERSION: %v", modes)
	}
	if modes["ovnode/ovnode-server"]&0o111 == 0 {
		t.Fatalf("binary lost its executable bit: %o", modes["ovnode/ovnode-server"])
	}
}

// Each app tree keeps its own two snapshots; `ovnode` is a prefix of `ovnode-b`.
func TestSnapshotCodePrunesOnlyItsOwnTree(t *testing.T) {
	root := t.TempDir()
	backups := filepath.Join(root, "backups")
	for _, dir := range []string{"ovnode", "ovnode-b", "backups"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{
		"node-code-ovnode-20250101-000000", "node-code-ovnode-20250102-000000",
		"node-code-ovnode-b-20240101-000000", "node-code-ovnode-b-20240102-000000",
	} {
		if err := os.WriteFile(filepath.Join(backups, name+".tar.gz"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := SnapshotCode(filepath.Join(root, "ovnode"), backups, "node"); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{
		"node-code-ovnode-20250101-000000": false, "node-code-ovnode-20250102-000000": true,
		"node-code-ovnode-b-20240101-000000": true, "node-code-ovnode-b-20240102-000000": true,
	} {
		if _, err := os.Stat(filepath.Join(backups, name+".tar.gz")); (err == nil) != want {
			t.Errorf("%s exists = %v, want %v", name, err == nil, want)
		}
	}
}
