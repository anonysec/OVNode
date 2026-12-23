// Copyright (c) 2026 anonysec
// SPDX-License-Identifier: MIT

package assets

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// backupFiles creates empty tarballs, the first one the newest.
func backupFiles(t *testing.T, names ...string) string {
	t.Helper()
	dir := t.TempDir()
	for i, name := range names {
		p := filepath.Join(dir, name+".tar.gz")
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		when := time.Now().Add(-time.Duration(i) * time.Hour)
		if err := os.Chtimes(p, when, when); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func backupNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, strings.TrimSuffix(e.Name(), ".tar.gz"))
	}
	return names
}

// `node-*` matched the PKI files and the code snapshots as well: PKI files were
// counted twice, and keeping one backup deleted all of them.
func TestPruneKeepsEachKindAndOtherNodes(t *testing.T) {
	names := []string{
		"node-node2-20260105-000000", "node-pki-node2-20260105-000000",
		"node-node2-20260104-000000", "node-pki-node2-20260104-000000",
		"node-pre-restore-node2-20260103-000000", "node-pki-pre-restore-node2-20260103-000000",
		"node-code-node2-20260102-000000", "node-code-node2-20260101-000000",
		"node-ovnode-20260101-000000", "node-node2-b-20260101-000000", "node-pki-pki-20260101-000000",
	}
	dir := backupFiles(t, names...)
	out, err := runCLI(t, []string{"BackupRoot=" + dir, "Instance=node2"}, "prune_backups 1")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	want := append(slices.Clone(names[:2]), names[6:]...)
	slices.Sort(want)
	if got := backupNames(t, dir); !slices.Equal(got, want) {
		t.Fatalf("left %v\nwant %v", got, want)
	}
}

// The default instance also ages out the PKI backups that carry no name.
func TestPruneDefaultInstanceCountsUnnamedPKI(t *testing.T) {
	dir := backupFiles(t, "node-pki-ovnode-20260103-000000", "node-pki-pki-20260102-000000", "node-pki-pki-20260101-000000")
	if out, err := runCLI(t, []string{"BackupRoot=" + dir}, "Instance=; INSTANCE=ovnode; prune_backups 2"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if got := backupNames(t, dir); len(got) != 2 || slices.Contains(got, "node-pki-pki-20260101-000000") {
		t.Fatalf("left %v", got)
	}
}

func TestBackupCarriesTheInstanceName(t *testing.T) {
	root := t.TempDir()
	data := filepath.Join(root, "data")
	if err := os.MkdirAll(filepath.Join(data, "openvpn", "server", "pki"), 0o755); err != nil {
		t.Fatal(err)
	}
	out, err := runCLI(t, []string{"BackupRoot=" + root + "/b", "Instance=node2", "DataDir=" + data},
		`OPENVPN_ROOT="$DATA_BASE/openvpn"; do_node_backup >/dev/null 2>&1; data_backup_files | xargs -n1 basename; `+
			`for f in $(data_backup_files); do restore_target_dir "$f"; echo; done`)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, want := range []string{"node-node2-", "node-pki-node2-", root + "\n", data + "/openvpn/server\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
}

func TestRestoreRefusesAnotherNodesBackup(t *testing.T) {
	dir := backupFiles(t, "node-ovnode-20260101-000000", "node-code-node2-20260101-000000", "node-node2-20260101-000000")
	for name, want := range map[string]string{
		"node-ovnode-20260101-000000":     "Not a backup of this node",
		"node-code-node2-20260101-000000": "Not a backup of this node",
		"node-node2-20260101-000000":      "Not a readable backup archive", // passed the ownership check
	} {
		out, err := runCLI(t, []string{"BackupRoot=" + dir, "Instance=node2"},
			"check_root() { :; }; do_restore "+name+".tar.gz")
		if err == nil || !strings.Contains(out, want) {
			t.Errorf("%s: %v, want %q in\n%s", name, err, want, out)
		}
	}
}

func TestRollbackTakesThisNodesSnapshot(t *testing.T) {
	dir := backupFiles(t, "node-code-ovnode-b-20260103-000000", "node-code-other-20260102-000000", "node-code-ovnode-20260101-000000")
	out, err := runCLI(t, []string{"BackupRoot=" + dir}, "latest_snapshot node ovnode; latest_snapshot node absent")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if want := filepath.Join(dir, "node-code-ovnode-20260101-000000.tar.gz") + "\n"; out != want {
		t.Fatalf("got %q, want %q", out, want)
	}
}

func TestRollbackRefusesASnapshotOfAnotherNode(t *testing.T) {
	root := t.TempDir()
	out, err := runCLI(t, []string{"BackupRoot=" + root + "/b", "AppDir=" + root + "/one/app"}, `
mkdir -p "$BackupRoot" "$AppDir" `+root+`/two/app
echo Instance=node1 > "$AppDir/.env"; echo Instance=node2 > `+root+`/two/app/.env
tar -czf "$BackupRoot/node-code-app-20260101-000000.tar.gz" -C `+root+`/two app
do_rollback`)
	if err == nil || !strings.Contains(out, "belongs to node 'node2'") {
		t.Fatalf("%v\n%s", err, out)
	}
}
