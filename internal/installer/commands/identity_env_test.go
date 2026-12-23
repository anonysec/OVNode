// Copyright (c) 2026 anonysec
// SPDX-License-Identifier: MIT

package commands

import (
	"os"
	"path/filepath"
	"testing"
)

func clearInstallEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{"AppDir", "Instance", "DataDir", "OpenVpnRoot", "LogDir", "OVN_LOG_DIR"} {
		t.Setenv(key, "")
	}
}

func writeNodeEnv(t *testing.T, body string) string {
	t.Helper()
	app := t.TempDir()
	if err := os.WriteFile(filepath.Join(app, ".env"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return app
}

// A panel update reaches the installer with only AppDir set. The second node
// must be updated as itself, not as the first node.
func TestInstallerAdoptsIdentityOfInstalledTree(t *testing.T) {
	clearInstallEnv(t)
	app := writeNodeEnv(t, "Instance=node2\nDataDir=/srv/node2\nOpenVpnRoot=/srv/node2/vpn\nLogDir=/srv/node2/log\n")
	t.Setenv("AppDir", app)

	c, action, err := Parse([]string{"install", "update"})
	if err != nil || action != "update" {
		t.Fatalf("parse: action=%q err=%v", action, err)
	}
	got := []string{c.Instance, c.AppDir, c.DataBase, c.OpenVPNRoot, c.LogDir, c.Service, c.NatService, c.CLIName, c.natConfigPath()}
	want := []string{"node2", app, "/srv/node2", "/srv/node2/vpn", "/srv/node2/log",
		"node2.service", "node2-nat.service", "node2", "/etc/default/node2-nat"}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("field %d = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestInstallerDerivesPathsWhenTreeDeclaresNone(t *testing.T) {
	clearInstallEnv(t)
	t.Setenv("AppDir", writeNodeEnv(t, "Instance=node2\n"))
	c := FromEnv()
	if c.DataBase != "/var/lib/node2" || c.OpenVPNRoot != "/var/lib/node2/openvpn" || c.LogDir != "/var/log/node2" {
		t.Fatalf("derived paths = %q %q %q", c.DataBase, c.OpenVPNRoot, c.LogDir)
	}
}

// A wizard or --instance can name an instance other than the one the tree
// belongs to; that tree's data paths must not leak into the new one.
func TestInstallerIgnoresAnotherInstancesPaths(t *testing.T) {
	clearInstallEnv(t)
	t.Setenv("AppDir", writeNodeEnv(t, "Instance=node2\nDataDir=/srv/node2\n"))
	t.Setenv("Instance", "node3")
	c := FromEnv()
	if c.Instance != "node3" || c.DataBase != "/var/lib/node3" {
		t.Fatalf("instance=%q data=%q", c.Instance, c.DataBase)
	}
}

func TestInstallerRejectsUnsafeDeclaredInstance(t *testing.T) {
	clearInstallEnv(t)
	t.Setenv("AppDir", writeNodeEnv(t, "Instance=../../etc\n"))
	if c := FromEnv(); c.Instance != "ovnode" {
		t.Fatalf("instance = %q, want the default", c.Instance)
	}
}
