// Copyright (c) 2026 anonysec
// SPDX-License-Identifier: MIT

package commands

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// twoNodes writes the files of two nodes of one host into a temp tree.
func twoNodes(t *testing.T) (first, second *Config, files func(c *Config) []string) {
	t.Helper()
	clearInstallEnv(t)
	root := t.TempDir()
	for key, dir := range map[string]string{"SystemdDir": "systemd", "BinDir": "bin", "CompletionDir": "completion"} {
		t.Setenv(key, filepath.Join(root, dir))
	}
	t.Setenv("NatConf", "")
	t.Setenv("LogrotateConf", "")
	t.Setenv("TestFakeRunner", "1")
	files = func(c *Config) []string {
		return []string{
			filepath.Join(c.systemdDir(), c.Service), filepath.Join(c.systemdDir(), c.NatService),
			filepath.Join(root, "bin", c.CLIName), c.AgentBin(),
			filepath.Join(c.DataBase, "users", "alice", "policy.json"),
			filepath.Join(c.OpenVPNRoot, "server", "pki", "private", "ca.key"),
		}
	}
	node := func(instance string) *Config {
		c := &Config{
			Instance: instance, NodeName: instance, AppDir: filepath.Join(root, "opt", instance),
			DataBase: filepath.Join(root, "data", instance), OpenVPNRoot: filepath.Join(root, "vpn", instance),
			LogDir: filepath.Join(root, "log", instance), BackupDir: filepath.Join(root, "backups"),
		}
		c.finalize()
		for path, body := range map[string]string{
			filepath.Join(c.AppDir, "ovnode.sh"): "#!/bin/bash\n",
			c.AgentBin():                         "binary",
			files(c)[4]:                          "{}",
			files(c)[5]:                          "CA KEY of " + instance,
		} {
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if err := c.writeSystemdUnit(noopRunner{}); err != nil {
			t.Fatal(err)
		}
		if err := c.writeNatUnit(noopRunner{}); err != nil {
			t.Fatal(err)
		}
		c.installCLI()
		return c
	}
	return node("ovtest1"), node("ovtest2"), files
}

func assertFiles(t *testing.T, want bool, paths []string) {
	t.Helper()
	for _, path := range paths {
		if _, err := os.Stat(path); (err == nil) != want {
			t.Errorf("%s exists: %v, want %v", path, err == nil, want)
		}
	}
}

func TestUnitsOfTwoNodesShareNoPath(t *testing.T) {
	first, second, _ := twoNodes(t)
	for _, pair := range [][2]*Config{{first, second}, {second, first}} {
		own, other := pair[0], pair[1]
		for _, unit := range []string{own.Service, own.NatService} {
			data, err := os.ReadFile(filepath.Join(own.systemdDir(), unit))
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(data), own.AgentBin()) || strings.Contains(string(data), other.Instance) {
				t.Errorf("%s:\n%s", unit, data)
			}
		}
	}
}

// Removing one node, purge included, must leave the other one complete, and the
// purged CA must be in the backup.
func TestPurgeLeavesTheOtherNodeAlone(t *testing.T) {
	first, second, files := twoNodes(t)
	runner := &recordingRunner{}
	second.Yes, second.Purge = true, true
	if err := Uninstall(second, runner); err != nil {
		t.Fatal(err)
	}
	assertFiles(t, false, append(files(second), second.AppDir, second.DataBase, second.OpenVPNRoot))
	assertFiles(t, true, files(first))
	for _, call := range runner.Calls() {
		if strings.Contains(call, first.Instance) {
			t.Errorf("touched the other node: %s", call)
		}
	}
	saved, err := os.ReadFile(filepath.Join(second.instanceBackupDir("pre-purge-openvpn"), "server", "pki", "private", "ca.key"))
	if err != nil || string(saved) != "CA KEY of ovtest2" {
		t.Errorf("saved CA key %q, %v", saved, err)
	}
}

func TestUninstallKeepsDataWithoutPurge(t *testing.T) {
	_, node, files := twoNodes(t)
	// Without --yes and without a terminal nothing may happen.
	if err := Uninstall(node, &recordingRunner{}); err == nil {
		t.Fatal("uninstalled without a confirmation")
	}
	assertFiles(t, true, files(node))
	node.Yes = true
	if err := Uninstall(node, &recordingRunner{}); err != nil {
		t.Fatal(err)
	}
	assertFiles(t, false, files(node)[:4])
	assertFiles(t, true, files(node)[4:])
}
