// Copyright (c) 2026 anonysec
// SPDX-License-Identifier: MIT

package fsx

import (
	"os"
	"path/filepath"
	"testing"
)

func nodePaths() map[string]string {
	return map[string]string{
		"OpenVPNRoot": OpenVPNRoot(), "PKIDir": PKIDir(), "CACert": CACert(), "CRLFile": CRLFile(), "TLSKey": TLSKey(),
		"udp conf": ServerConf("udp"), "tcp conf": ServerConf("tcp"), "udp pid": PIDFile("udp"), "tcp pid": PIDFile("tcp"),
		"udp log": OpenVPNLog("udp"), "tcp log": OpenVPNLog("tcp"), "udp status": StatusFile("udp"), "tcp status": StatusFile("tcp"),
		"MgmtPassFile": MgmtPassFile(), "ClientTemplate": ClientTemplate(), "LogFile": LogFile(),
		"OVNodeDir": OVNodeDir(), "UsersDir": UsersDir(), "SessionsDir": SessionsDir(), "UsageDir": UsageDir(), "AgentBin": AgentBin(),
	}
}

// With nothing but the name set, no path of one node may belong to another one
// or to the other protocol.
func TestPathsFollowTheInstance(t *testing.T) {
	for _, key := range []string{"OpenVpnRoot", "DataDir", "LogDir", "LogFile", "AppDir", "UsersDir", "SessionsDir", "UsageDir", "MgmtPassFile", "StatusFile"} {
		t.Setenv(key, "")
	}
	seen := map[string]string{}
	for _, instance := range []string{"", "node2", "node3"} {
		t.Setenv("Instance", instance)
		for name, path := range nodePaths() {
			if owner, taken := seen[path]; taken {
				t.Errorf("%s of %q is also %s: %s", name, instance, owner, path)
			}
			seen[path] = name + " of " + instance
		}
	}
	t.Setenv("Instance", "node2")
	for got, want := range map[string]string{
		ServerConf("tcp"): "/var/lib/node2/openvpn/server/tcp/server.conf",
		UsersDir():        "/var/lib/node2/users",
		LogFile():         "/var/log/node2/hook-events.log",
		AgentBin():        "/opt/node2/ovnode-server",
	} {
		if got != want {
			t.Errorf("got %s, want %s", got, want)
		}
	}
}

func TestPrimaryServerConfIsTheOneThatExists(t *testing.T) {
	t.Setenv("OpenVpnRoot", t.TempDir())
	if IsInstalledTree() || PrimaryServerConf() != ServerConf("udp") {
		t.Fatal("an empty tree counts as installed")
	}
	if err := os.MkdirAll(ServerDir("tcp"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ServerConf("tcp"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if !IsInstalledTree() || PrimaryServerConf() != ServerConf("tcp") {
		t.Fatalf("a tcp-only node uses %s", PrimaryServerConf())
	}
}

func TestWriteFileAtomicReplacesTheNameOnly(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside")
	path := filepath.Join(dir, "file")
	if err := os.WriteFile(outside, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, path); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(path, []byte("new"), 0o640); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(outside); string(data) != "keep" {
		t.Error("wrote through a symlink")
	}
	info, err := os.Lstat(path)
	if err != nil || info.Mode() != 0o640 {
		t.Fatalf("mode %v, %v", info.Mode(), err)
	}
	// A failed write leaves the old content and no temporary file.
	blocked := filepath.Join(dir, "blocked")
	if err := os.MkdirAll(filepath.Join(blocked, "child"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(blocked, []byte("x"), 0o600); err == nil {
		t.Fatal("replaced a directory")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 2 {
		t.Errorf("left behind: %v, %v", entries, err)
	}
}
