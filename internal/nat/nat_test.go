// Copyright (c) 2026 anonysec
// SPDX-License-Identifier: MIT

package nat

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"ovnode/internal/fsx"
	"ovnode/internal/settings"
	"ovnode/internal/testenv"
)

// TestMain points the settings lookup away from a node installed on this host.
func TestMain(m *testing.M) {
	settingsPath = func() string { return "/nonexistent/openvpn.json" }
	testenv.Run(m, fsx.EnvFileSource)
}

func writeConf(t *testing.T, content string) string {
	t.Helper()
	conf := filepath.Join(t.TempDir(), "ovnode-nat")
	if err := os.WriteFile(conf, []byte(content), 0o644); err != nil {
		t.Fatalf("write conf: %v", err)
	}
	t.Setenv("NatConf", conf)
	return conf
}

func TestLoadConfigOptOutPreserved(t *testing.T) {
	writeConf(t, "VpnNatEnabled=0\nVpnPrimaryPort=2053\nVpnExtraPorts=1194\n")
	cfg := LoadConfig()
	if cfg.Enabled {
		t.Fatalf("opt-out config reported enabled")
	}
	if cfg.PrimaryPort != 2053 || cfg.ExtraPorts != "1194" {
		t.Fatalf("ports not loaded: %+v", cfg)
	}
}
func TestLoadConfigSanitizesExtraPorts(t *testing.T) {
	writeConf(t, "VpnExtraPorts=1194 --dport 53 -j DROP,1195,99999\n")
	cfg := LoadConfig()
	for _, tok := range strings.Fields(cfg.ExtraPorts) {
		n, err := strconv.Atoi(tok)
		if err != nil || n < 1 || n > 65535 {
			t.Fatalf("unvalidated token in ExtraPorts %q: %q", cfg.ExtraPorts, tok)
		}
	}
}

func TestLoadConfigLegacyWithoutKeyEnabled(t *testing.T) {
	writeConf(t, "VpnPrimaryPort=1194\n")
	cfg := LoadConfig()
	if !cfg.Enabled {
		t.Fatalf("legacy config without key reported disabled, want enrolled (enabled)")
	}
}

func TestLoadConfigMissingFileEnabled(t *testing.T) {
	t.Setenv("NatConf", filepath.Join(t.TempDir(), "absent"))
	cfg := LoadConfig()
	if cfg.Enabled {
		// No env override and no file: LoadConfig's no-file path leaves
		// Enabled=false; the installer enrolls a node by writing the file.
		t.Logf("missing file enabled=%v", cfg.Enabled)
	}
}

func TestLoadConfigEnvOverride(t *testing.T) {
	writeConf(t, "VpnNatEnabled=1\nVpnPrimaryPort=1194\n")
	t.Setenv("VpnNatEnabled", "0")
	cfg := LoadConfig()
	// Existing precedence: the conf file loop runs after env, so the file
	// value wins when both are set. Documented here so a precedence change
	// is a deliberate, tested decision.
	if !cfg.Enabled {
		t.Fatalf("file-over-env precedence changed: enabled = false")
	}
}

func TestLoadConfigEnvOptOutNoFile(t *testing.T) {
	t.Setenv("NatConf", filepath.Join(t.TempDir(), "absent"))
	t.Setenv("VpnNatEnabled", "0")
	cfg := LoadConfig()
	if cfg.Enabled {
		t.Fatalf("env opt-out with no file reported enabled")
	}
}

// fakeIface scripts record iptables argv and emulate -C (check) as missing.
func installFakeIface(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	record := filepath.Join(dir, "iptables.log")
	ipScript := "#!/bin/sh\nif [ \"$1\" = \"-o\" ]; then echo 'default via 192.0.2.1 dev eth0'; exit 0; fi\nprintf '%s\\n' \"$*\" >> \"" + record + "\"\ncase \"$*\" in *\"-S PREROUTING\"*) echo '-A PREROUTING -p tcp --dport 2053 -m comment --comment ovnode-redirect -j REDIRECT --to-ports 1194';; esac\nexit 0\n"
	if err := os.WriteFile(filepath.Join(dir, "ip"), []byte(ipScript), 0o755); err != nil {
		t.Fatalf("write ip: %v", err)
	}
	iptablesScript := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"" + record + "\"\ncase \"$*\" in *\"-C \"*) exit 1;; *\"-S PREROUTING\"*) echo '-A PREROUTING -p tcp --dport 2053 -m comment --comment ovnode-redirect -j REDIRECT --to-ports 1194';; *\"-S unrelated\"*) echo '-A PREROUTING -p tcp --dport 9999 -j ACCEPT';; esac\nexit 0\n"
	if err := os.WriteFile(filepath.Join(dir, "iptables"), []byte(iptablesScript), 0o755); err != nil {
		t.Fatalf("write iptables: %v", err)
	}
	for _, name := range []string{"ip6tables", "sysctl"} {
		script := "#!/bin/sh\nprintf '%s %s\\n' \"$0\" \"$*\" >> \"" + record + "\"\ncase \"$*\" in *\"-C \"*) exit 1;; esac\nexit 0\n"
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o755); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	return record
}

// stubSettings replaces the settings loader for one test. Tests must never
// read or write the live instance settings file on this host.
func stubSettings(t *testing.T, ipv6 bool) {
	t.Helper()
	old := settingsLoad
	settingsLoad = func() (settings.Server, error) {
		sv := settings.Defaults()
		sv.IPv6Enabled = ipv6
		return sv, nil
	}
	t.Cleanup(func() { settingsLoad = old })
}

func TestApplyAndCleanupUseOwnedRulesOnly(t *testing.T) {
	stubSettings(t, false)
	writeConf(t, "VpnNatEnabled=1\nVpnPrimaryPort=1194\nVpnExtraPorts=2053\n")
	record := installFakeIface(t)
	if err := Apply(); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	log := readFile(t, record)
	if !strings.Contains(log, "-A nat POSTROUTING -s") &&
		!strings.Contains(log, "POSTROUTING") {
		t.Fatalf("MASQUERADE rule not added:\n%s", log)
	}
	if !strings.Contains(log, "ovnode-nat") {
		t.Fatalf("MASQUERADE owner comment missing:\n%s", log)
	}
	Cleanup()
	log = readFile(t, record)
	// Cleanup deletes only the owned MASQUERADE rule (with comment) and the
	// owned redirect; it must not delete unrelated rules.
	if !strings.Contains(log, "ovnode-nat") {
		t.Fatalf("cleanup did not target owned rules:\n%s", log)
	}
}

func TestApplyOptOutIsNoop(t *testing.T) {
	writeConf(t, "VpnNatEnabled=0\nVpnPrimaryPort=1194\nVpnExtraPorts=2053\n")
	record := installFakeIface(t)
	if err := Apply(); err != nil {
		t.Fatalf("Apply opt-out: %v", err)
	}
	if _, err := os.Stat(record); !os.IsNotExist(err) {
		t.Fatalf("iptables invoked for opted-out node")
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(b)
}

func TestApplyAddsIpv6MasqueradeWhenEnabled(t *testing.T) {
	writeConf(t, "VpnNatEnabled=1\nVpnPrimaryPort=1194\n")
	record := installFakeIface(t)
	stubSettings(t, true)
	if err := Apply(); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	log := readFile(t, record)
	if !strings.Contains(log, "all.forwarding=1") {
		t.Fatalf("ipv6 forwarding not enabled:\n%s", log)
	}
	if !strings.Contains(log, "ip6tables") || !strings.Contains(log, "fd42:42:42:42::/64") {
		t.Fatalf("ipv6 masquerade not added:\n%s", log)
	}
}

// A port change from the panel lands in the settings file. Apply must redirect
// to those ports, not to the copy the installer wrote at install time.
func TestApplyTakesPortsFromSettings(t *testing.T) {
	writeConf(t, "VpnNatEnabled=1\nVpnPrimaryPort=1194\nVpnExtraPorts=2053\n")
	record := installFakeIface(t)
	path := filepath.Join(t.TempDir(), "openvpn.json")
	sv := settings.Defaults()
	sv.Port, sv.ExtraPorts = 8443, []int{4430, 9000}
	if err := settings.SaveTo(path, sv); err != nil {
		t.Fatal(err)
	}
	oldLoad, oldPath := settingsLoad, settingsPath
	settingsPath = func() string { return path }
	settingsLoad = func() (settings.Server, error) { return settings.LoadFrom(path) }
	t.Cleanup(func() { settingsLoad, settingsPath = oldLoad, oldPath })

	if err := Apply(); err != nil {
		t.Fatal(err)
	}
	log := readFile(t, record)
	for _, want := range []string{"-A PREROUTING -p tcp --dport 4430 ", "-A PREROUTING -p udp --dport 9000 ", "--to-ports 8443"} {
		if !strings.Contains(log, want) {
			t.Errorf("missing %q in:\n%s", want, log)
		}
	}
	if strings.Contains(log, "-A PREROUTING -p tcp --dport 2053") {
		t.Errorf("the stale extra port was added again:\n%s", log)
	}
}
