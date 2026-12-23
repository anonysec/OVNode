// Copyright (c) 2026 anonysec
// SPDX-License-Identifier: MIT

package commands

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ovnode/internal/settings"
)

// An update carries no VPN ports. It must keep the node's own.
func TestUpdateRecoversPortsFromSettings(t *testing.T) {
	clearInstallEnv(t)
	data := t.TempDir()
	conf := filepath.Join(t.TempDir(), "nat")
	t.Setenv("NatConf", conf)
	if err := os.WriteFile(conf, []byte("VpnNatEnabled=1\nVpnPrimaryPort=1194\nVpnExtraPorts=2053\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	c := &Config{AppDir: t.TempDir(), DataBase: data, Instance: "node2"}

	// Before the settings file exists, the installed NAT file is the source.
	c.recoverVPNPorts()
	if c.VPNSport != "1194" || c.ExtraPorts != "2053" {
		t.Fatalf("from the NAT file: %q %q", c.VPNSport, c.ExtraPorts)
	}

	st := settings.Defaults()
	st.Port, st.ExtraPorts, st.IPv6Enabled = 8443, []int{443, 9000}, true
	if err := settings.SaveTo(filepath.Join(data, "state", "openvpn.json"), st); err != nil {
		t.Fatal(err)
	}
	c = &Config{AppDir: c.AppDir, DataBase: data, Instance: "node2"}
	c.recoverVPNPorts()
	if c.VPNSport != "8443" || c.ExtraPorts != "443,9000" || !c.IPv6 {
		t.Fatalf("from settings: %q %q ipv6=%v", c.VPNSport, c.ExtraPorts, c.IPv6)
	}

	// Ports given on the command line (an install) are never replaced.
	c = &Config{AppDir: c.AppDir, DataBase: data, Instance: "node2", VPNSport: "1200"}
	c.recoverVPNPorts()
	if c.VPNSport != "1200" || c.ExtraPorts != "" {
		t.Fatalf("explicit port replaced: %q %q", c.VPNSport, c.ExtraPorts)
	}
}

// SIGHUP makes OpenVPN drop every client, so rotating its log must not send it.
func TestLogRotationKeepsSessions(t *testing.T) {
	c := &Config{OpenVPNRoot: "/var/lib/node2/openvpn", LogDir: "/var/log/node2"}
	conf := c.logrotateConfig()
	if strings.Contains(conf, "HUP") || strings.Count(conf, "copytruncate") != 2 {
		t.Fatalf("logrotate config:\n%s", conf)
	}
	for _, path := range []string{"/var/lib/node2/openvpn/server/*/openvpn.log {", "/var/log/node2/hook-events.log {"} {
		if !strings.Contains(conf, path) {
			t.Errorf("missing %s in\n%s", path, conf)
		}
	}
}
