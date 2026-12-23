// Copyright (c) 2026 anonysec
// SPDX-License-Identifier: MIT

package ovpn

import (
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ovnode/internal/settings"
)

func directive(conf, key string) string {
	for _, line := range strings.Split(conf, "\n") {
		if rest, ok := strings.CutPrefix(line, key+" "); ok {
			return rest
		}
	}
	return ""
}

// Four servers can run on one host: udp and tcp of two nodes. Whatever only one
// process can own must differ between all of them.
func TestServersOfTwoNodesWithBothProtocolsAreDisjoint(t *testing.T) {
	owned := []string{"server", "management", "status", "writepid", "log-append", "ifconfig-pool-persist", "cd"}
	seen := map[string]string{}
	base := t.TempDir()
	for _, instance := range []string{"node-a", "node-b"} {
		t.Setenv("Instance", instance)
		t.Setenv("DataDir", filepath.Join(base, instance))
		t.Setenv("OpenVpnRoot", filepath.Join(base, instance, "vpn"))
		t.Setenv("RuntimeUser", "root")
		t.Setenv("RuntimeGroup", "0")
		cfg := settings.Defaults()
		cfg.Protocol = settings.ProtoBoth
		if err := settings.Save(cfg); err != nil {
			t.Fatal(err)
		}
		if !EnsureServerConf() {
			t.Fatal("no configuration was written")
		}
		_, subnet, err := net.ParseCIDR(VPNSubnet())
		if err != nil {
			t.Fatal(err)
		}
		for _, proto := range cfg.Protos() {
			conf := FreshServerConf(proto)
			if got := directive(conf, "proto"); got != proto {
				t.Errorf("%s %s: proto %q", instance, proto, got)
			}
			address, _, _ := strings.Cut(directive(conf, "server"), " ")
			if !subnet.Contains(net.ParseIP(address)) {
				t.Errorf("%s %s: %s is outside %s, which is all that NAT covers", instance, proto, address, subnet)
			}
			for _, key := range owned {
				value := directive(conf, key)
				if key == "management" {
					value = strings.Join(strings.Fields(value)[:2], " ")
				}
				if value == "" {
					t.Errorf("%s %s: no %s", instance, proto, key)
				}
				if owner, taken := seen[key+value]; taken {
					t.Errorf("%s %s and %s share %s %s", instance, proto, owner, key, value)
				}
				seen[key+value] = instance + " " + proto
			}
		}
	}
	// The template offers both transports, whichever is reachable.
	if err := EnsureClientTemplate(); err != nil {
		t.Fatal(err)
	}
	profile, err := os.ReadFile(templateFile())
	if err != nil {
		t.Fatal(err)
	}
	var remotes []string
	for _, line := range strings.Split(string(profile), "\n") {
		if strings.HasPrefix(line, "remote ") {
			remotes = append(remotes, line)
		}
	}
	if want := []string{"remote auto 1194 udp", "remote auto 1194 tcp"}; !slices.Equal(remotes, want) {
		t.Errorf("remotes %q, want %q", remotes, want)
	}
}
