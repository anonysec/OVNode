// Copyright (c) 2026 anonysec
// SPDX-License-Identifier: MIT

package ovpn

import (
	"strings"
	"testing"
)

// Disabling a feature (IPv6 off, tun-mtu back to auto) removes its lines
// from the fresh config; the merge must drop the stale copies from the old
// config instead of preserving them as operator edits.
func TestMergeConfDropsDisabledConditionalDirectives(t *testing.T) {
	fresh := "port 8443\nproto udp\ndev tun\npush \"redirect-gateway def1 bypass-dhcp\"\n"
	old := fresh + "tun-ipv6\nserver-ipv6 fd42:42:42:42::/64\npush \"route-ipv6 2000::/3\"\ntun-mtu 1400\nmssfix 1360\noperator-line keep-me\n"
	got := mergeConf(fresh, old)
	for _, gone := range []string{"tun-ipv6", "server-ipv6", "route-ipv6", "tun-mtu", "mssfix"} {
		if strings.Contains(got, gone) {
			t.Errorf("merged config still contains %q:\n%s", gone, got)
		}
	}
	if !strings.Contains(got, "operator-line keep-me") {
		t.Errorf("operator line lost:\n%s", got)
	}
}

func TestPushRoutesUseTheClientSyntax(t *testing.T) {
	previewSetup(t)
	routes := []string{"10.0.0.0/8", "192.168.7.9/24", "203.0.113.5/32", "fd12:3456::1/48"}
	if _, err := applySettingsPatch(SettingsPatch{PushRoutes: &routes}); err != nil {
		t.Fatal(err)
	}
	conf := FreshServerConf("udp")
	for _, want := range []string{
		`push "route 10.0.0.0 255.0.0.0"`,
		`push "route 192.168.7.0 255.255.255.0"`,
		`push "route 203.0.113.5 255.255.255.255"`,
		`push "route-ipv6 fd12:3456::/48"`,
	} {
		if !strings.Contains(conf, want+"\n") {
			t.Errorf("missing %s in\n%s", want, conf)
		}
	}
	if strings.Contains(conf, "route 10.0.0.0/8") {
		t.Error("the CIDR form is still pushed")
	}
}

// Everything on, then everything off: the merged config must equal the fresh
// one. A directive that FreshServerConf writes conditionally and that is not in
// conditionalDirectives fails here.
func TestDisablingEverySettingLeavesNothingBehind(t *testing.T) {
	previewSetup(t)
	on, off := true, false
	mtu, mss, reneg, idle, zero := 1400, 1360, 7200, 600, 0
	dns, domain, none := "1.1.1.1", "corp.example", ""
	routes := []string{"10.0.0.0/8"}
	if _, err := applySettingsPatch(SettingsPatch{
		RedirectGateway: &on, BlockOutsideDNS: &on, ClientToClient: &on, IPv6Enabled: &on,
		DNSPrimary: &dns, DNSSecondary: &dns, DNSDomain: &domain, PushRoutes: &routes,
		TunMTU: &mtu, Mssfix: &mss, RenegSec: &reneg, InactiveTimeout: &idle,
	}); err != nil {
		t.Fatal(err)
	}
	full := FreshServerConf("udp")
	for _, key := range conditionalDirectives {
		if !strings.Contains("\n"+full, "\n"+key) {
			t.Errorf("the test does not cover %q", key)
		}
	}
	if _, err := applySettingsPatch(SettingsPatch{
		RedirectGateway: &off, BlockOutsideDNS: &off, ClientToClient: &off, IPv6Enabled: &off,
		DNSPrimary: &none, DNSSecondary: &none, DNSDomain: &none, PushRoutes: &[]string{},
		TunMTU: &zero, Mssfix: &zero, InactiveTimeout: &zero, // RenegSec cannot be switched off
	}); err != nil {
		t.Fatal(err)
	}
	fresh := FreshServerConf("udp")
	if got := mergeConf(fresh, full+"route 192.168.9.0 255.255.255.0\n"); got != fresh+"route 192.168.9.0 255.255.255.0\n" {
		t.Errorf("merged:\n%s\nfresh:\n%s", got, fresh)
	}
}
