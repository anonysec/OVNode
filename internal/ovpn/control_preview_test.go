// Copyright (c) 2026 anonysec
// SPDX-License-Identifier: MIT

package ovpn

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"ovnode/internal/pki"
	"ovnode/internal/settings"
)

func previewSetup(t *testing.T) {
	t.Helper()
	root := t.TempDir()
	t.Setenv("OpenVpnRoot", root)
	t.Setenv("DataDir", filepath.Join(root, "data"))
	t.Setenv("RuntimeGroup", "0")
	t.Setenv("RuntimeUser", "root")
	if err := pki.EnsureDirTree(); err != nil {
		t.Fatal(err)
	}
	if err := settings.Save(settings.Defaults()); err != nil {
		t.Fatal(err)
	}
}

// snapshotSettings returns the settings file bytes so a preview can be
// proven to have written nothing.
func snapshotSettings(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile(settings.Path())
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestPreviewClassifiesCoreChanges(t *testing.T) {
	cases := []struct {
		name      string
		req       ChangeConfigRequest
		changed   bool
		restart   bool
		hotReload bool
	}{
		{"no change", ChangeConfigRequest{Protocol: "udp", OVPNPort: 1194}, false, false, false},
		{"protocol change restarts", ChangeConfigRequest{Protocol: "both", OVPNPort: 1194}, true, true, false},
		{"port change restarts", ChangeConfigRequest{Protocol: "udp", OVPNPort: 8443}, true, true, false},
		{"ipv6 enable restarts", ChangeConfigRequest{Protocol: "udp", OVPNPort: 1194, EnableIPv6: boolPtr(true)}, true, true, false},
		{"dns change restarts", ChangeConfigRequest{Protocol: "udp", OVPNPort: 1194, DNS1: strPtr("9.9.9.9")}, true, true, false},
		{"address change keeps sessions", ChangeConfigRequest{Protocol: "udp", OVPNPort: 1194, TunnelAddress: "vpn.example.org"}, true, false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			previewSetup(t)
			before := snapshotSettings(t)
			res, err := PreviewConfig(tc.req)
			if err != nil {
				t.Fatal(err)
			}
			if res.Changed != tc.changed || res.RestartRequired != tc.restart || res.HotReload != tc.hotReload {
				t.Fatalf("preview = %+v, want changed=%v restart=%v hot=%v",
					res, tc.changed, tc.restart, tc.hotReload)
			}
			if after := snapshotSettings(t); string(after) != string(before) {
				t.Fatal("preview rewrote the settings file")
			}
			got, err := settings.Load()
			if err != nil {
				t.Fatal(err)
			}
			def := settings.Defaults()
			if got.Protocol != def.Protocol || got.Port != def.Port || got.IPv6Enabled != def.IPv6Enabled {
				t.Fatalf("preview applied the change: %+v", got)
			}
		})
	}
}

func TestPreviewClassifiesSettingsPatch(t *testing.T) {
	previewSetup(t)
	before := snapshotSettings(t)

	mssfix := 1360
	res, err := PreviewConfig(ChangeConfigRequest{Settings: &SettingsPatch{Mssfix: &mssfix}})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Changed || !res.RestartRequired || res.HotReload {
		t.Fatalf("mssfix preview = %+v, want changed+restart only", res)
	}

	policy := "strict"
	res, err = PreviewConfig(ChangeConfigRequest{Settings: &SettingsPatch{ExtraPorts: &[]int{8443}, LimitPolicy: &policy}})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Changed || res.RestartRequired || !res.HotReload {
		t.Fatalf("extra ports preview = %+v, want changed+hot_reload only", res)
	}

	port := 8443
	res, err = PreviewConfig(ChangeConfigRequest{Settings: &SettingsPatch{Port: &port}})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Changed || !res.RestartRequired || res.HotReload {
		t.Fatalf("port preview = %+v, want changed+restart only", res)
	}

	proto := settings.ProtoUDP
	res, err = PreviewConfig(ChangeConfigRequest{Settings: &SettingsPatch{Protocol: &proto}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Changed {
		t.Fatalf("same-protocol preview = %+v, want no change", res)
	}

	if after := snapshotSettings(t); string(after) != string(before) {
		t.Fatal("preview rewrote the settings file")
	}
}

// restartNeeded must say yes exactly when server.conf changes. Every settings
// field is changed in turn, so a new one cannot be forgotten.
func TestRestartNeededMatchesServerConf(t *testing.T) {
	previewSetup(t)
	old := settings.Defaults()
	old.IPv6Enabled = true // so that the prefix is in use
	conf := func(s settings.Server) string {
		t.Helper()
		if err := settings.Save(s); err != nil {
			t.Fatal(err)
		}
		return FreshServerConf(s.Protos()[0])
	}
	before := conf(old)
	values := map[string]any{
		"Protocol": "tcp", "TunnelAddress": "vpn.example.org", "DNSPrimary": "9.9.9.9", "DNSSecondary": "9.9.9.10",
		"DNSDomain": "corp.example", "IPv6Prefix": "fd99::/64", "CipherFirst": settings.CipherChaCha, "TLSMin": "1.2",
		"ExtraPorts": []int{8443}, "PushRoutes": []string{"10.0.0.0/8"},
		"Port": 8443, "MaxClients": 77, "KeepalivePing": 7, "KeepaliveTimeout": 77, "TunMTU": 1400, "Mssfix": 1300,
		"RenegSec": 7200, "InactiveTimeout": 600, "Verb": 4,
	}
	for i := range reflect.TypeOf(old).NumField() {
		name := reflect.TypeOf(old).Field(i).Name
		next := old
		field := reflect.ValueOf(&next).Elem().Field(i)
		if field.Kind() == reflect.Bool {
			field.SetBool(!field.Bool())
		} else if v, ok := values[name]; ok {
			field.Set(reflect.ValueOf(v))
		} else {
			t.Errorf("no test value for the new setting %s", name)
			continue
		}
		if reflect.DeepEqual(next, old) {
			t.Errorf("the test value for %s is the default", name)
		}
		if changed := conf(next) != before; changed != restartNeeded(old, next) {
			t.Errorf("%s: server.conf changes: %v, restartNeeded: %v", name, changed, !changed)
		}
	}
}

func TestPreviewRejectsInvalidRequest(t *testing.T) {
	previewSetup(t)
	_, err := PreviewConfig(ChangeConfigRequest{Protocol: "udp", OVPNPort: 22})
	if err == nil || !strings.Contains(err.Error(), "reserved") {
		t.Fatalf("preview of reserved port err = %v, want reserved-port error", err)
	}
}
