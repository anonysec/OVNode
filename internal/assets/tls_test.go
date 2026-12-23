// Copyright (c) 2026 anonysec
// SPDX-License-Identifier: MIT

package assets

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// tlsNode is a node whose agent and systemd are stand-ins. The default
// certificate directory is /etc/<instance>/tls, so the script redirects it.
func tlsNode(t *testing.T, env string) (root string, run func(script string) (string, error)) {
	t.Helper()
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl not available")
	}
	root = t.TempDir()
	for name, body := range map[string]string{
		"app/.env":                         env,
		"vpn/server/pki/issued/server.crt": "PKI-CERTIFICATE\n",
		"data/setup-info":                  "Certificate:\nOLD\n",
	} {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(strings.ReplaceAll(body, "ROOT", root)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root, func(script string) (string, error) {
		return runCLI(t, []string{"AppDir=" + root + "/app"}, `
systemctl() { echo "systemctl $*"; }; check_root() { :; }; public_ip() { :; }
eval "$(declare -f node_tls_paths | sed 's#/etc/#`+root+`/etc/#')"
`+script)
	}
}

const pairMatches = ` && k="$(openssl pkey -pubout -in "$(env_get "$AppDir/.env" TlsKeyFile)")" ` +
	`&& c="$(openssl x509 -pubkey -noout -in "$(env_get "$AppDir/.env" TlsCertFile)")" && [[ "$k" == "$c" ]]`

func TestTLSCertShowsTheServedCertificate(t *testing.T) {
	_, run := tlsNode(t, "Instance=node2\nOpenVpnRoot=ROOT/vpn\nTlsCertFile=\n")
	out, err := run("parse_args tls cert; node_tls")
	if err != nil || !strings.Contains(out, "PKI-CERTIFICATE") {
		t.Fatalf("%v\n%s", err, out)
	}
}

// Without the paths in .env the agent kept serving its PKI certificate, and the
// command reported success.
func TestTLSSelfsignedIsServedOnAFreshInstall(t *testing.T) {
	root, run := tlsNode(t, "Instance=node2\nApiKey=k\nDataDir=ROOT/data\nOpenVpnRoot=ROOT/vpn\nTlsCertFile=\nLogLevel=info")
	out, err := run("parse_args tls selfsigned; node_tls" + pairMatches)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out, "systemctl restart") {
		t.Errorf("no restart:\n%s", out)
	}
	env, err := os.ReadFile(filepath.Join(root, "app", ".env"))
	if err != nil {
		t.Fatal(err)
	}
	want := "Instance=node2\nApiKey=k\nDataDir=" + root + "/data\nOpenVpnRoot=" + root + "/vpn\nLogLevel=info\n"
	if !strings.HasPrefix(string(env), want) || strings.Count(string(env), "TlsCertFile=") != 1 || strings.Count(string(env), "TlsKeyFile=") != 1 {
		t.Errorf(".env = %q", env)
	}
	for path, mode := range map[string]os.FileMode{"app/.env": 0o600, "etc/ovnode/tls/privkey.pem": 0o600, "etc/ovnode/tls/fullchain.pem": 0o644} {
		info, err := os.Stat(filepath.Join(root, path))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != mode {
			t.Errorf("%s mode %o, want %o", path, info.Mode().Perm(), mode)
		}
	}
	if _, err := os.Stat(filepath.Join(root, "data", "setup-info")); !os.IsNotExist(err) {
		t.Error("setup-info still shows the previous certificate")
	}
}

func TestTLSCustomFillsTheDeclaredPaths(t *testing.T) {
	root, run := tlsNode(t, "Instance=node2\nDataDir=ROOT/data\nOpenVpnRoot=ROOT/vpn\nTlsKeyFile=ROOT/mine/k.pem\nTlsCertFile=ROOT/mine/c.pem\n")
	gen := `for n in a b; do openssl req -x509 -newkey rsa:2048 -nodes -keyout "$HOME/$n.key" -out "$HOME/$n.crt" -days 2 -subj /CN=$n 2>/dev/null; done; `
	out, err := run(gen + `parse_args tls custom "$HOME/a.crt" "$HOME/a.key"; node_tls` + pairMatches + ` && openssl x509 -noout -subject -in ` + root + `/mine/c.pem`)
	if err != nil || !strings.Contains(out, "CN") {
		t.Fatalf("%v\n%s", err, out)
	}
	before, _ := os.ReadFile(filepath.Join(root, "mine", "c.pem"))
	out, err = run(gen + `parse_args tls custom "$HOME/a.crt" "$HOME/b.key"; node_tls`)
	if err == nil || strings.Contains(out, "systemctl") {
		t.Fatalf("a pair that does not match was accepted: %v\n%s", err, out)
	}
	if after, _ := os.ReadFile(filepath.Join(root, "mine", "c.pem")); string(after) != string(before) {
		t.Error("the served certificate was replaced")
	}
}
