// Copyright (c) 2026 anonysec
// SPDX-License-Identifier: MIT

package commands

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// cliRunner stands in for `ovnode tls le`, which declares the pair in .env.
type cliRunner struct {
	noopRunner
	calls []string
	env   string
	err   error
}

func (r *cliRunner) Run(name string, args ...string) error {
	r.calls = append(r.calls, name+" "+strings.Join(args, " "))
	if r.err != nil {
		return r.err
	}
	return os.WriteFile(r.env, []byte("TlsCertFile=/etc/node2/tls/fullchain.pem\nTlsKeyFile=/etc/node2/tls/privkey.pem\n"), 0o600)
}

// The installer accepted TlsMethod=letsencrypt and issued nothing.
func TestLetsEncryptIsIssuedAtInstall(t *testing.T) {
	app := writeNodeEnv(t, "")
	r := &cliRunner{env: filepath.Join(app, ".env")}
	c := &Config{AppDir: app, Instance: "node2", CLIName: "node2", TLSMethod: "letsencrypt", TLSDomain: "vpn.example.org"}
	c.issueLetsEncrypt(r)
	want := "env AppDir=" + app + " Instance=node2 bash " + app + "/ovnode.sh tls le vpn.example.org"
	if len(r.calls) != 1 || r.calls[0] != want {
		t.Fatalf("calls %q, want %q", r.calls, want)
	}
	if c.TLSMethod != "letsencrypt" || c.servedCert() != "/etc/node2/tls/fullchain.pem" {
		t.Fatalf("method %q, certificate %q", c.TLSMethod, c.servedCert())
	}

	// A failure leaves the self-signed certificate, and the summary must say that.
	c = &Config{AppDir: writeNodeEnv(t, ""), TLSMethod: "letsencrypt-ip", TLSDomain: "192.0.2.7", OpenVPNRoot: "/vpn"}
	c.issueLetsEncrypt(&cliRunner{err: errors.New("port 80 is in use")})
	if c.TLSMethod != "selfsigned" || c.servedCert() != "/vpn/server/pki/issued/server.crt" {
		t.Fatalf("after a failure: method %q, certificate %q", c.TLSMethod, c.servedCert())
	}

	r = &cliRunner{}
	(&Config{TLSMethod: "selfsigned"}).issueLetsEncrypt(r)
	if len(r.calls) != 0 {
		t.Fatalf("self-signed ran %q", r.calls)
	}
}

func TestSetupInfoCarriesThePKICertificate(t *testing.T) {
	root := t.TempDir()
	c := &Config{AppDir: writeNodeEnv(t, ""), DataBase: root, OpenVPNRoot: root, TLSMethod: "selfsigned"}
	cert := c.servedCert()
	if err := os.MkdirAll(filepath.Dir(cert), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cert, []byte("PEM\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := c.writeSetupInfo(noopRunner{}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(root, "setup-info"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "Certificate:\nPEM\n") {
		t.Fatalf("setup-info:\n%s", data)
	}
}
