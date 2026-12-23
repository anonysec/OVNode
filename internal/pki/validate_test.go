// Copyright (c) 2026 anonysec
// SPDX-License-Identifier: MIT

package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  string
}

// issue signs a certificate; parent nil means self-signed.
func issue(t *testing.T, parent *testCA, change func(*x509.Certificate)) (certPEM, keyPEM string, ca *testCA) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "server"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true,
	}
	if change != nil {
		change(tmpl)
	}
	issuer, signer := tmpl, key
	if parent != nil {
		issuer, signer = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	return certPEM, keyPEM, &testCA{cert, key, certPEM}
}

func asCA(c *x509.Certificate) {
	c.IsCA, c.KeyUsage, c.ExtKeyUsage = true, x509.KeyUsageCertSign, nil
	c.Subject.CommonName = "CA"
}

// These checks decide whether the panel may replace a node's PKI. Material that
// passes wrongly takes the whole node down.
func TestPushedCertificatesAreValidated(t *testing.T) {
	_, _, ca := issue(t, nil, asCA)
	_, _, otherCA := issue(t, nil, asCA)
	cert, key, _ := issue(t, ca, nil)
	_, otherKey, _ := issue(t, ca, nil)
	expired, expiredKey, _ := issue(t, ca, func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Minute) })
	clientOnly, clientKey, _ := issue(t, ca, func(c *x509.Certificate) {
		c.Subject.CommonName = "alice"
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	})
	anyUse, anyKey, _ := issue(t, ca, func(c *x509.Certificate) { c.ExtKeyUsage = nil })
	subCA, subKey, _ := issue(t, ca, asCA)

	for _, tc := range []struct{ name, ca, cert, key, want string }{
		{"valid", ca.pem, cert, key, ""},
		{"no usage restriction", ca.pem, anyUse, anyKey, ""},
		{"key of another certificate", ca.pem, cert, otherKey, "key does not match"},
		{"other CA", otherCA.pem, cert, key, "does not chain"},
		{"leaf in place of the CA", cert, cert, key, "not a CA"},
		{"CA in place of the server", ca.pem, subCA, subKey, "must not be a CA"},
		{"client certificate", ca.pem, clientOnly, clientKey, "serverAuth"},
		{"expired", ca.pem, expired, expiredKey, "expired"},
		{"two certificates", ca.pem, cert + anyUse, key, "trailing garbage"},
		{"empty key", ca.pem, cert, "", "empty PEM"},
		{"oversized", ca.pem, cert, key + strings.Repeat("\n", maxPEMField), "exceeds"},
	} {
		if err := ValidateServerCert(tc.ca, tc.cert, tc.key); !matches(err, tc.want) {
			t.Errorf("server, %s: %v, want %q", tc.name, err, tc.want)
		}
	}
	for _, tc := range []struct{ name, cn, cert, key, ca, want string }{
		{"valid", "alice", clientOnly, clientKey, ca.pem, ""},
		{"without a CA", "alice", clientOnly, clientKey, "", ""},
		{"another user", "bob", clientOnly, clientKey, ca.pem, "does not match"},
		{"key of another certificate", "alice", clientOnly, otherKey, ca.pem, "key does not match"},
		{"other CA", "alice", clientOnly, clientKey, otherCA.pem, "does not chain"},
	} {
		if err := ValidateClientCert(tc.cn, tc.cert, tc.key, tc.ca); !matches(err, tc.want) {
			t.Errorf("client, %s: %v, want %q", tc.name, err, tc.want)
		}
	}
}

func matches(err error, want string) bool {
	if want == "" {
		return err == nil
	}
	return err != nil && strings.Contains(err.Error(), want)
}

func TestRenewServerCertReplacesAWorkingPair(t *testing.T) {
	root := t.TempDir()
	t.Setenv("OpenVpnRoot", root)
	t.Setenv("RuntimeUser", "root")
	t.Setenv("RuntimeGroup", "0")
	writeTestCA(t, root)
	read := func(path string) string {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	if err := RenewServerCert(); err != nil {
		t.Fatal(err)
	}
	first := read(ServerCert())
	if err := RenewServerCert(); err != nil {
		t.Fatal(err)
	}
	second := read(ServerCert())
	if first == second {
		t.Fatal("the certificate was not replaced")
	}
	if err := ValidateServerCert(read(CACert()), second, read(ServerKey())); err != nil {
		t.Errorf("the renewed pair is not usable: %v", err)
	}
	if read(filepath.Join(PKIDir(), "renewed", "server.crt.bak")) != first {
		t.Error("the previous certificate was not kept")
	}
	if info, err := os.Stat(ServerKey()); err != nil || info.Mode().Perm()&0o007 != 0 {
		t.Errorf("server key: %v, %v", info, err)
	}
	if n := strings.Count(read(filepath.Join(PKIDir(), "index.txt")), "/CN=server"); n != 2 {
		t.Errorf("%d index entries for two certificates", n)
	}
}

// Without a CA key the node cannot sign. The working pair must stay.
func TestRenewServerCertKeepsThePairWhenItFails(t *testing.T) {
	root := t.TempDir()
	t.Setenv("OpenVpnRoot", root)
	writeTestCA(t, root)
	if err := RenewServerCert(); err != nil {
		t.Fatal(err)
	}
	cert, _ := os.ReadFile(ServerCert())
	key, _ := os.ReadFile(ServerKey())
	if err := os.Remove(filepath.Join(PKIDir(), "private", "ca.key")); err != nil {
		t.Fatal(err)
	}
	if Healthy() {
		t.Error("a PKI without the CA key is reported as healthy")
	}
	if err := RenewServerCert(); err == nil {
		t.Fatal("renewed without a CA key")
	}
	certNow, _ := os.ReadFile(ServerCert())
	keyNow, _ := os.ReadFile(ServerKey())
	if string(certNow) != string(cert) || string(keyNow) != string(key) {
		t.Error("the working pair was changed")
	}
}
