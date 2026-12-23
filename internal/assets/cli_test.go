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

// runCLI sources the operator CLI without running main and executes script in
// the same shell, so a test can call one function at a time. The CLI is a copy
// in a temp dir: nothing is read from or written to an installed node.
func runCLI(t *testing.T, env []string, script string) (string, error) {
	t.Helper()
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
	dir := t.TempDir()
	for _, name := range []string{"lib.sh", "ovnode.sh"} {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		body := string(data)
		if name == "ovnode.sh" {
			trimmed := strings.TrimSuffix(strings.TrimRight(body, "\n"), `main "$@"`)
			if trimmed == strings.TrimRight(body, "\n") {
				t.Fatal("ovnode.sh no longer ends with the main call")
			}
			body = trimmed
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("bash", "-c", `. "$CLI_UNDER_TEST"; `+script)
	cmd.Env = append([]string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "NO_COLOR=1", "LC_ALL=C",
		"CLI_UNDER_TEST=" + filepath.Join(dir, "ovnode.sh"),
	}, env...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

const printIdentity = `printf '%s\n' "app=$AppDir" "instance=$INSTANCE" "env=$Instance" "data=$DATA_BASE" ` +
	`"vpn=$OPENVPN_ROOT" "log=$LOG_DIR" "unit=$SYSTEMD_SERVICE" "installer=$INSTALLER" "cli=$CLI_NAME" "pairing=$PAIRING_FILE"`

// --instance must move every derived path and name together. Only the unit name
// used to change, so an uninstall removed the first node's app.
func TestInstanceFlagMovesEveryPath(t *testing.T) {
	for _, args := range []string{"--instance node2 uninstall --purge", "uninstall --purge --instance node2"} {
		out, err := runCLI(t, nil, "parse_args "+args+"; "+printIdentity)
		if err != nil {
			t.Fatalf("%s: %v\n%s", args, err, out)
		}
		want := strings.Join([]string{
			"app=/opt/node2", "instance=node2", "env=node2", "data=/var/lib/node2",
			"vpn=/var/lib/node2/openvpn", "log=/var/log/node2", "unit=node2.service",
			"installer=/opt/node2/install.sh", "cli=node2",
			"pairing=/var/lib/node2/state/pairing.json",
		}, "\n") + "\n"
		if out != want {
			t.Fatalf("%s:\ngot\n%s\nwant\n%s", args, out, want)
		}
	}
}

func TestInstanceFlagReadsThatInstancesDeclaredPaths(t *testing.T) {
	app := t.TempDir()
	env := "Instance=node2\nOpenVpnRoot=/srv/vpn2\nLogDir=/srv/log2\n"
	if err := os.WriteFile(filepath.Join(app, ".env"), []byte(env), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := runCLI(t, []string{"AppDir=" + app}, "parse_args --instance node2 status; "+printIdentity)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, want := range []string{"app=" + app + "\n", "vpn=/srv/vpn2\n", "log=/srv/log2\n", "unit=node2.service\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
}

func TestInstanceFlagRejectsPathNames(t *testing.T) {
	for _, name := range []string{"../etc", "a/b", "-x", "a b"} {
		out, err := runCLI(t, nil, `parse_args --instance "`+name+`" status; echo REACHED`)
		if err == nil || strings.Contains(out, "REACHED") {
			t.Errorf("%q was accepted:\n%s", name, out)
		}
	}
}
