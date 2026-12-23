// Copyright (c) 2026 anonysec
// SPDX-License-Identifier: MIT

// Package installer is the part of install.sh that used to shell out to an
// inline python3 heredoc. Each function reproduces one helper: the JSON
// journal read and write, the identity hash, the state safety bundle, the
// restore after a failed activation, and the status probe. The output is
// byte-shaped to match the python so the existing test harness keeps passing.
package installer

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"ovnode/internal/fsx"
)

// ── Identity (identity_sha) ─────────────────────────────────────────────

// IdentitySHA is the sha256 hex of node-name + "|" + api-key.
func IdentitySHA(name, key string) string {
	h := sha256.Sum256([]byte(name + "|" + key))
	return hex.EncodeToString(h[:])
}

// ── State safety snapshot (state_safety_bundle) ─────────────────────────

// Walk rules, matching the python helper byte-for-byte:
//   - skip update-maintenance and update-state.json
//   - follow only regular files (symlinks excluded, like tarfile default
//     dereference=False would not make them regular)
//   - compute a sha256 of every included member
//
// addTree is the archive-side wrapper: source root -> archive prefix.
// A directory listed in skip is left out: the caller archives it by itself.
func addToArchive(w *tar.Writer, src, prefix string, members map[string]string, skip ...string) error {
	return filepath.Walk(src, func(p string, info os.FileInfo, werr error) error {
		if werr != nil {
			return nil
		}
		if p == src {
			return nil
		}
		if info.IsDir() && slices.Contains(skip, p) {
			return filepath.SkipDir
		}
		base := filepath.Base(p)
		if base == "update-maintenance" || base == "update-state.json" {
			return nil
		}
		if info.Mode()&os.ModeSymlink != 0 {
			if info.Mode().IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if info.IsDir() || !info.Mode().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		relArc := filepath.ToSlash(filepath.Join(prefix, rel))
		f, err := fsx.OpenFileNoFollow(p, os.O_RDONLY, 0)
		if err != nil {
			return nil
		}
		hdr := &tar.Header{
			Name:     relArc,
			Size:     info.Size(),
			Mode:     0o644,
			ModTime:  time.Unix(0, 0),
			Typeflag: tar.TypeReg,
		}
		if err := w.WriteHeader(hdr); err != nil {
			_ = f.Close()
			return err
		}
		if _, err := io.Copy(w, f); err != nil {
			_ = f.Close()
			return err
		}
		_ = f.Close()
		h := sha256.New()
		f2, err2 := fsx.OpenFileNoFollow(p, os.O_RDONLY, 0)
		if err2 != nil {
			return err2
		}
		if _, err := io.Copy(h, f2); err != nil {
			_ = f2.Close()
			return err
		}
		_ = f2.Close()
		members[relArc] = hex.EncodeToString(h.Sum(nil))
		return nil
	})
}

func readEnv(path string) map[string]string {
	out := map[string]string{}
	f, err := os.Open(path) // #nosec G304 -- path is built from fixed fsx paths and validated config
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if idx := strings.IndexByte(line, '='); idx >= 0 {
			out[strings.TrimSpace(line[:idx])] = strings.TrimSpace(line[idx+1:])
		}
	}
	return out
}

// Limits on a bundle, for writing and restoring alike. A user is about eight
// files and 100 manifest bytes per file, so 10000 users stay far below both.
const (
	maxBundleMembers  = 500_000
	maxBundleManifest = 64 << 20
)

// readManifest reads the manifest member and reports one that is too large, as
// a cut-off manifest would only look like bad JSON.
func readManifest(r io.Reader) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r, maxBundleManifest+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxBundleManifest {
		return nil, fmt.Errorf("manifest exceeds %d bytes", maxBundleManifest)
	}
	return raw, nil
}

// Bundle writes the state safety snapshot and returns its final path.
func Bundle(appDir, nodeData, ovpnRoot, backupRoot, node, fromVersion string) (string, error) {
	now := time.Now().UTC()
	stamp := now.Format("20060102_150405")
	final := filepath.Join(backupRoot, "ovnode-state-pre-update-"+stamp+".tar.gz")
	if err := os.MkdirAll(backupRoot, 0o755); err != nil { // #nosec G301 -- install tree must be traversable by the runtime user
		return "", err
	}
	if err := os.MkdirAll(nodeData, 0o755); err != nil { // #nosec G301 -- install tree must be traversable by the runtime user
		return "", err
	}

	fd, err := os.CreateTemp(backupRoot, ".ovnode-state-*.part")
	if err != nil {
		return "", err
	}
	tmp := fd.Name()
	cleanup := func() { _ = fd.Close(); _ = os.Remove(tmp) }

	gw, err := gzip.NewWriterLevel(fd, gzip.DefaultCompression)
	if err != nil {
		cleanup()
		return "", err
	}
	tw := tar.NewWriter(gw)

	members := map[string]string{}

	// node.env (the .env file).
	addFileEntry := func(path, arc string) error {
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return nil
		}
		f, err := fsx.OpenFileNoFollow(path, os.O_RDONLY, 0)
		if err != nil {
			return nil
		}
		hdr := &tar.Header{
			Name:     arc,
			Size:     info.Size(),
			Mode:     0o600,
			ModTime:  time.Unix(0, 0),
			Typeflag: tar.TypeReg,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			_ = f.Close()
			return err
		}
		if _, err := io.Copy(tw, f); err != nil {
			_ = f.Close()
			return err
		}
		_ = f.Close()
		h := sha256.New()
		f2, err2 := fsx.OpenFileNoFollow(path, os.O_RDONLY, 0)
		if err2 != nil {
			return err2
		}
		if _, err := io.Copy(h, f2); err != nil {
			_ = f2.Close()
			return err
		}
		_ = f2.Close()
		members[arc] = hex.EncodeToString(h.Sum(nil))
		return nil
	}
	if err := addFileEntry(filepath.Join(appDir, ".env"), "node.env"); err != nil {
		cleanup()
		return "", err
	}

	ovpnDirs := []string{"server", "ccd", "ovnode"}
	// data/, without the OpenVPN directories below: by default they sit under
	// the data directory, and every file in them was archived twice.
	var skip []string
	for _, sub := range ovpnDirs {
		skip = append(skip, filepath.Join(ovpnRoot, sub))
	}
	if err := addToArchive(tw, filepath.Clean(nodeData), "data", members, skip...); err != nil {
		cleanup()
		return "", err
	}
	// openvpn/{server,ccd,ovnode}
	for _, sub := range ovpnDirs {
		src := filepath.Join(ovpnRoot, sub)
		if info, err := os.Stat(src); err == nil && info.IsDir() {
			if err := addToArchive(tw, src, filepath.ToSlash(filepath.Join("openvpn", sub)), members); err != nil {
				cleanup()
				return "", err
			}
		}
	}
	// tls/{TlsKeyFile, TlsCertFile}
	env := readEnv(filepath.Join(appDir, ".env"))
	for _, key := range []string{"TlsKeyFile", "TlsCertFile"} {
		target := env[key]
		if target != "" {
			if info, err := os.Stat(target); err == nil && info.Mode().IsRegular() {
				if err := addFileEntry(target, filepath.ToSlash(filepath.Join("tls", filepath.Base(target)))); err != nil {
					cleanup()
					return "", err
				}
			}
		}
	}

	// manifest
	manifest := map[string]any{
		"format":         "ovnode-state",
		"format_version": 1,
		"node":           node,
		"from_version":   fromVersion,
		"created_at":     now.Format(time.RFC3339Nano),
		"members":        members,
	}
	manifestData, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		cleanup()
		return "", err
	}
	manifestData = append(manifestData, '\n')
	stageTmp, err := os.CreateTemp("", "ovnode-manifest-*")
	if err != nil {
		cleanup()
		return "", err
	}
	stageTmpName := stageTmp.Name()
	if _, err := stageTmp.Write(manifestData); err != nil {
		_ = stageTmp.Close()
		_ = os.Remove(stageTmpName)
		cleanup()
		return "", err
	}
	_ = stageTmp.Close()
	info, _ := os.Stat(stageTmpName)
	hdr := &tar.Header{
		Name:     "manifest.json",
		Size:     info.Size(),
		Mode:     0o644,
		ModTime:  time.Unix(0, 0),
		Typeflag: tar.TypeReg,
	}
	if err := tw.WriteHeader(hdr); err != nil {
		_ = os.Remove(stageTmpName)
		cleanup()
		return "", err
	}
	mf, err := os.Open(stageTmpName) // #nosec G304 -- path is built from fixed fsx paths and validated config
	if err != nil {
		_ = os.Remove(stageTmpName)
		cleanup()
		return "", err
	}
	if _, err = io.Copy(tw, mf); err != nil {
		_ = mf.Close()
		_ = os.Remove(stageTmpName)
		cleanup()
		return "", err
	}
	_ = mf.Close()
	_ = os.Remove(stageTmpName)
	if err := tw.Close(); err != nil {
		cleanup()
		return "", err
	}
	if err := gw.Close(); err != nil {
		cleanup()
		return "", err
	}
	if err := fd.Sync(); err != nil {
		cleanup()
		return "", err
	}
	if err := fd.Close(); err != nil {
		cleanup()
		return "", err
	}
	// verify the bundle
	{
		vf, err := os.Open(tmp) // #nosec G304 -- path is built from fixed fsx paths and validated config
		if err != nil {
			cleanup()
			return "", err
		}
		vr, verr := gzip.NewReader(vf)
		if verr != nil {
			_ = vf.Close()
			cleanup()
			return "", verr
		}
		defer vr.Close()
		tv := tar.NewReader(vr)
		names := map[string]bool{}
		var parsed map[string]any
		for {
			h, err := tv.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				_ = vf.Close()
				cleanup()
				return "", err
			}
			if h.Typeflag == tar.TypeReg {
				names[h.Name] = true
			}
		}
		if _, err := io.Copy(io.Discard, io.LimitReader(vr, 512<<20)); err != nil {
			_ = vf.Close()
			cleanup()
			return "", err
		}
		_ = vr.Close()
		_ = vf.Close()
		// read the manifest from the validated archive
		vf2, err := os.Open(tmp) // #nosec G304 -- path is built from fixed fsx paths and validated config
		if err != nil {
			cleanup()
			return "", err
		}
		vr2, err := gzip.NewReader(vf2)
		if err != nil {
			_ = vf2.Close()
			cleanup()
			return "", err
		}
		defer vr2.Close()
		tv2 := tar.NewReader(vr2)
		for {
			h, err := tv2.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				_ = vf2.Close()
				cleanup()
				return "", err
			}
			if h.Name == "manifest.json" {
				raw, rerr := readManifest(tv2)
				if rerr != nil {
					_ = vf2.Close()
					cleanup()
					return "", fmt.Errorf("unsafe state backup: read manifest: %w", rerr)
				}
				if jerr := json.Unmarshal(raw, &parsed); jerr != nil {
					_ = vf2.Close()
					cleanup()
					return "", fmt.Errorf("unsafe state backup: bad manifest: %w", jerr)
				}
			}
		}
		_ = vr2.Close()
		_ = vf2.Close()
		unsafe := false
		for n := range names {
			if strings.HasPrefix(n, "/") || strings.Contains(n, "..") {
				unsafe = true
			}
		}
		if !names["manifest.json"] || unsafe {
			cleanup()
			return "", fmt.Errorf("bundle verification failed")
		}
		mf2, _ := parsed["format"].(string)
		if mf2 != "ovnode-state" {
			cleanup()
			return "", fmt.Errorf("bundle verification failed: bad manifest")
		}
		// A bundle that Restore would refuse is no safety net.
		if len(members) > maxBundleMembers {
			cleanup()
			return "", fmt.Errorf("bundle verification failed: %d files, limit %d", len(members), maxBundleMembers)
		}
	}
	if err := os.Rename(tmp, final); err != nil {
		cleanup()
		return "", err
	}
	if err := os.Chmod(final, 0o600); err != nil {
		return "", err
	}
	// retention: keep 5 bundles
	entries, _ := filepath.Glob(filepath.Join(backupRoot, "ovnode-state-pre-update-*.tar.gz"))
	if len(entries) > 5 {
		sort.Strings(entries)
		for _, e := range entries[:len(entries)-5] {
			_ = os.Remove(e)
		}
	}
	return final, nil
}

// ── Restore (state_restore) ──────────────────────────────────────────────

// Restore applies a safety bundle.
func Restore(bundle, appDir, dataBase, ovpnRoot string) error {
	f, err := os.Open(bundle) // #nosec G304 -- path is built from fixed fsx paths and validated config
	if err != nil {
		return err
	}
	defer f.Close()
	gr, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gr.Close()
	tr := tar.NewReader(gr)
	names := map[string]bool{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if h.Typeflag == tar.TypeSymlink || h.Typeflag == tar.TypeLink {
			return fmt.Errorf("unsafe state backup: link member %s", h.Name)
		}
		if h.Typeflag == tar.TypeReg {
			names[h.Name] = true
		}
	}
	if !names["manifest.json"] {
		return fmt.Errorf("unsafe state backup: no manifest")
	}
	for n := range names {
		if strings.HasPrefix(n, "/") || filepath.IsAbs(n) || strings.Contains(n, "..") {
			return fmt.Errorf("unsafe state backup: unsafe member")
		}
	}
	// read manifest
	f2, err := os.Open(bundle) // #nosec G304 -- path is built from fixed fsx paths and validated config
	if err != nil {
		return err
	}
	defer f2.Close()
	gr2, err := gzip.NewReader(f2)
	if err != nil {
		return err
	}
	defer gr2.Close()
	tr2 := tar.NewReader(gr2)
	var rawManifest []byte
	for {
		h, err := tr2.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			break
		}
		if h.Name == "manifest.json" {
			var rerr error
			rawManifest, rerr = readManifest(tr2)
			if rerr != nil {
				return fmt.Errorf("unsafe state backup: read manifest: %w", rerr)
			}
		}
	}
	var manifest struct {
		Format  string            `json:"format"`
		Members map[string]string `json:"members"`
	}
	if err := json.Unmarshal(rawManifest, &manifest); err != nil {
		return fmt.Errorf("unsafe state backup: bad manifest")
	}
	if manifest.Format != "ovnode-state" {
		return fmt.Errorf("unsafe state backup: bad manifest")
	}
	if len(manifest.Members) > maxBundleMembers {
		return fmt.Errorf("unsafe state backup: too many members")
	}
	for rel := range manifest.Members {
		if strings.HasPrefix(rel, "/") || filepath.IsAbs(rel) || strings.Contains(rel, "..") {
			return fmt.Errorf("unsafe state backup: unsafe manifest member")
		}
	}
	expected := manifest.Members

	// stage extraction
	staged, err := os.MkdirTemp("", "ovnode-restore-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(staged)
	// extract all
	f3, _ := os.Open(bundle) // #nosec G304 -- path is built from fixed fsx paths and validated config
	defer f3.Close()
	gr3, _ := gzip.NewReader(f3)
	tr3 := tar.NewReader(gr3)
	const maxRestoreTotal = 512 << 20
	var restoreTotal int64
	for {
		h, err := tr3.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		restoreTotal += h.Size
		if restoreTotal > maxRestoreTotal {
			return fmt.Errorf("unsafe state backup: archive exceeds %d bytes", maxRestoreTotal)
		}
		remaining := maxRestoreTotal - (restoreTotal - h.Size)
		dst := filepath.Join(staged, h.Name) // #nosec G305 -- member name validated: not absolute, contains no "..", and staged path re-checked above
		cleanStaged := filepath.Clean(staged) + string(os.PathSeparator)
		if !strings.HasPrefix(filepath.Clean(dst)+string(os.PathSeparator), cleanStaged) {
			return fmt.Errorf("unsafe state backup: member escapes staging: %s", h.Name)
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil { // #nosec G301 -- install tree must be traversable by the runtime user
			return err
		}
		out, err := os.Create(dst) // #nosec G304 -- path is built from fixed fsx paths and validated config
		if err != nil {
			return err
		}
		written, err := io.Copy(out, io.LimitReader(tr3, remaining))
		if err != nil {
			_ = out.Close()
			return err
		}
		if written != h.Size {
			_ = out.Close()
			return fmt.Errorf("unsafe state backup: size mismatch on %s", h.Name)
		}
		_ = out.Close()
	}
	// verify checksums
	for rel, digest := range expected {
		f, err := os.Open(filepath.Join(staged, rel)) // #nosec G304 -- path is built from fixed fsx paths and validated config
		if err != nil {
			return fmt.Errorf("state backup checksum mismatch: %s", rel)
		}
		h := sha256.New()
		if _, err := io.Copy(h, f); err != nil {
			_ = f.Close()
			return fmt.Errorf("state backup checksum read: %s: %w", rel, err)
		}
		_ = f.Close()
		if hex.EncodeToString(h.Sum(nil)) != digest {
			return fmt.Errorf("state backup checksum mismatch: %s", rel)
		}
	}
	// apply
	for rel := range expected {
		var dst string
		if rel == "node.env" {
			dst = filepath.Join(appDir, ".env")
		} else if strings.HasPrefix(rel, "data/") {
			dst = filepath.Join(dataBase, filepath.FromSlash(strings.TrimPrefix(rel, "data/")))
		} else if strings.HasPrefix(rel, "openvpn/") {
			dst = filepath.Join(ovpnRoot, filepath.FromSlash(strings.TrimPrefix(rel, "openvpn/")))
		} else if strings.HasPrefix(rel, "tls/") {
			continue // certs restore via repair flow
		} else {
			return fmt.Errorf("unsafe state backup: unknown member %s", rel)
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil { // #nosec G301 -- install tree must be traversable by the runtime user
			return err
		}
		src := filepath.Join(staged, filepath.FromSlash(rel))
		in, err := os.Open(src) // #nosec G304 -- path is built from fixed fsx paths and validated config
		if err != nil {
			return err
		}
		fd, err := os.CreateTemp(filepath.Dir(dst), ".ovnode-restore-*")
		if err != nil {
			_ = in.Close()
			return err
		}
		tmp := fd.Name()
		if _, err := io.Copy(fd, in); err != nil {
			_ = in.Close()
			_ = fd.Close()
			_ = os.Remove(tmp)
			return err
		}
		_ = in.Close()
		_ = fd.Close()
		b := filepath.Base(dst)
		if strings.HasSuffix(dst, ".env") || b == "key.pem" || b == "ca.key" ||
			b == "tls.key" || b == "server.key" || strings.HasSuffix(dst, ".key") {
			if err := os.Chmod(tmp, 0o600); err != nil { // ponytail: per-member manifest modes on upgrade
				_ = os.Remove(tmp)
				return err
			}
		} else if strings.Contains(dst, "scripts/") || strings.HasSuffix(dst, "/ovnode") {
			if err := os.Chmod(tmp, 0o755); err != nil { // #nosec G302 -- public/runtime-readable file
				_ = os.Remove(tmp)
				return err
			}
		}
		if err := os.Rename(tmp, dst); err != nil {
			_ = os.Remove(tmp)
			return err
		}
	}
	fmt.Println("state restored")
	return nil
}
