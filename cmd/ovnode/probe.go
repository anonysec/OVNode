// Copyright (c) 2026 anonysec
// SPDX-License-Identifier: MIT

package main

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"ovnode/internal/fsx"
	"ovnode/internal/httpapi"
	"ovnode/internal/pairing"
)

type contractRoute struct {
	Method   string   `json:"method"`
	Path     string   `json:"path"`
	Response []string `json:"response"`
	Raw      bool     `json:"response_raw"`
}

// readOnly reports whether the probe may send the real request. A profile
// download is a GET, but it issues a certificate for a user it does not know.
func (r contractRoute) readOnly() bool {
	return r.Method == http.MethodGet && !strings.Contains(r.Path, "{")
}

type prober struct {
	client  *http.Client
	base    string
	key     string
	panelID string
}

func (p *prober) do(method, path string) (*http.Response, error) {
	req, err := http.NewRequest(method, p.base+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("key", p.key)
	if p.panelID != "" {
		req.Header.Set("X-Panel-ID", p.panelID)
	}
	return p.client.Do(req)
}

// check returns nil if the agent answers the route as the panel expects.
//
// A read route gets the real request and must return a success envelope with
// every key the panel reads. A route that changes the node is never called.
// Its presence is taken from the Allow header the router sends for a method no
// route has; that answer comes before any handler runs.
func (p *prober) check(r contractRoute) error {
	if !r.readOnly() {
		resp, err := p.do(http.MethodOptions, strings.Replace(r.Path, "{uid}", "contract-probe", 1))
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 200))
			return fmt.Errorf("route not found: status %d %s", resp.StatusCode, strings.TrimSpace(string(body)))
		}
		allow := strings.Split(strings.ReplaceAll(resp.Header.Get("Allow"), " ", ""), ",")
		if !slices.Contains(allow, r.Method) {
			return fmt.Errorf("method not served, only %s", resp.Header.Get("Allow"))
		}
		return nil
	}

	resp, err := p.do(r.Method, r.Path)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if r.Raw && !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
		// The event stream never ends, so the body is not read.
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("status %d", resp.StatusCode)
		}
		return nil
	}
	var env struct {
		Success bool           `json:"success"`
		Msg     string         `json:"msg"`
		Data    map[string]any `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(&env); err != nil {
		return fmt.Errorf("status %d, not an envelope: %w", resp.StatusCode, err)
	}
	if resp.StatusCode != http.StatusOK || !env.Success || r.Raw {
		return fmt.Errorf("status %d: %s", resp.StatusCode, env.Msg)
	}
	for _, key := range r.Response {
		if _, ok := env.Data[key]; !ok {
			return fmt.Errorf("data.%s missing", key)
		}
	}
	return nil
}

// probeRoutes checks each route, prints one line for it and returns the counts.
func probeRoutes(p *prober, routes []contractRoute, out io.Writer) (pass, fail int) {
	for _, r := range routes {
		status := "OK"
		if err := p.check(r); err != nil {
			status = "FAIL  " + err.Error()
			fail++
		} else {
			pass++
			if !r.readOnly() {
				status = "OK (served, not called)"
			}
		}
		_, _ = fmt.Fprintf(out, "  %-7s %-32s %s\n", r.Method, r.Path, status)
	}
	_, _ = fmt.Fprintf(out, "\n  %d passed, %d failed\n", pass, fail)
	return pass, fail
}

// runProbeCheck checks the local agent against the contract the panel relies
// on. Port and key come from this instance's .env.
func runProbeCheck() {
	key := fsx.EnvOr("ApiKey", "")
	if key == "" {
		fmt.Fprintln(os.Stderr, "ovnode probe: no API key found in .env")
		os.Exit(1)
	}
	var routes []contractRoute
	if err := json.Unmarshal(httpapi.ContractJSON, &routes); err != nil {
		fmt.Fprintln(os.Stderr, "ovnode probe: bad contract.json: "+err.Error())
		os.Exit(1)
	}
	p := &prober{
		client: &http.Client{
			Timeout:   30 * time.Second,
			Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, // #nosec G402 -- local probe to self-signed agent
		},
		base:    "https://127.0.0.1:" + fsx.EnvOr("ApiPort", "2083"),
		key:     key,
		panelID: pairing.PanelID(),
	}
	if _, fail := probeRoutes(p, routes, os.Stdout); fail > 0 {
		os.Exit(1)
	}
}
