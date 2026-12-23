// Copyright (c) 2026 anonysec
// SPDX-License-Identifier: MIT

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"ovnode/internal/httpapi"
)

func contractRoutes(t *testing.T) []contractRoute {
	t.Helper()
	var routes []contractRoute
	if err := json.Unmarshal(httpapi.ContractJSON, &routes); err != nil {
		t.Fatal(err)
	}
	return routes
}

// fakeNode serves the contract from a real ServeMux and records which routes
// that change something were called.
func fakeNode(t *testing.T, routes []contractRoute, get http.HandlerFunc) (*prober, *[]string) {
	t.Helper()
	var changed []string
	mux := http.NewServeMux()
	for _, r := range routes {
		mux.HandleFunc(r.Method+" "+r.Path, func(w http.ResponseWriter, req *http.Request) {
			if !r.readOnly() {
				changed = append(changed, r.Method+" "+r.Path)
				return
			}
			if get != nil {
				get(w, req)
				return
			}
			if r.Raw {
				w.Header().Set("Content-Type", "application/octet-stream")
				return
			}
			w.Header().Set("Content-Type", "application/json")
			keys := make([]string, len(r.Response))
			for i, k := range r.Response {
				keys[i] = fmt.Sprintf("%q:null", k)
			}
			_, _ = fmt.Fprintf(w, `{"success":true,"msg":"","data":{%s}}`, strings.Join(keys, ","))
		})
	}
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return &prober{client: srv.Client(), base: srv.URL, key: "k", panelID: "panel"}, &changed
}

// The probe used to send every request, so checking a node restarted OpenVPN,
// renewed its certificate and started an update.
func TestProbeChangesNothing(t *testing.T) {
	routes := contractRoutes(t)
	p, changed := fakeNode(t, routes, nil)
	var out strings.Builder
	if pass, fail := probeRoutes(p, routes, &out); fail != 0 || pass != len(routes) {
		t.Fatalf("%d passed, %d failed:\n%s", pass, fail, out.String())
	}
	if len(*changed) != 0 {
		t.Fatalf("the probe called %v", *changed)
	}
}

func TestProbeFailsOnRefusalsAndMissingRoutes(t *testing.T) {
	routes := contractRoutes(t)
	reads := 0
	for _, r := range routes {
		if r.readOnly() {
			reads++
		}
	}
	// Anything below 500 used to count as a pass.
	for name, get := range map[string]http.HandlerFunc{
		"409": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusConflict)
			_, _ = io.WriteString(w, `{"success":false,"msg":"paired with another panel","data":null}`)
		},
		"refused": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"success":false,"msg":"forbidden","data":null}`)
		},
	} {
		p, _ := fakeNode(t, routes, get)
		if _, fail := probeRoutes(p, routes, io.Discard); fail != reads {
			t.Errorf("%s: %d failed, want the %d read routes", name, fail, reads)
		}
	}

	p, _ := fakeNode(t, routes[:1], nil)
	if pass, _ := probeRoutes(p, routes, io.Discard); pass != 1 {
		t.Errorf("a node with one route passed %d", pass)
	}
	p, _ = fakeNode(t, []contractRoute{{Method: "GET", Path: "/sync/user"}}, nil)
	if err := p.check(contractRoute{Method: "PUT", Path: "/sync/user"}); err == nil {
		t.Error("a route with another method passed")
	}
	p, _ = fakeNode(t, []contractRoute{{Method: "GET", Path: "/sync/status"}}, nil)
	if err := p.check(contractRoute{Method: "GET", Path: "/sync/status", Response: []string{"version"}}); err == nil {
		t.Error("a missing data key passed")
	}
}
