// Copyright (c) 2026 anonysec
// SPDX-License-Identifier: MIT

package httpapi

import (
	"encoding/json"
	"net/http"
	"testing"
)

// TestConfigPreviewClassifiesWithoutApplying covers the preview branch of
// POST /sync/config: the panel asks how a change would be applied before
// saving, and the node must classify it (restart vs hot reload, live
// session count) without applying it.
func TestConfigPreviewClassifiesWithoutApplying(t *testing.T) {
	s := testServer(t)

	rec := do(t, s, http.MethodPost, "/sync/config",
		`{"tunnel_address":"auto","protocol":"both","ovpn_port":1194,"set_new_setting":true,"preview":true}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	body := envelopeOf(t, rec)
	if body["success"] != true {
		t.Fatalf("success = %v, want true (%s)", body["success"], rec.Body.String())
	}
	data, _ := body["data"].(map[string]any)
	if data["restart_required"] != true || data["changed"] != true || data["hot_reload"] != false {
		t.Fatalf("preview data = %v, want changed+restart_required", data)
	}
	if _, ok := data["live_sessions"]; !ok {
		t.Fatalf("preview data has no live_sessions: %v", data)
	}

	// Nothing was applied: the effective protocol is still the default.
	rec = do(t, s, http.MethodGet, "/sync/config", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET status = %d, want 200", rec.Code)
	}
	var getBody struct {
		Data struct {
			Settings struct {
				Protocol string `json:"Protocol"`
			} `json:"settings"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &getBody); err != nil {
		t.Fatal(err)
	}
	if getBody.Data.Settings.Protocol == "both" {
		t.Fatal("preview applied the protocol change")
	}
}

// Only a change that leaves server.conf alone keeps the clients connected. The
// panel warns the operator on restart_required.
func TestConfigPreviewTellsWhetherClientsDrop(t *testing.T) {
	s := testServer(t)
	for patch, restart := range map[string]bool{`{"Mssfix":1360}`: true, `{"TunnelAddress":"vpn.example.org"}`: false} {
		rec := do(t, s, http.MethodPost, "/sync/config", `{"set_new_setting":true,"preview":true,"settings":`+patch+`}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		data, _ := envelopeOf(t, rec)["data"].(map[string]any)
		if data["changed"] != true || data["restart_required"] != restart || data["hot_reload"] != !restart {
			t.Errorf("%s: preview data = %v, want restart_required=%v", patch, data, restart)
		}
	}
}
