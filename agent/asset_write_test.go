package agent

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	rmm "github.com/amidaware/rmmagent/shared"
)

func fieldTestConfig(t *testing.T, serve http.HandlerFunc) *rmm.AgentConfig {
	t.Helper()
	server := httptest.NewTLSServer(serve)
	t.Cleanup(server.Close)
	path := filepath.Join(t.TempDir(), "test-ca.crt")
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	if err := os.WriteFile(path, cert, 0600); err != nil {
		t.Fatal(err)
	}
	return &rmm.AgentConfig{BaseURL: server.URL, Token: "unit-test-only", Cert: path, AgentID: "self"}
}

const ordinaryWrite = `{"operation":"custom","fields":[{"name":"Product","value":"東京"}]}`

func TestAssetWriteAuthenticated(t *testing.T) {
	for _, tc := range []struct {
		op, body, status string
		code, count      int
	}{
		{"custom", ordinaryWrite, "updated", 200, 1},
		{"metadata", `{"operation":"metadata","fields":[{"name":"Leased","value":false}]}`, "unchanged", 200, 0},
		{"rotate_admin", `{"operation":"rotate_admin"}`, "queued", 202, 1},
		{"rotate_admin", `{"operation":"rotate_admin"}`, "pending", 202, 0},
		{"bitlocker", `{"operation":"bitlocker","records":[]}`, "unchanged", 200, 0},
		{"refresh_overview", `{"operation":"refresh_overview"}`, "reported", 204, 1},
	} {
		t.Run(tc.op, func(t *testing.T) {
			cfg := fieldTestConfig(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Token unit-test-only" || r.Header.Get("Content-Type") != "application/json" || r.Method != "POST" {
					t.Error("incorrect authentication or request")
				}
				payload, _ := io.ReadAll(r.Body)
				var sent map[string]interface{}
				if json.Unmarshal(payload, &sent) != nil || sent["agent_id"] != nil {
					t.Error("invalid payload")
				}
				if tc.code == 204 {
					if r.URL.RequestURI() != "/api/v3/windows-overview/" || len(sent) != 1 || sent["native"] != true {
						t.Error("native report was not used")
					}
					w.WriteHeader(tc.code)
					return
				}
				if r.URL.RequestURI() != "/api/v3/asset-fields/" || sent["operation"] != tc.op {
					t.Error("incorrect writeback route")
				}
				if tc.op == "custom" && !bytes.Contains(payload, []byte("東京")) {
					t.Error("lost Unicode")
				}
				w.WriteHeader(tc.code)
				_ = json.NewEncoder(w).Encode(map[string]interface{}{"status": tc.status, "count": tc.count, "other": "hidden server detail"})
			})
			var out bytes.Buffer
			err := writeAsset(cfg, strings.NewReader(tc.body), &out, fieldSources{records: func(id string, records json.RawMessage) (json.RawMessage, error) {
				if tc.op != "bitlocker" || id != "self" {
					t.Fatal("unexpected escrow validation")
				}
				return records, nil
			}, overview: func(id string) map[string]interface{} {
				if id != "self" || tc.op != "refresh_overview" {
					t.Fatal("unexpected inventory request")
				}
				return map[string]interface{}{"native": true}
			}})
			if err != nil {
				t.Fatal(err)
			}
			var receipt writeResult
			if json.Unmarshal(out.Bytes(), &receipt) != nil || receipt.Status != tc.status || receipt.Count != tc.count || strings.Contains(out.String(), "hidden") {
				t.Fatal("bad receipt")
			}
		})
	}
}

func TestAssetWriteFailsClosed(t *testing.T) {
	var calls atomic.Int32
	cfg := fieldTestConfig(t, func(w http.ResponseWriter, r *http.Request) { calls.Add(1); w.WriteHeader(500) })
	for _, body := range []string{`not json`, `{"operation":"read"}`, `{"operation":"bitlocker","records":[]}`, `{"operation":"rotate_admin","value":"forbidden"}`, `{"operation":"refresh_overview","volumes":[]}`, `{"operation":"custom","fields":[],"agent_id":"other"}`, ordinaryWrite + strings.Repeat(" ", maxFieldBytes)} {
		if err := writeAsset(cfg, strings.NewReader(body), io.Discard, fieldSources{}); err == nil {
			t.Error("accepted invalid operation")
		}
	}
	for _, mutate := range []func(*rmm.AgentConfig){
		func(c *rmm.AgentConfig) { c.BaseURL = strings.Replace(c.BaseURL, "https:", "http:", 1) },
		func(c *rmm.AgentConfig) { c.BaseURL += "/other" },
		func(c *rmm.AgentConfig) { c.Insecure = "true" },
		func(c *rmm.AgentConfig) { c.AgentID = "" },
		func(c *rmm.AgentConfig) { c.Token = "" },
	} {
		c := *cfg
		mutate(&c)
		if err := writeAsset(&c, strings.NewReader(ordinaryWrite), io.Discard, fieldSources{}); err == nil {
			t.Error("accepted unsafe configuration")
		}
	}
	if calls.Load() != 0 {
		t.Fatal("invalid input reached server")
	}
}

func TestAssetWriteResponseIsolation(t *testing.T) {
	for _, tc := range []struct {
		code  int
		reply string
	}{
		{401, ""}, {403, ""}, {409, ""}, {429, ""}, {500, ""}, {307, ""}, {204, ""},
		{200, `{"status":"unchanged"}`}, {200, `{"status":"updated","count":0}`},
		{202, `{"status":"queued","count":1}`}, {200, strings.Repeat(" ", 1025)}, {200, "invalid"},
	} {
		var hits atomic.Int32
		cfg := fieldTestConfig(t, func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.Header().Set("Location", "/forbidden")
			w.WriteHeader(tc.code)
			if tc.reply == "" {
				_, _ = io.WriteString(w, "hidden server detail")
			} else {
				_, _ = io.WriteString(w, tc.reply)
			}
		})
		var out bytes.Buffer
		err := writeAsset(cfg, strings.NewReader(ordinaryWrite), &out, fieldSources{})
		if err == nil || strings.Contains(err.Error(), "hidden") || strings.Contains(err.Error(), cfg.Token) || out.Len() != 0 || hits.Load() != 1 {
			t.Fatalf("unsafe response handling for %d", tc.code)
		}
	}
}
