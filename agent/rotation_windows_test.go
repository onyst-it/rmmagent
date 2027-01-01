package agent

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"strings"
	"testing"
)

func TestGuardRejectsWindowsSessions(t *testing.T) {
	for _, login := range []string{managedLogin, "ONYST_ADMIN.LA", `HOST\Onyst_Admin.la`, "onyst_admin.la@example.test"} {
		if !sessionBlocksRotation(login, true) {
			t.Fatal("existing Windows logon was ignored")
		}
	}
	if !sessionBlocksRotation("", false) || sessionBlocksRotation("unrelated", true) {
		t.Fatal("session guard")
	}
}

func TestReceiptSurvivesDroppedReplies(t *testing.T) {
	var journal rotationRecord
	store := func(r rotationRecord) bool { journal = r; return true }
	count := 0
	update := func(r rotationRecord) bool { count++; return true }
	req := map[string]string{"rotation_id": strings.Repeat("a", 32), "kind": "rustdesk", "phase": "prepare"}
	first := rotationStep(journal, req, "local", store, update)
	retry := rotationStep(journal, req, "local", store, update)
	if first["candidate"] == "" || first["candidate"] != retry["candidate"] || count != 0 {
		t.Fatal("not idempotent")
	}
	req["phase"] = "apply"
	if rotationStep(journal, req, "local", store, func(rotationRecord) bool { return false })["status"] != "pending" {
		t.Fatal("unexpected confirmation")
	}
	for i := 0; i < 2; i++ {
		if rotationStep(journal, req, "local", store, update)["status"] != "applied" {
			t.Fatal("no receipt")
		}
	}
	if count != 1 {
		t.Fatal("applied twice")
	}
	req["phase"] = "commit"
	for i := 0; i < 2; i++ {
		rotationStep(journal, req, "local", store, update)
	}
	if journal.Password != "" || journal.Phase != "committed" {
		t.Fatal("candidate not cleared")
	}
	req["phase"] = "prepare"
	req["rotation_id"] = strings.Repeat("b", 32)
	if rotationStep(journal, req, "local", store, update)["status"] != "pending" {
		t.Fatal("stale parent")
	}
}

func TestLocalEnvelopeAndJournal(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	target := base64.StdEncoding.EncodeToString(der)
	req := map[string]string{"rotation_id": strings.Repeat("b", 32), "kind": "admin", "phase": "prepare"}
	var r rotationRecord
	never := func(rotationRecord) bool { t.Fatal("real update never allowed"); return false }
	if rotationStep(r, req, target, func(rotationRecord) bool { return false }, never)["status"] != "pending" {
		t.Fatal("no durable save")
	}
	reply := rotationStep(r, req, target, func(v rotationRecord) bool { r = v; return true }, never)
	if reply["candidate"] != "" || reply["sealed"] == "" {
		t.Fatal("unsafe response")
	}
	box, err := base64.StdEncoding.DecodeString(reply["sealed"])
	if err != nil {
		t.Fatal(err)
	}
	secret, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, key, box, []byte("ONYST-admin:"+r.ID))
	if err != nil || string(secret) != r.Password {
		t.Fatal("invalid sealed record")
	}
	if len(r.Password) != adminPasswordLength {
		t.Fatalf("expected %d-character admin candidate, got %d", adminPasswordLength, len(r.Password))
	}
	for _, c := range r.Password {
		if !strings.ContainsRune(adminPasswordAlphabet, c) {
			t.Fatalf("unexpected admin candidate character %q", c)
		}
	}
}
