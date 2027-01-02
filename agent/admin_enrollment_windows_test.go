package agent

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestAdminEligibility(t *testing.T) {
	members := []adminMember{{Account: "LAB\\" + managedLogin, Source: "Local", Type: "User"}}
	for _, tc := range []struct {
		product     string
		flags, rid  uint32
		name, state string
	}{
		{"WinNT", 512, 1024, managedLogin, "request"},
		{"ServerNT", 512, 1024, managedLogin, "request"},
		{"LanmanNT", 512, 1024, managedLogin, "unsupported"},
		{"WinNT", 514, 1024, managedLogin, "disabled"},
		{"WinNT", 528, 1024, managedLogin, "disabled"},
		{"WinNT", 512, 500, managedLogin, "review"},
		{"WinNT", 512, 1024, "other", "review"},
	} {
		if got := eligibleLocalAdmin(tc.product, members, tc.name, tc.flags, tc.rid); got != tc.state {
			t.Fatalf("wanted %s got %s", tc.state, got)
		}
	}
	members[0].Source = "DOMAIN"
	if eligibleLocalAdmin("WinNT", members, managedLogin, 512, 1024) != "review" {
		t.Fatal("foreign account accepted")
	}
	a := Agent{AgentID: "fixture", Token: "fixture", BaseURL: "https://rmm.onyst.it"}
	if a.verifiedOverviewURL() == "" {
		t.Fatal("valid origin denied")
	}
	for _, u := range []string{"http://rmm.onyst.it", "https://rmm.onyst.it.evil.test", "https://rmm.onyst.it@wrong.test", "https://rmm.onyst.it/?x"} {
		a.BaseURL = u
		if a.verifiedOverviewURL() != "" {
			t.Fatal("untrusted origin")
		}
	}
	a.BaseURL = "https://rmm.onyst.it"
	a.Insecure = true
	if a.verifiedOverviewURL() != "" {
		t.Fatal("insecure mode")
	}
}

func TestAdminEnrollment(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 4096)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	o := adminOffer{Agent: "fixture", Client: 7, Recipient: base64.StdEncoding.EncodeToString(der)}
	raw, _ := json.Marshal(o)
	now := time.Now()
	fixture, ok := o.grant("fixture", "sid", now)
	if !ok || !fixture.accepts(fixture.binding, "sid", now) || fixture.accepts("", "sid", now) ||
		fixture.accepts(fixture.binding, "another", now) || fixture.accepts(fixture.binding, "sid", now.Add(2*time.Hour)) {
		t.Fatal("grant scope")
	}
	if _, ok := o.grant("another", "sid", now); ok {
		t.Fatal("wrong endpoint")
	}
	missing, ok := o.grant("fixture", "missing", now)
	if !ok || missing.accepts(missing.binding, "sid", now) || !missing.accepts(missing.binding, "missing", now) {
		t.Fatal("missing account grant")
	}
	if fixture.accepts(fixture.binding, "missing", now) {
		t.Fatal("missing account satisfied a grant for an existing identity")
	}
	other := o
	other.Client++
	change, _ := other.grant("fixture", "sid", now)
	if change.binding == fixture.binding {
		t.Fatal("client not bound")
	}
	inventory := func() (string, string) { return "sid", "request" }
	var offers, acks int
	post := func(body []byte) (int, []byte) {
		var data map[string]interface{}
		if json.Unmarshal(body, &data) != nil || strings.Contains(string(body), o.Recipient) {
			t.Fatal("invalid report")
		}
		switch data["admin_setup"] {
		case "request":
			offers++
			return 200, raw
		case "ready":
			if data["admin_binding"] != fixture.binding {
				t.Fatal("bad confirmation")
			}
			acks++
			if acks == 1 {
				return 0, nil
			}
			return 204, nil
		default:
			t.Fatal("unexpected stage")
		}
		return 0, nil
	}
	accept := func(g adminGrant) bool { return g.binding == fixture.binding }
	for i := 0; i < 2; i++ {
		if exchangeAdmin(map[string]interface{}{}, "fixture", post, inventory, accept) != (i == 1) {
			t.Fatal("lost acknowledgement")
		}
	}
	if offers != 2 || acks != 2 {
		t.Fatal("no retry")
	}
	never := func(adminGrant) bool { t.Fatal("unexpected activation"); return false }
	for _, state := range []string{"missing", "disabled", "manual", "unsupported", "review"} {
		inv := func() (string, string) { return "", state }
		if !exchangeAdmin(map[string]interface{}{}, "fixture", func([]byte) (int, []byte) { return 204, nil }, inv, never) {
			t.Fatal("inventory blocked")
		}
	}
	for _, status := range []int{200, 204, 302, 401, 500} {
		if exchangeAdmin(map[string]interface{}{}, "fixture", func([]byte) (int, []byte) { return status, []byte("{}") }, inventory, never) {
			t.Fatal("invalid grant accepted")
		}
	}
}
