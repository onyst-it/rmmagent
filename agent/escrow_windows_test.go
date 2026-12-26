package agent

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestVolumeIdentifiers(t *testing.T) {
	const guid = "14DE31EA-BC35-43E0-916C-A4FA2FAE6D07"
	if volumeGUID("{"+strings.ToLower(guid)+"}", "") != guid {
		t.Fatal("persistent id")
	}
	if volumeGUID("", `\\?\Volume{14de31ea-bc35-43e0-916c-a4fa2fae6d07}\`) != guid {
		t.Fatal("unlettered volume")
	}
	if volumeGUID("C:", "D:") != "" {
		t.Fatal("letters must not identify a volume")
	}
}

func TestEscrowOriginBinding(t *testing.T) {
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const volume = "2234DD3D-32C4-4FAD-92FF-ABC123000000"
	const id = "C6F56A09-F069-4657-9413-C9430000AAAA"
	sealed := base64.StdEncoding.EncodeToString(make([]byte, 384))
	message := strings.Join([]string{"ONYST-escrow-v1", "pilot", volume, id, sealed}, "\n")
	item := signedRecord{sealed, base64.StdEncoding.EncodeToString(ed25519.Sign(private, []byte(message)))}
	if !validRecord(pub, "pilot", volume, id, item) {
		t.Fatal("valid source")
	}
	if validRecord(pub, "other", volume, id, item) || validRecord(pub, "pilot", id, volume, item) {
		t.Fatal("cross-scope replay")
	}
	row := map[string]string{"volume": volume, "id": id, "sealed": sealed, "signature": item.Signature}
	raw, _ := json.Marshal([]map[string]string{row})
	if _, err := checkedScriptRecords(pub, "pilot", raw); err != nil {
		t.Fatal(err)
	}
	if _, err := checkedScriptRecords(pub, "other", raw); err == nil {
		t.Fatal("foreign record")
	}
	row["extra"] = "not accepted"
	raw, _ = json.Marshal([]map[string]string{row})
	if _, err := checkedScriptRecords(pub, "pilot", raw); err == nil {
		t.Fatal("unexpected data was accepted")
	}
	item.Sealed = "not a sealed record"
	if validRecord(pub, "pilot", volume, id, item) {
		t.Fatal("unsealed material")
	}
}
