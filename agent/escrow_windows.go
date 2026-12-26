package agent

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"regexp"
	"strings"

	"golang.org/x/sys/windows/registry"
)

var protectorGUID = regexp.MustCompile("^[A-F0-9]{8}(-[A-F0-9]{4}){3}-[A-F0-9]{12}$")

func normalizedGUID(text string) string {
	id := strings.ToUpper(strings.Trim(text, "{}"))
	if !protectorGUID.MatchString(id) {
		return ""
	}
	return id
}

// Volume identity survives changes of drive letter and volume mount point.
func volumeGUID(persistent, device string) string {
	if id := normalizedGUID(persistent); id != "" {
		return id
	}
	if i := strings.Index(device, "{"); i >= 0 {
		if j := strings.Index(device[i:], "}"); j >= 0 {
			return normalizedGUID(device[i : i+j+1])
		}
	}
	return ""
}

type signedRecord struct {
	Sealed    string `json:"sealed"`
	Signature string `json:"signature"`
}

func validRecord(key ed25519.PublicKey, agentID, volume, id string, record signedRecord) bool {
	if len(key) != ed25519.PublicKeySize || !protectorGUID.MatchString(volume) || !protectorGUID.MatchString(id) || agentID == "" || strings.ContainsAny(agentID, "\r\n") {
		return false
	}
	box, err := base64.StdEncoding.Strict().DecodeString(record.Sealed)
	if err != nil || (len(box) != 384 && len(box) != 512) || base64.StdEncoding.EncodeToString(box) != record.Sealed {
		return false
	}
	signature, err := base64.StdEncoding.Strict().DecodeString(record.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return false
	}
	payload := strings.Join([]string{"ONYST-escrow-v1", agentID, volume, id, record.Sealed}, "\n")
	return ed25519.Verify(key, []byte(payload), signature)
}

func escrowSource() (registry.Key, ed25519.PublicKey, error) {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\ONYST\BitLockerEscrow`, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return 0, nil, err
	}
	enabled, _, enabledErr := key.GetIntegerValue("Enabled")
	signer, _, signerErr := key.GetStringValue("Signer")
	pub, decodeErr := base64.StdEncoding.DecodeString(signer)
	if enabledErr != nil || enabled != 1 || signerErr != nil || decodeErr != nil || len(pub) != ed25519.PublicKeySize {
		key.Close()
		return 0, nil, errors.New("escrow source disabled or invalid")
	}
	return key, pub, nil
}

func approvedScriptRecords(id string, raw json.RawMessage) (json.RawMessage, error) {
	key, pub, err := escrowSource()
	if err != nil {
		return nil, err
	}
	defer key.Close()
	return checkedScriptRecords(pub, id, raw)
}

// Validate every record locally before submitting any of the batch. Re-encode
// the verified fields so the server receives only the bytes checked here.
func checkedScriptRecords(pub ed25519.PublicKey, id string, raw json.RawMessage) (json.RawMessage, error) {
	var records []map[string]string
	if json.Unmarshal(raw, &records) != nil || len(records) == 0 || len(records) > 64 {
		return nil, errors.New("invalid escrow batch")
	}
	for _, row := range records {
		if len(row) != 4 || !validRecord(pub, id, row["volume"], row["id"], signedRecord{Sealed: row["sealed"], Signature: row["signature"]}) {
			return nil, errors.New("invalid escrow record")
		}
	}
	return json.Marshal(records)
}

// This adapter accepts only encrypted, signed artifacts from an independently
// authorized escrow source. No raw passwords, arbitrary paths or commands.
func attachEscrow(report map[string]interface{}, agentID string) {
	volumes, ok := report["volumes"].([]map[string]interface{})
	if !ok {
		return
	}
	key, pub, err := escrowSource()
	if err != nil {
		return
	}
	defer key.Close()
	items := make([]map[string]string, 0)
	for _, v := range volumes {
		volume, _ := v["VolumeID"].(string)
		ids, _ := v["RecoveryProtectors"].([]string)
		for _, id := range ids {
			if !protectorGUID.MatchString(volume) || !protectorGUID.MatchString(id) {
				continue
			}
			raw, _, err := key.GetStringValue(id)
			if err != nil || len(raw) > 1536 {
				continue
			}
			var record signedRecord
			if json.Unmarshal([]byte(raw), &record) != nil || !validRecord(pub, agentID, volume, id, record) {
				continue
			}
			items = append(items, map[string]string{"id": id, "volume": volume, "sealed": record.Sealed, "signature": record.Signature})
		}
	}
	report["sealed_recovery"] = items
}
