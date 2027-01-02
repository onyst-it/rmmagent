package agent

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var rotationMu sync.Mutex
var rotationID = regexp.MustCompile("^[a-f0-9]{32}$")
var flushRotation = windows.NewLazySystemDLL("advapi32.dll").NewProc("RegFlushKey")
var updateManagedUser = windows.NewLazySystemDLL("netapi32.dll").NewProc("NetUserSetInfo")

// One journal per credential. Never accept a target username, executable or
// plaintext password from an incoming rotation message.
type rotationRecord struct {
	Kind, ID, Parent, Password, Envelope, Phase, Target string
	Binding, SID                                        string
}

func secureBlob(source []byte, protect bool) ([]byte, error) {
	if len(source) == 0 || len(source) > 16384 {
		return nil, errors.New("invalid journal")
	}
	in := windows.DataBlob{Size: uint32(len(source)), Data: &source[0]}
	var out windows.DataBlob
	var err error
	if protect {
		err = windows.CryptProtectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	} else {
		err = windows.CryptUnprotectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	}
	if err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return append([]byte(nil), unsafe.Slice(out.Data, out.Size)...), nil
}

func makeCandidate() (string, error) {
	for {
		var b [24]byte
		if _, err := rand.Read(b[:]); err != nil {
			return "", err
		}
		p := base64.RawURLEncoding.EncodeToString(b[:])
		if strings.ContainsAny(p, "-_") && strings.ContainsAny(p, "0123456789") && strings.ContainsAny(p, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") && strings.ContainsAny(p, "abcdefghijklmnopqrstuvwxyz") {
			return p, nil
		}
	}
}

func sealAdmin(publicKey string, id string, password string) (string, error) {
	der, err := base64.StdEncoding.DecodeString(publicKey)
	if err != nil {
		return "", err
	}
	obj, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return "", err
	}
	key, ok := obj.(*rsa.PublicKey)
	if !ok || (key.N.BitLen() != 3072 && key.N.BitLen() != 4096) {
		return "", errors.New("invalid recipient")
	}
	blob, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, key, []byte(password), []byte("ONYST-admin:"+id))
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(blob), nil
}

// A renewal is password-only. Account setup, cleanup and group changes are
// never a fallback for a failed identity check or a failed Windows operation.
func setExistingManagedPassword(password, sid string) (applied, deferred bool) {
	if actual, state := managedIdentity(); state != "request" || actual == "" || actual != sid {
		return false, false
	}
	user, _ := windows.UTF16PtrFromString(managedLogin)
	pwd, err := windows.UTF16FromString(password)
	if err != nil || password == "" {
		return false, false
	}
	defer func() {
		for i := range pwd {
			pwd[i] = 0
		}
	}()
	info := struct{ Password *uint16 }{&pwd[0]}
	return checkedRenewal(noManagedSessions, func() bool {
		result, _, _ := updateManagedUser.Call(0, uintptr(unsafe.Pointer(user)), 1003, uintptr(unsafe.Pointer(&info)), 0)
		return result == 0
	})
}

func checkedRenewal(idle, change func() bool) (applied, deferred bool) {
	if !idle() {
		return false, true
	}
	return change(), false
}

func readRotation(key registry.Key, kind, target string) (rotationRecord, error) {
	var rec rotationRecord
	blob, _, err := key.GetBinaryValue(kind + "Journal")
	if err == registry.ErrNotExist {
		return rec, nil
	}
	if err != nil {
		return rec, err
	}
	raw, err := secureBlob(blob, false)
	if err != nil || json.Unmarshal(raw, &rec) != nil || !rotationID.MatchString(rec.ID) || rec.Kind != kind || rec.Target != target {
		return rotationRecord{}, errors.New("invalid rotation receipt")
	}
	return rec, nil
}

func saveRotation(key registry.Key, value string, r rotationRecord) bool {
	raw, err := json.Marshal(r)
	if err != nil {
		return false
	}
	encrypted, err := secureBlob(raw, true)
	if err != nil || key.SetBinaryValue(value, encrypted) != nil {
		return false
	}
	code, _, _ := flushRotation.Call(uintptr(key))
	return code == 0
}

func rotationRPC(data map[string]string) map[string]string {
	fail := map[string]string{"status": "rotation_blocked"}
	kind, id := data["kind"], data["rotation_id"]
	renewal := kind == "admin_renewal"
	if renewal {
		if !rotationID.MatchString(data["previous"]) || (data["phase"] != "prepare" && data["phase"] != "apply") {
			return fail
		}
		kind, data["kind"] = "admin", "admin"
	}
	if !rotationID.MatchString(id) || (kind != "admin" && kind != "rustdesk") || !rotationMu.TryLock() {
		return fail
	}
	defer rotationMu.Unlock()
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, rotationKey, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return fail
	}
	defer key.Close()
	target := data["expected_id"]
	var binding, sid string
	if kind == "admin" && data["admin_binding"] != "" {
		binding = data["admin_binding"]
		var state string
		sid, state = managedIdentity()
		if state == "missing" {
			sid = "missing"
		}
		if adminMode(key) != "request" {
			return fail
		}
		if !renewal && data["phase"] == "apply" && sid != "missing" {
			prepared, err := readRotation(key, kind, currentAdmin.recipient)
			if err != nil {
				return fail
			}
			if canResumeAdminSetup(prepared, currentAdmin, binding, id, sid, state, time.Now()) {
				if !resumeAdminSetup(prepared, &currentAdmin, binding, id, sid, state, time.Now(), func(r rotationRecord) bool {
					return saveRotation(key, kind+"Journal", r)
				}) {
					return fail
				}
			}
		}
		if !currentAdmin.accepts(binding, sid, time.Now()) {
			return fail
		}
		target = currentAdmin.recipient
	} else {
		enabled, _, err := key.GetIntegerValue(kind + "Enabled")
		if err != nil || enabled != 1 {
			return fail
		}
		if kind == "admin" {
			target, _, err = key.GetStringValue("AdminRecipientSPKI")
			if err != nil || target == "" {
				return fail
			}
		} else if !rustDeskID.MatchString(target) || data["allow_cli_password_rotation"] != "true" {
			return fail
		}
	}
	value := kind + "Journal"
	rec, err := readRotation(key, kind, target)
	if err != nil {
		return fail
	}
	if kind == "admin" && binding == "" && rec.SID != "" {
		sid = rec.SID
	}
	if renewal {
		actual, state := managedIdentity()
		if state != "request" || !renewalIdentity(rec, binding, actual, data["previous"], id) {
			return fail
		}
		sid = actual
		if rec.Phase != "applied" && !rotationIdle() {
			return map[string]string{"status": "session_deferred", "rotation_id": id}
		}
	} else if kind == "admin" && data["phase"] != "commit" && (data["previous"] != "" || rec.Parent != "") {
		return fail
	}
	if !renewal && rec.ID != "" && (rec.Binding != binding || rec.SID != sid ||
		(rec.SID == "missing" && rec.Phase != "prepared")) {
		return fail
	}
	save := func(r rotationRecord) bool {
		r.Binding, r.SID = binding, sid
		return saveRotation(key, value, r)
	}
	var deferred bool
	apply := func(r rotationRecord) bool {
		if kind == "admin" {
			if renewal {
				var applied bool
				applied, deferred = setExistingManagedPassword(r.Password, sid)
				return applied
			}
			verified, ok := rotateManagedAdmin(r.Password, sid)
			if !ok {
				return false
			}
			sid = verified
			return true
		}
		data["password"] = r.Password
		defer delete(data, "password")
		status, _ := cortendeskCommand("cortendesk_password", data)
		return status == "ok"
	}
	reply := rotationStep(rec, data, target, save, apply)
	// Advance the in-memory grant only after the verified SID is durable.
	if !renewal && binding != "" && reply["status"] == "applied" {
		currentAdmin.sid = sid
	}
	if deferred {
		return map[string]string{"status": "session_deferred", "rotation_id": id}
	}
	return reply
}

func renewalIdentity(rec rotationRecord, binding, actual, previous, id string) bool {
	if rec.ID == "" || rec.Binding != binding || actual == "" || actual == "missing" {
		return false
	}
	if previous == id || (rec.ID != previous && (rec.ID != id || rec.Parent != previous)) {
		return false
	}
	// Older locally configured receipts have no SID. Pin the verified local
	// identity on the first renewal. A known SID can never be replaced.
	return rec.SID == actual || (rec.SID == "" && binding == "")
}

func rotationStep(r rotationRecord, data map[string]string, target string, save func(rotationRecord) bool, apply func(rotationRecord) bool) map[string]string {
	fail := map[string]string{"status": "pending"}
	id, kind := data["rotation_id"], data["kind"]
	if data["phase"] == "prepare" && r.ID != id {
		if data["previous"] != r.ID || (r.ID != "" && r.Phase != "committed") {
			return fail
		}
		var pass string
		var err error
		if kind == "admin" {
			pass, err = makeAdminCandidate()
		} else {
			pass, err = makeCandidate()
		}
		if err != nil {
			return fail
		}
		r = rotationRecord{Kind: kind, ID: id, Parent: r.ID, Phase: "prepared", Password: pass, Target: target}
		if kind == "admin" {
			r.Envelope, err = sealAdmin(target, id, pass)
			if err != nil {
				return fail
			}
		}
	}
	if r.ID != id || r.Kind != kind || r.Target != target {
		return fail
	}
	reply := map[string]string{"status": r.Phase, "rotation_id": id}
	switch data["phase"] {
	case "prepare":
		if r.Phase != "prepared" {
			return fail
		}
		// A readable previous write may still have failed its durable flush.
		if !save(r) {
			return fail
		}
		if kind == "admin" {
			reply["sealed"] = r.Envelope
		} else {
			reply["candidate"] = r.Password
		}
	case "apply":
		if r.Phase == "prepared" {
			if !apply(r) {
				return fail
			}
			r.Phase = "applied"
		}
		if r.Phase == "applied" && !save(r) {
			return fail
		}
		reply["status"] = r.Phase
	case "commit":
		if r.Phase != "applied" && r.Phase != "committed" {
			return fail
		}
		r.Phase = "committed"
		r.Password = ""
		r.Envelope = ""
		if !save(r) {
			return fail
		}
		reply["status"] = r.Phase
	default:
		return fail
	}
	return reply
}
