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

func setExistingManagedPassword(password, sid string) bool {
	product, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\ProductOptions`, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer product.Close()
	pt, _, err := product.GetStringValue("ProductType")
	if err != nil || (pt != "WinNT" && pt != "ServerNT") {
		return false
	}
	user, _ := windows.UTF16PtrFromString(managedLogin)
	pwd, err := windows.UTF16PtrFromString(password)
	if err != nil {
		return false
	}
	info := struct{ Password *uint16 }{pwd}
	if !rotationIdle() {
		return false
	}
	if sid != "" {
		if actual, state := managedIdentity(); state != "request" || actual != sid || !noManagedSessions() {
			return false
		}
	}
	result, _, _ := updateManagedUser.Call(0, uintptr(unsafe.Pointer(user)), 1003, uintptr(unsafe.Pointer(&info)), 0)
	return result == 0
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

func rotationRPC(data map[string]string) map[string]string {
	fail := map[string]string{"status": "rotation_blocked"}
	kind, id := data["kind"], data["rotation_id"]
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
		sid, _ = managedIdentity()
		if adminMode(key) != "request" || !currentAdmin.accepts(binding, sid, time.Now()) {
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
	if err != nil || (rec.ID != "" && (rec.Binding != binding || rec.SID != sid)) {
		return fail
	}
	save := func(r rotationRecord) bool {
		r.Binding, r.SID = binding, sid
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
	apply := func(r rotationRecord) bool {
		if kind == "admin" {
			return setExistingManagedPassword(r.Password, sid)
		}
		data["password"] = r.Password
		defer delete(data, "password")
		status, _ := cortendeskCommand("cortendesk_password", data)
		return status == "ok"
	}
	return rotationStep(rec, data, target, save, apply)
}

func rotationStep(r rotationRecord, data map[string]string, target string, save func(rotationRecord) bool, apply func(rotationRecord) bool) map[string]string {
	fail := map[string]string{"status": "pending"}
	id, kind := data["rotation_id"], data["kind"]
	if data["phase"] == "prepare" && r.ID != id {
		if data["previous"] != r.ID || (r.ID != "" && r.Phase != "committed") {
			return fail
		}
		pass, err := makeCandidate()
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
		if !save(r) {
			return fail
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
			if !save(r) {
				return fail
			}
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
