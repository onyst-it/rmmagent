package agent

import (
	"bytes"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const rotationKey = "SOFTWARE\\ONYST\\CredentialRotation"

// Only the enrolled service can negotiate this public recipient. The RPC
// transport never supplies an account, recipient or enrollment instruction.
type adminOffer struct {
	Agent     string
	Client    int
	Recipient string
}

type adminGrant struct {
	recipient, binding, sid string
	expires                 time.Time
}

// Protected by rotationMu. A service restart requires fresh authenticated
// inventory. The protected receipt independently binds the original recipient.
var currentAdmin adminGrant

func (o adminOffer) grant(id, sid string, now time.Time) (adminGrant, bool) {
	if id == "" || o.Agent != id || o.Client <= 0 || sid == "" {
		return adminGrant{}, false
	}
	der, err := base64.StdEncoding.Strict().DecodeString(o.Recipient)
	if err != nil || base64.StdEncoding.EncodeToString(der) != o.Recipient {
		return adminGrant{}, false
	}
	key, err := x509.ParsePKIXPublicKey(der)
	public, ok := key.(*rsa.PublicKey)
	if err != nil || !ok || public.N.BitLen() != 4096 || public.E != 65537 {
		return adminGrant{}, false
	}
	digest := sha256.Sum256([]byte(fmt.Sprintf("admin-v1:%s:%d:%s", id, o.Client, o.Recipient)))
	return adminGrant{o.Recipient, fmt.Sprintf("%x", digest), sid, now.Add(2 * time.Hour)}, true
}

func (g adminGrant) accepts(binding, sid string, now time.Time) bool {
	return binding != "" && binding == g.binding && sid != "" && sid == g.sid && now.Before(g.expires)
}

// An unconfirmed first setup can have created its fixed local account before
// optional cleanup failed. Reconcile only that same prepared operation, or its
// applied receipt with an exact SID. Known identities and renewals stay strict.
func canResumeAdminSetup(r rotationRecord, g adminGrant, binding, id, actual, state string, now time.Time) bool {
	phase := r.Phase == "prepared" || (r.Phase == "applied" && r.SID == actual)
	return r.Kind == "admin" && phase && r.Parent == "" &&
		rotationID.MatchString(id) && r.ID == id &&
		binding != "" && binding == g.binding && r.Binding == binding &&
		g.recipient != "" && r.Target == g.recipient && now.Before(g.expires) &&
		state == "request" && actual != "" && actual != "missing" &&
		(r.SID == "missing" || r.SID == actual) && (g.sid == "missing" || g.sid == actual)
}

func resumeAdminSetup(r rotationRecord, g *adminGrant, binding, id, actual, state string, now time.Time, save func(rotationRecord) bool) bool {
	if !canResumeAdminSetup(r, *g, binding, id, actual, state, now) {
		return false
	}
	r.SID = actual
	if !save(r) {
		return false
	}
	g.sid = actual
	return true
}

func eligibleLocalAdmin(product string, members []adminMember, name string, flags, rid uint32) string {
	if product != "WinNT" && product != "ServerNT" {
		return "unsupported"
	}
	if flags&(0x2|0x10) != 0 {
		return "disabled"
	} // disabled or locked
	if flags&0x200 == 0 || rid < 1000 || !strings.EqualFold(name, managedLogin) {
		return "review"
	}
	for _, m := range members {
		_, login, qualified := strings.Cut(m.Account, "\\")
		if qualified && m.Source == "Local" && m.Type == "User" && strings.EqualFold(login, managedLogin) {
			return "request"
		}
	}
	return "review"
}

func managedIdentity() (string, string) {
	product := inventoryString("SYSTEM\\CurrentControlSet\\Control\\ProductOptions", "ProductType")
	if product != "WinNT" && product != "ServerNT" {
		return "", "unsupported"
	}
	// USER_INFO_23 is local account metadata only. Do not query credentials.
	type userInfo23 struct {
		name, fullName, comment *uint16
		flags                   uint32
		sid                     *windows.SID
	}
	name, _ := windows.UTF16PtrFromString(managedLogin)
	var user *userInfo23
	code, _, _ := getNetUser.Call(0, uintptr(unsafe.Pointer(name)), 23, uintptr(unsafe.Pointer(&user)))
	if code == 2221 {
		return "", "missing"
	} // NERR_UserNotFound
	if code != 0 || user == nil {
		return "", "review"
	}
	defer windows.NetApiBufferFree((*byte)(unsafe.Pointer(user)))
	if user.name == nil || user.sid == nil || !user.sid.IsValid() || user.sid.SubAuthorityCount() == 0 {
		return "", "review"
	}
	members, ok := administratorInventory()
	if !ok {
		return "", "review"
	}
	state := eligibleLocalAdmin(product, members, windows.UTF16PtrToString(user.name), user.flags, user.sid.SubAuthority(uint32(user.sid.SubAuthorityCount()-1)))
	if state != "request" {
		return "", state
	}
	return user.sid.String(), state
}

// Explicit settings retain priority, including a local disable and partial
// manual provisioning. A new installation has neither value.
func adminMode(key registry.Key) string {
	enabled, _, err := key.GetIntegerValue("adminEnabled")
	if err == nil && enabled == 0 {
		return "disabled"
	}
	target, _, read := key.GetStringValue("AdminRecipientSPKI")
	if err == registry.ErrNotExist && read == registry.ErrNotExist {
		return "request"
	}
	if err == nil && enabled == 1 && read == nil && target != "" {
		return "manual"
	}
	return "review"
}

func adminInventory() (string, string) {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, rotationKey, registry.QUERY_VALUE)
	if err == nil {
		defer key.Close()
		if state := adminMode(key); state != "request" {
			return "", state
		}
	} else if err != registry.ErrNotExist {
		return "", "review"
	}
	sid, state := managedIdentity()
	if state == "missing" {
		// Absence is a precondition for first setup only. It cannot stand
		// in for an identity observed on a previous check.
		return "missing", "request"
	}
	return sid, state
}

func (a *Agent) verifiedOverviewURL() string {
	origin := strings.TrimSuffix(a.BaseURL, "/")
	if a.Insecure || a.AgentID == "" || a.Token == "" || (origin != "https://rmm.onyst.it" && origin != "https://rmm.onyst.it:18443") {
		return ""
	}
	return origin + "/api/v3/windows-overview/"
}

func (a *Agent) postOverview(report map[string]interface{}) bool {
	endpoint := a.verifiedOverviewURL()
	if endpoint == "" {
		res, err := a.rClient.R().SetBody(report).Post("/api/v3/windows-overview/")
		return err == nil && res.IsSuccess()
	}
	// Retain configured CA and proxy, but never follow a redirect or log a body.
	client := http.Client{Transport: a.rClient.GetClient().Transport, Timeout: 20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return exchangeAdmin(report, a.AgentID, func(data []byte) (int, []byte) {
		req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(data))
		if err != nil {
			return 0, nil
		}
		req.Header.Set("Authorization", "Token "+a.Token)
		req.Header.Set("Content-Type", "application/json")
		res, err := client.Do(req)
		if err != nil {
			return 0, nil
		}
		defer res.Body.Close()
		if res.TLS == nil || len(res.TLS.VerifiedChains) == 0 {
			return 0, nil
		}
		raw, err := io.ReadAll(io.LimitReader(res.Body, 4097))
		if err != nil || len(raw) > 4096 {
			return 0, nil
		}
		return res.StatusCode, raw
	}, adminInventory, activateAdmin)
}

func activateAdmin(g adminGrant) bool {
	rotationMu.Lock()
	defer rotationMu.Unlock()
	if currentAdmin.binding != "" && g.binding != currentAdmin.binding {
		return false
	}
	key, _, err := registry.CreateKey(registry.LOCAL_MACHINE, rotationKey, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return false
	}
	defer key.Close()
	if adminMode(key) != "request" {
		return false
	}
	saved, err := readRotation(key, "admin", g.recipient)
	if err != nil {
		return false
	}
	resume := false
	if saved.ID != "" && (saved.SID != g.sid || (currentAdmin.sid == "missing" && g.sid != "missing")) {
		actual, state := managedIdentity()
		resume = actual == g.sid && canResumeAdminSetup(saved, g, g.binding, saved.ID, actual, state, time.Now())
	}
	if currentAdmin.sid != "" && g.sid != currentAdmin.sid &&
		(currentAdmin.sid != "missing" || !resume) {
		return false
	}
	if saved.ID != "" && (saved.Binding != g.binding || saved.SID != g.sid) && !resume {
		return false
	}
	if resume && saved.Phase == "applied" && !saveRotation(key, "adminJournal", saved) {
		return false
	}
	// The journal is pinned only by a matching apply RPC, never by inventory.
	currentAdmin = g
	return true
}

func exchangeAdmin(report map[string]interface{}, id string, post func([]byte) (int, []byte), inventory func() (string, string), activate func(adminGrant) bool) bool {
	sid, state := inventory()
	report["admin_setup"] = state
	if state != "manual" {
		report["admin_rotation_enabled"] = false
	}
	data, err := json.Marshal(report)
	if err != nil {
		return false
	}
	status, raw := post(data)
	if state != "request" {
		return status == http.StatusNoContent
	}
	var offer adminOffer
	if status != http.StatusOK || json.Unmarshal(raw, &offer) != nil {
		return false
	}
	g, ok := offer.grant(id, sid, time.Now())
	if !ok {
		return false
	}
	if !activate(g) {
		report["admin_setup"] = "review"
	} else {
		report["admin_setup"] = "ready"
		report["admin_binding"] = g.binding
	}
	// Acknowledge only after the local guard accepted the public recipient.
	data, err = json.Marshal(report)
	if err != nil {
		return false
	}
	status, _ = post(data)
	return status == http.StatusNoContent
}
