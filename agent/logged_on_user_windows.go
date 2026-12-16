package agent

import (
	"sort"
	"strings"
	"unsafe"

	wapf "github.com/wh1te909/go-win64api"
	"golang.org/x/sys/windows"
)

const (
	wtsUserName   = 5
	wtsDomainName = 7

	dsRolePrimaryDomainInfoBasic = 1
	dsRoleStandaloneWorkstation  = 0
	dsRoleStandaloneServer       = 2
	dsregDeviceJoin              = 1
	netUserInternetIdentityLevel = 24
)

var (
	querySessionInformation = windows.NewLazySystemDLL("wtsapi32.dll").NewProc("WTSQuerySessionInformationW")
	identityNetapi32        = windows.NewLazySystemDLL("netapi32.dll")
	getPrimaryDomain        = identityNetapi32.NewProc("DsRoleGetPrimaryDomainInformation")
	freePrimaryDomain       = identityNetapi32.NewProc("DsRoleFreeMemory")
	getEntraJoin            = identityNetapi32.NewProc("NetGetAadJoinInformation")
	freeEntraJoin           = identityNetapi32.NewProc("NetFreeAadJoinInformation")
	getNetUser              = identityNetapi32.NewProc("NetUserGetInfo")
)

type primaryDomainInfo struct {
	machineRole uint32
	flags       uint32
	domainFlat  *uint16
	domainDNS   *uint16
}

type internetIdentityInfo struct {
	connected int32
	flags     uint32
	provider  *uint16
}

func (a *Agent) loggedOnUser() (string, *windowsUserContext) {
	var handle *windows.WTS_SESSION_INFO
	var count uint32
	if err := windows.WTSEnumerateSessions(0, 0, 1, &handle, &count); err != nil {
		a.Logger.Debugln("Enumerating interactive Windows sessions:", err)
		// Preserve a username on systems where WTS cannot enumerate sessions.
		users, err := wapf.ListLoggedInUsers()
		if err == nil && len(users) > 0 {
			user := users[0]
			return qualifiedWindowsUser(user.Username, user.Domain, a.Hostname), nil
		}
		return "None", nil
	}
	if handle == nil {
		return "None", nil
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(handle)))

	console := windows.WTSGetActiveConsoleSessionId()
	sessions := interactiveWindowsSessions(unsafe.Slice(handle, count), console)
	for _, id := range sessions {
		username, ok := windowsSessionValue(id, wtsUserName)
		if !ok || username == "" {
			continue
		}
		domain, domainKnown := windowsSessionValue(id, wtsDomainName)
		context := &windowsUserContext{}
		context.ADJoined, context.ADDomain = windowsADJoin()
		context.EntraJoined = windowsEntraJoin()
		if domainKnown {
			context.AccountType = windowsAccountType(username, domain, a.Hostname)
		}
		context.Admin = windowsSessionAdmin(id, context.AccountType == "ad", a.Hostname)
		// A logoff or session switch during collection can invalidate the sample.
		currentUser, ok := windowsSessionValue(id, wtsUserName)
		currentDomain, currentDomainKnown := windowsSessionValue(id, wtsDomainName)
		if !ok || currentUser != username || currentDomainKnown != domainKnown || currentDomain != domain {
			continue
		}
		return qualifiedWindowsUser(username, domain, a.Hostname), context
	}
	return "None", nil
}

func interactiveWindowsSessions(sessions []windows.WTS_SESSION_INFO, console uint32) []uint32 {
	var active, disconnected []uint32
	for _, session := range sessions {
		if session.SessionID == 0 {
			continue
		}
		switch session.State {
		case windows.WTSActive:
			active = append(active, session.SessionID)
		case windows.WTSDisconnected:
			disconnected = append(disconnected, session.SessionID)
		}
	}
	sort.Slice(active, func(i, j int) bool {
		if active[i] == console || active[j] == console {
			return active[i] == console && active[j] != console
		}
		return active[i] < active[j]
	})
	sort.Slice(disconnected, func(i, j int) bool { return disconnected[i] < disconnected[j] })
	return append(active, disconnected...)
}

func windowsSessionValue(session, class uint32) (string, bool) {
	var value *uint16
	var size uint32
	ok, _, _ := querySessionInformation.Call(0, uintptr(session), uintptr(class),
		uintptr(unsafe.Pointer(&value)), uintptr(unsafe.Pointer(&size)))
	if ok == 0 || value == nil {
		return "", false
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(value)))
	return windows.UTF16ToString(unsafe.Slice(value, size/2)), true
}

func qualifiedWindowsUser(username, domain, host string) string {
	if username == "" || strings.Contains(username, "\\") ||
		domain == "" || domain == "." || strings.EqualFold(domain, host) {
		return username
	}
	return domain + "\\" + username
}

func windowsAccountType(username, domain, host string) string {
	prefix, unqualified, qualified := strings.Cut(username, "\\")
	if qualified {
		domain, username = prefix, unqualified
	}
	switch {
	case strings.EqualFold(domain, "AzureAD"):
		return "entra"
	case strings.EqualFold(domain, "MicrosoftAccount"):
		return "microsoft"
	case domain == "." || strings.EqualFold(domain, host):
		// Windows can expose a Microsoft-connected sign-in as a local SAM name.
		connected, known := windowsInternetIdentity(username)
		if !known {
			return ""
		}
		if connected {
			return "microsoft"
		}
		return "local"
	case domain != "":
		return "ad"
	default:
		return ""
	}
}

func windowsInternetIdentity(username string) (connected, known bool) {
	user, err := windows.UTF16PtrFromString(username)
	if err != nil {
		return false, false
	}
	var info *internetIdentityInfo
	code, _, _ := getNetUser.Call(0, uintptr(unsafe.Pointer(user)), netUserInternetIdentityLevel,
		uintptr(unsafe.Pointer(&info)))
	if code != 0 || info == nil {
		return false, false
	}
	defer windows.NetApiBufferFree((*byte)(unsafe.Pointer(info)))
	if info.connected == 0 {
		return false, true
	}
	provider := windows.UTF16PtrToString(info.provider)
	microsoft := strings.EqualFold(provider, "MicrosoftAccount") || strings.EqualFold(provider, "Microsoft Account")
	return microsoft, microsoft
}

func windowsADJoin() (*bool, string) {
	var info *primaryDomainInfo
	code, _, _ := getPrimaryDomain.Call(0, dsRolePrimaryDomainInfoBasic, uintptr(unsafe.Pointer(&info)))
	if code != 0 || info == nil {
		return nil, ""
	}
	defer freePrimaryDomain.Call(uintptr(unsafe.Pointer(info)))
	joined := info.machineRole != dsRoleStandaloneWorkstation && info.machineRole != dsRoleStandaloneServer
	if !joined {
		return &joined, ""
	}
	return &joined, windows.UTF16PtrToString(info.domainDNS)
}

func windowsEntraJoin() *bool {
	if getEntraJoin.Find() != nil || freeEntraJoin.Find() != nil {
		return nil
	}
	// DSREG_JOIN_INFO starts with DSREG_JOIN_TYPE.
	var joinType *uint32
	code, _, _ := getEntraJoin.Call(0, uintptr(unsafe.Pointer(&joinType)))
	if code != 0 {
		return nil
	}
	joined := false
	if joinType != nil {
		defer freeEntraJoin.Call(uintptr(unsafe.Pointer(joinType)))
		joined = *joinType == dsregDeviceJoin
	}
	return &joined
}

func windowsSessionAdmin(session uint32, domainUser bool, host string) *bool {
	var token windows.Token
	if err := windows.WTSQueryUserToken(session, &token); err != nil {
		return nil
	}
	defer token.Close()
	groups, err := token.GetTokenGroups()
	if err != nil {
		return nil
	}

	for _, group := range groups.AllGroups() {
		if group.Sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
			admin := true
			return &admin
		}
	}

	unknown := false
	if domainUser {
		for _, group := range groups.AllGroups() {
			if !strings.HasPrefix(group.Sid.String(), "S-1-5-21-") {
				continue
			}
			name, domain, _, err := group.Sid.LookupAccount("")
			if err != nil {
				unknown = true
				continue
			}
			if domain != "" && !strings.EqualFold(domain, host) && hasADAdminSuffix(name) {
				admin := true
				return &admin
			}
		}
	}
	if unknown {
		return nil
	}
	admin := false
	return &admin
}

func hasADAdminSuffix(group string) bool {
	return strings.HasSuffix(strings.ToLower(group), " admins")
}
