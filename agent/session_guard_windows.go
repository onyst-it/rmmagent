package agent

import (
	"strings"
	"unsafe"

	"github.com/StackExchange/wmi"
	"golang.org/x/sys/windows"
)

const managedLogin = "onyst_admin.la"

var querySessionUser = windows.NewLazySystemDLL("wtsapi32.dll").NewProc("WTSQuerySessionInformationW")

func sessionBlocksRotation(name string, known bool) bool {
	if !known {
		return true
	}
	if pos := strings.LastIndex(name, "\\"); pos >= 0 {
		name = name[pos+1:]
	}
	return strings.EqualFold(strings.SplitN(name, "@", 2)[0], managedLogin)
}

func noManagedSessions() bool {
	var sessions *windows.WTS_SESSION_INFO
	var count uint32
	if windows.WTSEnumerateSessions(0, 0, 1, &sessions, &count) != nil || sessions == nil || count == 0 {
		return false
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(sessions)))
	for _, s := range unsafe.Slice(sessions, count) {
		// Query every logon, including WTSDisconnected. Never infer idle from lock state.
		if s.State == windows.WTSListen {
			continue
		}
		var ptr *uint16
		var size uint32
		ok, _, _ := querySessionUser.Call(0, uintptr(s.SessionID), 5, uintptr(unsafe.Pointer(&ptr)), uintptr(unsafe.Pointer(&size)))
		if ok == 0 || ptr == nil {
			return false
		}
		username := windows.UTF16PtrToString(ptr)
		windows.WTSFreeMemory(uintptr(unsafe.Pointer(ptr)))
		if sessionBlocksRotation(username, size >= 2) {
			return false
		}
	}
	return true
}

func rotationIdle() bool {
	var processes []struct{ CommandLine string }
	if err := wmi.Query("SELECT CommandLine FROM Win32_Process WHERE Name='rustdesk.exe'", &processes); err != nil {
		return false
	}
	for _, p := range processes {
		if p.CommandLine == "" || strings.Contains(strings.ToLower(p.CommandLine), "--cm") {
			return false
		}
	}
	return noManagedSessions()
}
