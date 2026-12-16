package agent

import (
	"reflect"
	"testing"

	"golang.org/x/sys/windows"
)

func TestQualifiedWindowsUser(t *testing.T) {
	for _, tc := range []struct{ username, domain, want string }{
		{"alice", "ONYST", "ONYST\\alice"},
		{"alice@example.com", "AzureAD", "AzureAD\\alice@example.com"},
		{"Alice", "pC1", "Alice"},
		{"Alice", ".", "Alice"},
		{"Alice", "", "Alice"},
		{"", "ONYST", ""},
		{"ONYST\\Alice", "ONYST", "ONYST\\Alice"},
	} {
		if got := qualifiedWindowsUser(tc.username, tc.domain, "PC1"); got != tc.want {
			t.Errorf("qualifiedWindowsUser(%q, %q) = %q, want %q", tc.username, tc.domain, got, tc.want)
		}
	}
}

func TestInteractiveWindowsSessions(t *testing.T) {
	sessions := []windows.WTS_SESSION_INFO{
		{SessionID: 4, State: windows.WTSActive},
		{SessionID: 0, State: windows.WTSActive},
		{SessionID: 6, State: windows.WTSListen},
		{SessionID: 2, State: windows.WTSDisconnected},
		{SessionID: 1, State: windows.WTSActive},
		{SessionID: 3, State: windows.WTSActive},
	}
	want := []uint32{3, 1, 4, 2}
	if got := interactiveWindowsSessions(sessions, 3); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestWindowsAccountGroupNames(t *testing.T) {
	if windowsAccountType("alice", "AzureAD", "PC1") != "entra" ||
		windowsAccountType("MicrosoftAccount\\alice@example.com", "PC1", "PC1") != "microsoft" ||
		windowsAccountType("alice", "ONYST", "PC1") != "ad" {
		t.Fatal("account types did not match their Windows session domains")
	}
	if !hasADAdminSuffix("Domain Admins") || !hasADAdminSuffix("Service ADMINS") ||
		hasADAdminSuffix("Admins In Training") || hasADAdminSuffix("Contoso Nonadmins") {
		t.Fatal("group names must end with the word Admins")
	}
}
