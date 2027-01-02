package agent

import (
	"errors"
	"strings"
	"testing"
)

func TestAdminRotationScripts(t *testing.T) {
	scripts := adminRotationScripts()
	if len(scripts) != 5 {
		t.Fatalf("expected 5 one-liners, got %d", len(scripts))
	}
	joined := strings.Join(scripts, "\n")
	for _, want := range []string{
		"Get-LocalUser",
		"Remove-LocalUser",
		"Set-LocalUser",
		"New-LocalUser",
		"Add-LocalGroupMember",
		"Remove-LocalGroupMember",
		"Disable-LocalUser",
		"Rename-LocalUser",
		"onyst_admin.la",
		"ONYST Support",
		"S-1-5-32-544",
		"S-1-5-32-545",
		"*-500",
		"SpecialAccounts\\UserList",
		"ONYST_ADMIN_PASSWORD",
		"ONYST_ADMIN_RANDOM_NAME",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q in rotation one-liners", want)
		}
	}
	for _, script := range scripts {
		if strings.Contains(strings.ToLower(script), ".ps1") || strings.Contains(script, "-File") {
			t.Fatalf("rotation must use one-liners, not a script file: %s", script)
		}
	}
}

func TestAdminCandidate(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 32; i++ {
		value, err := makeAdminCandidate()
		if err != nil {
			t.Fatal(err)
		}
		if len(value) != adminPasswordLength {
			t.Fatalf("expected %d characters, got %d", adminPasswordLength, len(value))
		}
		for _, r := range value {
			if !strings.ContainsRune(adminPasswordAlphabet, r) {
				t.Fatalf("unexpected character %q", r)
			}
		}
		if seen[value] {
			t.Fatal("duplicate candidate")
		}
		seen[value] = true
	}
}

func TestRunAdminRotationScripts(t *testing.T) {
	original := runPowerShellOneLiner
	defer func() { runPowerShellOneLiner = original }()
	var calls int
	inherited := []string{"Path=fixture", "onyst_admin_password=stale", adminRandomNameEnv + "=stale"}
	runPowerShellOneLiner = func(script string, env []string) (string, error) {
		calls++
		got := adminChildEnvironment(inherited, env)
		want := "Path=fixture"
		switch calls {
		case 2:
			want += "\n" + adminPasswordEnv + "=Password123456"
		case 4:
			want += "\n" + adminRandomNameEnv + "=RandomName1234"
		}
		if strings.Join(got, "\n") != want ||
			strings.Contains(script, "$env:"+adminPasswordEnv) != (calls == 2) ||
			strings.Contains(script, "$env:"+adminRandomNameEnv) != (calls == 4) {
			t.Fatalf("unexpected setup environment at step %d", calls)
		}
		if !strings.Contains(script, "onyst_admin.la") && !strings.Contains(script, "SpecialAccounts") && !strings.Contains(script, "*-500") {
			t.Fatalf("unexpected script: %s", script)
		}
		return "", nil
	}
	idle := func() bool { return true }
	if !runAdminRotationScripts("Password123456", "RandomName1234", idle) {
		t.Fatal("rotation scripts failed")
	}
	if calls != len(adminRotationScripts()) {
		t.Fatalf("expected %d calls, got %d", len(adminRotationScripts()), calls)
	}
	calls = 0
	runPowerShellOneLiner = func(string, []string) (string, error) {
		calls++
		return "", errors.New("failed")
	}
	if runAdminRotationScripts("Password123456", "RandomName1234", idle) || calls != 1 {
		t.Fatal("rotation did not stop on failure")
	}
}

func TestSetupRechecksBeforePassword(t *testing.T) {
	original := runPowerShellOneLiner
	defer func() { runPowerShellOneLiner = original }()
	calls := 0
	runPowerShellOneLiner = func(_ string, env []string) (string, error) {
		calls++
		if len(env) != 0 {
			t.Fatal("input released before final check")
		}
		return "", nil
	}
	busy := func() bool { return false }
	if runAdminRotationScripts("fixture", "fixture", busy) || calls != 1 {
		t.Fatal("setup continued after a failed final check")
	}
}

func TestSetupRequiresVerifiedIdentity(t *testing.T) {
	for _, tc := range []struct {
		expected, actual, state string
		ok                      bool
	}{
		{"local", "local", "request", true},
		{"missing", "local", "request", true},
		{"local", "other", "request", false},
		{"local", "", "missing", false},
		{"missing", "missing", "request", false},
		{"missing", "", "request", false},
		{"missing", "local", "disabled", false},
		{"local", "local", "review", false},
		{"local", "local", "unsupported", false},
		{"", "local", "request", false},
	} {
		if verifiedSetupIdentity(tc.expected, tc.actual, tc.state) != tc.ok {
			t.Errorf("unexpected result for %q, %q, %q", tc.expected, tc.actual, tc.state)
		}
	}
}

func TestSetupIncompleteDoesNotConfirm(t *testing.T) {
	rec := rotationRecord{Kind: "admin", ID: strings.Repeat("a", 32), Phase: "prepared", Target: "fixture"}
	request := map[string]string{"kind": rec.Kind, "rotation_id": rec.ID, "phase": "apply"}
	store := func(rotationRecord) bool { t.Fatal("unverified result was saved"); return false }
	apply := func(rotationRecord) bool {
		// Simulate a successful exit with no direct administrator membership.
		state := eligibleLocalAdmin("WinNT", nil, managedLogin, 512, 1024)
		return verifiedSetupIdentity("local", "local", state)
	}
	if got := rotationStep(rec, request, rec.Target, store, apply); got["status"] != "pending" {
		t.Fatal("incomplete setup acknowledged")
	}
}
