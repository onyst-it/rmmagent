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
	var gotEnv []string
	runPowerShellOneLiner = func(script string, env []string) (string, error) {
		calls++
		gotEnv = env
		if !strings.Contains(script, "onyst_admin.la") && !strings.Contains(script, "SpecialAccounts") && !strings.Contains(script, "*-500") {
			t.Fatalf("unexpected script: %s", script)
		}
		return "", nil
	}
	if !runAdminRotationScripts("Password123456", "RandomName1234") {
		t.Fatal("rotation scripts failed")
	}
	if calls != len(adminRotationScripts()) {
		t.Fatalf("expected %d calls, got %d", len(adminRotationScripts()), calls)
	}
	if !strings.Contains(strings.Join(gotEnv, "\n"), adminPasswordEnv+"=Password123456") ||
		!strings.Contains(strings.Join(gotEnv, "\n"), adminRandomNameEnv+"=RandomName1234") {
		t.Fatal("rotation environment missing")
	}

	calls = 0
	runPowerShellOneLiner = func(string, []string) (string, error) {
		calls++
		return "", errors.New("failed")
	}
	if runAdminRotationScripts("Password123456", "RandomName1234") || calls != 1 {
		t.Fatal("rotation did not stop on failure")
	}
}
