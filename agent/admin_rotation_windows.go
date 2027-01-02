package agent

import (
	"context"
	"crypto/rand"
	"errors"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows/registry"
)

const (
	adminPasswordLength   = 14
	adminPasswordAlphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	adminPasswordEnv      = "ONYST_ADMIN_PASSWORD"
	adminRandomNameEnv    = "ONYST_ADMIN_RANDOM_NAME"
	adminNormalCompletion = "; exit 0"
)

var runPowerShellOneLiner = func(script string, env []string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, getPowershellExe(), "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script)
	cmd.Env = adminChildEnvironment(os.Environ(), env)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// Never let a value inherited by the service leak into an unrelated child.
func adminChildEnvironment(parent, extra []string) []string {
	env := make([]string, 0, len(parent)+len(extra))
	for _, item := range parent {
		key, _, _ := strings.Cut(item, "=")
		if !strings.EqualFold(key, adminPasswordEnv) && !strings.EqualFold(key, adminRandomNameEnv) {
			env = append(env, item)
		}
	}
	return append(env, extra...)
}

func randomAdminString(length int) (string, error) {
	if length <= 0 {
		return "", errors.New("invalid admin string length")
	}
	out := make([]byte, length)
	var b [1]byte
	for i := range out {
		for {
			if _, err := rand.Read(b[:]); err != nil {
				return "", err
			}
			if int(b[0]) < 248 {
				out[i] = adminPasswordAlphabet[int(b[0])%len(adminPasswordAlphabet)]
				break
			}
		}
	}
	return string(out), nil
}

func makeAdminPassword() (string, error) {
	return makeAdminPasswordWith(randomAdminString)
}

func makeAdminPasswordWith(draw func(int) (string, error)) (string, error) {
	for {
		value, err := draw(adminPasswordLength)
		if err != nil {
			return "", err
		}
		if adminPasswordHasCategories(value) {
			return value, nil
		}
	}
}

func adminPasswordHasCategories(value string) bool {
	var upper, lower, digit bool
	for _, r := range value {
		upper = upper || (r >= 'A' && r <= 'Z')
		lower = lower || (r >= 'a' && r <= 'z')
		digit = digit || (r >= '0' && r <= '9')
	}
	return upper && lower && digit
}

func makeAdminCandidate() (string, error) {
	return makeAdminPassword()
}

func makeAdminName() (string, error) {
	return randomAdminString(adminPasswordLength)
}

// Each entry is a complete PowerShell one-liner. No .ps1 file is written or
// executed. The password and randomized built-in account name travel in the
// child environment so they do not appear in the process command line.
func adminRotationScripts() []string {
	scripts := []string{
		`$ErrorActionPreference='Stop'; Get-LocalUser | Where-Object { $_.Name -like 'onyst*' -and $_.Name -ne 'onyst_admin.la' } | Remove-LocalUser -ErrorAction SilentlyContinue`,
		`$ErrorActionPreference='Stop'; $p = ConvertTo-SecureString -String $env:ONYST_ADMIN_PASSWORD -AsPlainText -Force; if (Get-LocalUser -Name 'onyst_admin.la' -ErrorAction SilentlyContinue) { Set-LocalUser -Name 'onyst_admin.la' -Password $p -FullName 'ONYST Support' -PasswordNeverExpires $true -AccountNeverExpires; Enable-LocalUser -Name 'onyst_admin.la' } else { New-LocalUser -Name 'onyst_admin.la' -Password $p -FullName 'ONYST Support' -PasswordNeverExpires -AccountNeverExpires | Out-Null }`,
		`$ErrorActionPreference='Stop'; Add-LocalGroupMember -SID 'S-1-5-32-544' -Member 'onyst_admin.la' -ErrorAction SilentlyContinue; Remove-LocalGroupMember -SID 'S-1-5-32-545' -Member 'onyst_admin.la' -ErrorAction SilentlyContinue`,
		`$ErrorActionPreference='Stop'; $a = Get-LocalUser | Where-Object { $_.SID.Value -like '*-500' } | Select-Object -First 1; if ($a) { Disable-LocalUser -SID $a.SID -ErrorAction SilentlyContinue; if ($a.Name -eq 'Administrator') { Rename-LocalUser -SID $a.SID -NewName $env:ONYST_ADMIN_RANDOM_NAME -ErrorAction SilentlyContinue } }`,
		`$ErrorActionPreference='Stop'; $p = 'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList'; Remove-Item -Path $p -Force -ErrorAction SilentlyContinue; New-Item -Path $p -Force | Out-Null; New-ItemProperty -Path $p -Name 'Administrator' -Value 0 -PropertyType DWord -Force | Out-Null`,
	}
	// Ignored cleanup errors may set $? to false. Only normal completion
	// reaches this statement. A critical Stop error still terminates first.
	for i := range scripts {
		scripts[i] += adminNormalCompletion
	}
	return scripts
}

func runAdminRotationScripts(password, name string, allowPassword func() bool) bool {
	for i, script := range adminRotationScripts() {
		// Each setup step gets only its own input. The other three get neither.
		var env []string
		switch i {
		case 1:
			// Cleanup may take time. A previously idle session can now be busy.
			if !allowPassword() {
				return false
			}
			env = []string{adminPasswordEnv + "=" + password}
		case 3:
			env = []string{adminRandomNameEnv + "=" + name}
		}
		if _, err := runPowerShellOneLiner(script, env); err != nil {
			return false
		}
	}
	return true
}

// Only the successful first setup may replace an observed absence with a
// verified SID. A previously observed identity must still be the same account.
func verifiedSetupIdentity(expected, actual, state string) bool {
	return state == "request" && actual != "" && actual != "missing" &&
		(expected == "missing" || actual == expected)
}

func rotateManagedAdmin(password, sid string) (string, bool) {
	product, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\ProductOptions`, registry.QUERY_VALUE)
	if err != nil {
		return "", false
	}
	defer product.Close()
	pt, _, err := product.GetStringValue("ProductType")
	if err != nil || (pt != "WinNT" && pt != "ServerNT") {
		return "", false
	}
	if !rotationIdle() {
		return "", false
	}
	actual, state := managedIdentity()
	if state == "missing" {
		actual = "missing"
	} else if state != "request" || actual == "" {
		return "", false
	}
	// A first manual setup can have no prior SID. Observe it before any work.
	if sid != "" && actual != sid {
		return "", false
	}
	name, err := makeAdminName()
	if err != nil || !noManagedSessions() {
		return "", false
	}
	if !runAdminRotationScripts(password, name, func() bool {
		now, current := managedIdentity()
		return current == state && (current == "missing" || actual == now) && noManagedSessions()
	}) {
		return "", false
	}
	// A successful process exit can mask a failed group membership change.
	// Recheck the account type, SID, flags and direct membership through Windows.
	observed, state := managedIdentity()
	if !verifiedSetupIdentity(actual, observed, state) {
		return "", false
	}
	return observed, true
}
