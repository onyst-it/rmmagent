package agent

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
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
)

var runPowerShellOneLiner = func(script string, env []string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, getPowershellExe(), "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script)
	cmd.Env = append(os.Environ(), env...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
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
	return randomAdminString(adminPasswordLength)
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
	return []string{
		`$ErrorActionPreference='Stop'; Get-LocalUser | Where-Object { $_.Name -like 'onyst*' -and $_.Name -ne 'onyst_admin.la' } | Remove-LocalUser -ErrorAction SilentlyContinue`,
		`$ErrorActionPreference='Stop'; $p = ConvertTo-SecureString -String $env:ONYST_ADMIN_PASSWORD -AsPlainText -Force; if (Get-LocalUser -Name 'onyst_admin.la' -ErrorAction SilentlyContinue) { Set-LocalUser -Name 'onyst_admin.la' -Password $p -FullName 'ONYST Support' -PasswordNeverExpires $true -AccountNeverExpires; Enable-LocalUser -Name 'onyst_admin.la' } else { New-LocalUser -Name 'onyst_admin.la' -Password $p -FullName 'ONYST Support' -PasswordNeverExpires -AccountNeverExpires | Out-Null }`,
		`$ErrorActionPreference='Stop'; Add-LocalGroupMember -SID 'S-1-5-32-544' -Member 'onyst_admin.la' -ErrorAction SilentlyContinue; Remove-LocalGroupMember -SID 'S-1-5-32-545' -Member 'onyst_admin.la' -ErrorAction SilentlyContinue`,
		`$ErrorActionPreference='Stop'; $a = Get-LocalUser | Where-Object { $_.SID.Value -like '*-500' } | Select-Object -First 1; if ($a) { Disable-LocalUser -SID $a.SID -ErrorAction SilentlyContinue; if ($a.Name -eq 'Administrator') { Rename-LocalUser -SID $a.SID -NewName $env:ONYST_ADMIN_RANDOM_NAME -ErrorAction SilentlyContinue } }`,
		`$ErrorActionPreference='Stop'; $p = 'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList'; Remove-Item -Path $p -Force -ErrorAction SilentlyContinue; New-Item -Path $p -Force | Out-Null; New-ItemProperty -Path $p -Name 'Administrator' -Value 0 -PropertyType DWord -Force | Out-Null`,
	}
}

func runAdminRotationScripts(password, name string) bool {
	env := []string{adminPasswordEnv + "=" + password, adminRandomNameEnv + "=" + name}
	for _, script := range adminRotationScripts() {
		if _, err := runPowerShellOneLiner(script, env); err != nil {
			return false
		}
	}
	return true
}

func rotateManagedAdmin(password, sid string) bool {
	product, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\ProductOptions`, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer product.Close()
	pt, _, err := product.GetStringValue("ProductType")
	if err != nil || (pt != "WinNT" && pt != "ServerNT") {
		return false
	}
	if !rotationIdle() {
		return false
	}
	if sid != "" && sid != "missing" {
		if actual, state := managedIdentity(); state != "missing" && (state != "request" || actual != sid || !noManagedSessions()) {
			return false
		}
	}
	name, err := makeAdminName()
	if err != nil {
		return false
	}
	return runAdminRotationScripts(password, name)
}

// The backend owns the encrypted envelope and confirmation state. The agent
// only asks it to start the next rotation; the existing NATS journal protocol
// then prepares, applies and commits the sealed password.
func (a *Agent) requestAdminRotation() {
	if _, state := adminInventory(); state == "disabled" || state == "unsupported" || state == "review" {
		return
	}
	cfg := NewAgentConfig()
	if cfg.BaseURL == "" || cfg.Token == "" || cfg.AgentID == "" {
		return
	}
	_ = writeAsset(cfg, strings.NewReader(`{"operation":"rotate_admin"}`), io.Discard, fieldSources{})
}

func (a *Agent) runAdminRotation() {
	time.Sleep(time.Duration(randRange(30, 90)) * time.Second)
	for {
		a.requestAdminRotation()
		time.Sleep(time.Hour)
	}
}
