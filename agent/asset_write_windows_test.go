package agent

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fieldModuleFixture(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "WindowsPowerShell", "Modules", "ONYST.TRMM", "ONYST.TRMM.psm1")
	if err := ensureModuleFile(path); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestPowerShellManagedModule(t *testing.T) {
	path := fieldModuleFixture(t)
	if !sameContent(path, moduleBytes) || ensureModuleFile(path) != nil {
		t.Fatal("module install not idempotent")
	}
	if err := os.WriteFile(path, []byte("# ONYST.TRMM managed module - old"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := ensureModuleFile(path); err != nil || !sameContent(path, moduleBytes) {
		t.Fatal("managed update failed")
	}
	other := []byte("# unrelated module")
	if err := os.WriteFile(path, other, 0644); err != nil {
		t.Fatal(err)
	}
	if ensureModuleFile(path) == nil || !sameContent(path, other) {
		t.Fatal("unrelated module was replaced")
	}
}

func TestPowerShellFieldInterface(t *testing.T) {
	// Import from an isolated temporary tree with no installed agent. Replace
	// only the module's transport in this test process. No enrollment or network.
	const test = `
$ErrorActionPreference = 'Stop'
$tokens = $null
$parseErrors = $null
$null = [System.Management.Automation.Language.Parser]::ParseFile($env:TRMMModule, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count) {throw 'Module syntax error'}
try {
    $m=Import-Module $env:TRMMModule -PassThru -Force
} catch {
    if ($_.CategoryInfo.Category -ne 'SecurityError') { throw }
    'Syntax passed. Module import requires policy approval on ' + $PSVersionTable.PSVersion.ToString()
    exit 22
}
if ($m.ExportedFunctions.Count -ne 4) {throw 'exports'}
& $m {
    function script:Invoke-TRMMTransport {
        param([byte[]]$Bytes)
        [Text.Encoding]::UTF8.GetString($Bytes) | ConvertFrom-Json
    }
}
function Assert-Rejected([scriptblock]$operation) {
    try { & $operation | Out-Null } catch {return}
    throw 'Accepted unsupported operation'
}
$unicode = 'Office ' + [char]0x6771 + [char]0x4eac
$x = Set-Asset-Field -Name Vendor -Value $unicode -PassThru
if ($x.operation -ne 'custom' -or $x.fields.Count -ne 1 -or $x.fields[0].value -cne $unicode){throw 'alias or encoding'}
$x = Set-TRMMAssetField -Fields ([ordered]@{Enabled=$false;Count=0;Products=@('x,y');Cleared=$null;Empty=@()}) -PassThru
if ($x.fields.Count -ne 5 -or $x.fields[0].value -isnot [bool] -or $x.fields[0].value -or $x.fields[1].value -ne 0 -or $x.fields[2].value -isnot [array] -or $x.fields[2].value[0] -ne 'x,y' -or $null -ne $x.fields[3].value -or $x.fields[4].value.Count -ne 0){throw 'native field types'}
$x = Set-TRMMAssetField -BuiltIn -Name 'Warranty Expiration Date' -Value ([datetime]::new(2028,10,31)) -PassThru
if ($x.operation -ne 'metadata' -or $x.fields[0].value -ne '2028-10-31'){throw 'metadata'}
if ($null -ne (Set-Asset-Field -Name Vendor -Value 'ok')){throw 'unexpected output'}
$x=Set-Asset-Field -Name 'ONYST Local Admin PW' -Value Rotate -PassThru
if ($x.operation -ne 'rotate_admin' -or @($x.PSObject.Properties).Count -ne 1){throw 'managed action'}
if ((Sync-TRMMWindowsOverview).operation -ne 'refresh_overview'){throw 'overview'}
$sample=@{id='00000001-ABCD-ABCD-ABCD-000000000000';volume='00000002-ABCD-ABCD-ABCD-000000000000';sealed=('A'*512);signature=(('A'*86)+'==')}
$second=[pscustomobject]($sample.Clone())
$second.id='00000003-ABCD-ABCD-ABCD-000000000000'
$second.volume='00000004-ABCD-ABCD-ABCD-000000000000'
$x=Set-Asset-Field -Name 'BitLocker Keys' -Value @($sample,$second) -PassThru
if ($x.operation -ne 'bitlocker' -or $x.records.Count -ne 2 -or $x.records[1].id -ne $second.id){throw 'sealed records'}
Assert-Rejected {Set-Asset-Field -Name 'BitLocker Keys' -Value 'denied'}
Assert-Rejected {Set-Asset-Field -Name 'ONYST Local Admin PW' -Value 'denied'}
Assert-Rejected {Set-TRMMBitLockerRecord -Record ($sample + @{plaintext='denied'})}
Assert-Rejected {Set-TRMMAssetField -Fields @{Vendor='x';'BitLocker keys'='denied'}}
Assert-Rejected {Set-TRMMAssetField -Fields @{Vendor='x';'ONYST Local Admin PW'='Rotate'}}
Assert-Rejected {Set-TRMMAssetField -Name 'Unrelated' -Value @{extra='x'}}
Assert-Rejected {Set-TRMMAssetField -Name 'Unrelated' -Value ('x'*131072)}
Assert-Rejected {Set-TRMMAssetField -Name 'API Key' -Value 'denied'}
Assert-Rejected {Set-TRMMAssetField -Name 'x' -Value 'y' -AgentID 'other'}
'passed ' + $PSVersionTable.PSVersion.ToString()
`
	for _, shell := range []string{"powershell.exe", "pwsh.exe"} {
		t.Run(shell, func(t *testing.T) {
			exe, err := exec.LookPath(shell)
			if err != nil {
				t.Skip("PowerShell host unavailable")
			}
			path := fieldModuleFixture(t)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, exe, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", test)
			cmd.Dir = filepath.Dir(path)
			cmd.Env = append(os.Environ(), moduleVariable+"="+path)
			out, err := cmd.CombinedOutput()
			if cmd.ProcessState != nil && cmd.ProcessState.ExitCode() == 22 && strings.Contains(string(out), "Syntax passed.") {
				t.Skip(strings.TrimSpace(string(out)))
			}
			if err != nil || !strings.Contains(string(out), "passed ") {
				t.Fatalf("module interface: %v %s", err, out)
			}
			t.Log(strings.TrimSpace(string(out)))
		})
	}
}
