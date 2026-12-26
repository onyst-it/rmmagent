# ONYST.TRMM managed module - installed and refreshed by the Windows agent.
#requires -Version 5.1
Set-StrictMode -Version 2.0

function Invoke-TRMMTransport {
    param([byte[]]$Bytes)
    $exe = [IO.Path]::GetFullPath([IO.Path]::Combine($PSScriptRoot, '..\..\..\TacticalAgent\tacticalrmm.exe'))
    if (-not [IO.File]::Exists($exe)) { throw 'The installed Tactical RMM agent was not found.' }
    $info = [Diagnostics.ProcessStartInfo]::new()
    $info.FileName = $exe
    $info.Arguments = '-m asset-write'
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardInput = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $proc = [Diagnostics.Process]::new()
    $proc.StartInfo = $info
    try {
        if (-not $proc.Start()) { throw 'Unable to start the installed agent.' }
        $stdout = $proc.StandardOutput.ReadToEndAsync()
        $stderr = $proc.StandardError.ReadToEndAsync()
        $pipe = $proc.StandardInput.BaseStream
        try { $pipe.Write($Bytes, 0, $Bytes.Length) } finally { $pipe.Close() }
        if (-not $proc.WaitForExit(30000)) {
            $proc.Kill()
            throw 'Agent write timed out. Check the dashboard before retrying.'
        }
        if ($proc.ExitCode -ne 0) {
            $reason = $stderr.GetAwaiter().GetResult().Trim()
            if ($reason -notmatch '^[a-zA-Z0-9 ,.:-]{1,120}$') { $reason = 'Agent did not accept the request.' }
            throw "TRMM write failed. $reason"
        }
        $result = $stdout.GetAwaiter().GetResult() | ConvertFrom-Json -ErrorAction Stop
        if ($null -eq $result -or $result.status -notin 'updated','unchanged','pending','queued','reported') {
            throw 'Invalid receipt. Check that the installed agent supports writeback.'
        }
        [pscustomobject]@{ Status = $result.status; Count = [int]$result.count }
    } finally {
        $proc.Dispose()
    }
}

function Send-TRMMRequest {
    param([hashtable]$Body)
    $json = ConvertTo-Json -InputObject $Body -Compress -Depth 6 -ErrorAction Stop
    $bytes = [Text.UTF8Encoding]::new($false, $true).GetBytes($json)
    if ($bytes.Length -gt 131072) { throw 'Write exceeds the 128 KiB limit.' }
    Invoke-TRMMTransport -Bytes $bytes
}

function ConvertTo-TRMMFieldValue {
    param([AllowNull()]$InputValue)
    if ($null -eq $InputValue) { return $null }
    if ($InputValue -is [datetime]) { return $InputValue.ToString("yyyy-MM-dd'T'HH:mm:ss", [Globalization.CultureInfo]::InvariantCulture) }
    if ($InputValue -is [array]) {
        foreach ($choice in $InputValue) {
            if ($choice -isnot [string]) { throw 'Multiple-choice fields require an array of strings.' }
        }
        return ,([string[]]$InputValue)
    }
    if ($InputValue -is [string] -or $InputValue -is [bool] -or
        $InputValue -is [decimal] -or $InputValue -is [int] -or $InputValue -is [long] -or
        $InputValue -is [double] -or $InputValue -is [single] -or $InputValue -is [uint32] -or
        $InputValue -is [uint64] -or $InputValue -is [int16] -or $InputValue -is [byte]) {
        return $InputValue
    }
    throw 'Use text, a number, a Boolean, a date/time or a string array. Credential objects are not accepted.'
}

function Set-TRMMAssetField {
    <#
    .SYNOPSIS
    Updates this agent's approved custom fields, or descriptive metadata with -BuiltIn.
    .EXAMPLE
    Set-Asset-Field -Name 'Backup verified' -Value $true
    .EXAMPLE
    Set-TRMMAssetField -Fields @{ 'Disk free GB' = 82; 'Last check' = (Get-Date) } -PassThru
    .EXAMPLE
    Set-TRMMAssetField -BuiltIn -Name 'Warranty Expiration Date' -Value '2028-10-31'
    #>
    [CmdletBinding(SupportsShouldProcess, DefaultParameterSetName='Single')]
    param(
        [Parameter(Mandatory,ParameterSetName='Single',Position=0)][ValidateNotNullOrEmpty()][string]$Name,
        [Parameter(Mandatory,ParameterSetName='Single',Position=1)][AllowNull()][AllowEmptyString()][AllowEmptyCollection()][object]$Value,
        [Parameter(Mandatory,ParameterSetName='Batch')][System.Collections.IDictionary]$Fields,
        [switch]$BuiltIn,
        [switch]$PassThru
    )
    if ($PSCmdlet.ParameterSetName -eq 'Single') {
        # Use the established protected workflows. Never fall back to a custom field.
        if (-not $BuiltIn -and $Name.Trim() -in 'ONYST Local Admin PW','onyst_admin.la') {
            if ($Value -isnot [string] -or $Value -cne 'Rotate') { throw 'Only the action Rotate is supported for the managed account.' }
            if ($PSCmdlet.ShouldProcess('This enrolled device','Request managed administrator rotation')) {
                $receipt = Request-TRMMLocalAdminRotation -Confirm:$false
                if ($PassThru) { $receipt }
            }
            return
        }
        if (-not $BuiltIn -and $Name.Trim() -eq 'BitLocker Keys') {
            if ($PSCmdlet.ShouldProcess('This enrolled device','Submit sealed BitLocker records')) {
                $receipt = Set-TRMMBitLockerRecord -Record $Value -Confirm:$false
                if ($PassThru) { $receipt }
            }
            return
        }
        $Fields = @{ $Name = $Value }
    }
    if ($Fields.psbase.Count -lt 1 -or $Fields.psbase.Count -gt 32) { throw 'Supply 1 to 32 fields.' }
    $items = @(foreach ($entry in $Fields.GetEnumerator()) {
        if ($entry.Key -isnot [string]) { throw 'Field names must be strings.' }
        $key = $entry.Key.Trim()
        if ($key.Length -lt 1 -or $key.Length -gt 100) { throw 'Invalid field name.' }
        $compact = $key.Normalize([Text.NormalizationForm]::FormKC).ToLowerInvariant() -replace '[^a-z0-9]', ''
        if ($compact -match 'bitlocker|password|recoverykey|privatekey|apikey|accesstoken|secret|credential|adminpw|onystadmin|rustdeskpw|tpmstatus|tpmversion') {
            throw 'Protected field. Use Request-TRMMLocalAdminRotation, Set-TRMMBitLockerRecord or Sync-TRMMWindowsOverview.'
        }
        $v = ConvertTo-TRMMFieldValue -InputValue $entry.Value
        if ($BuiltIn -and $entry.Value -is [datetime]) { $v = $entry.Value.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) }
        @{ name = $key; value = $v }
    })
    $op = if ($BuiltIn) { 'metadata' } else { 'custom' }
    if ($PSCmdlet.ShouldProcess('This enrolled device', "Write $($items.Count) $op field(s)")) {
        $receipt = Send-TRMMRequest @{ operation = $op; fields = $items }
        if ($PassThru) { $receipt }
    }
}

function Set-TRMMBitLockerRecord {
    <#
    .SYNOPSIS
    Submits one or more signed, encrypted records from the approved recovery provider.
    .DESCRIPTION
    Each dictionary or JSON object contains exactly id, volume, sealed and signature.
    Raw recovery passwords are not accepted. Does not change BitLocker protectors.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][Alias('Records')][ValidateNotNullOrEmpty()][ValidateCount(1,64)][object[]]$Record)
    $items = @(foreach ($r in $Record) {
        if ($r -is [System.Collections.IDictionary]) { $map = $r }
        elseif ($r -is [pscustomobject]) {
            $map = @{}
            foreach ($prop in $r.PSObject.Properties) { $map[$prop.Name] = $prop.Value }
        } else { throw 'Expected signed, encrypted records.' }
        if ($map.psbase.Count -ne 4) { throw 'Expected id, volume, sealed and signature only.' }
        $row = @{}
        foreach ($k in 'id','volume','sealed','signature') {
            if ($map[$k] -isnot [string]) { throw 'Invalid signed record.' }
            $row[$k] = $map[$k]
        }
        $guid = '^[0-9A-F]{8}(-[0-9A-F]{4}){3}-[0-9A-F]{12}$'
        if ($row.id -cnotmatch $guid -or $row.volume -cnotmatch $guid -or
            $row.sealed -cnotmatch '^([A-Za-z0-9+/]{512}|[A-Za-z0-9+/]{683}=)$' -or
            $row.signature -cnotmatch '^[A-Za-z0-9+/]{86}==$') { throw 'Invalid signed record format.' }
        $row
    })
    if ($PSCmdlet.ShouldProcess('This enrolled device', 'Submit sealed BitLocker records')) {
        Send-TRMMRequest @{operation='bitlocker';records=$items}
    }
}

function Request-TRMMLocalAdminRotation {
    <#
    .SYNOPSIS
    Requests a managed rotation of onyst_admin.la on an enrolled and authorized endpoint.
    .DESCRIPTION
    No password is supplied or returned. A queued request is not a confirmed rotation.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param()
    if ($PSCmdlet.ShouldProcess('This enrolled device', 'Request managed administrator rotation')) {
        Send-TRMMRequest @{operation='rotate_admin'}
    }
}

function Sync-TRMMWindowsOverview {
    <#
    .SYNOPSIS
    Refreshes native Windows inventory and republishes available signed escrow records.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param()
    if ($PSCmdlet.ShouldProcess('This enrolled device', 'Refresh Windows Overview')) {
        Send-TRMMRequest @{operation='refresh_overview'}
    }
}

Set-Alias -Name Set-Asset-Field -Value Set-TRMMAssetField -Scope Script
Export-ModuleMember -Function Set-TRMMAssetField,Set-TRMMBitLockerRecord,Request-TRMMLocalAdminRotation,Sync-TRMMWindowsOverview -Alias Set-Asset-Field
