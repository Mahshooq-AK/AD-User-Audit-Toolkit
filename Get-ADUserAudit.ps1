<#
.SYNOPSIS
    Read-only Active Directory user audit. Writes CSV findings and an HTML summary.
.DESCRIPTION
    Finds: enabled accounts inactive for N days, accounts that never logged on, accounts with
    "password never expires", disabled accounts that are still in privileged groups, and lists
    members of privileged groups. Nothing in AD is changed.
    Needs the ActiveDirectory module (RSAT) and read access to the domain. No credentials are stored.
.EXAMPLE
    .\Get-ADUserAudit.ps1 -InactiveDays 90
.EXAMPLE
    .\Get-ADUserAudit.ps1 -SearchBase 'OU=Staff,DC=example,DC=local' -OutputPath .\reports
#>
[CmdletBinding()]
param(
    [int]$InactiveDays = 90,
    [string]$SearchBase,
    [string]$OutputPath = (Join-Path $PSScriptRoot 'reports'),
    [string[]]$PrivilegedGroups = @('Domain Admins', 'Enterprise Admins', 'Schema Admins', 'Administrators', 'Account Operators', 'Server Operators', 'Backup Operators')
)

$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory

$props = 'LastLogonDate', 'PasswordLastSet', 'PasswordNeverExpires', 'Enabled', 'whenCreated', 'Description', 'MemberOf'
$params = @{ Filter = '*'; Properties = $props }
if ($SearchBase) { $params.SearchBase = $SearchBase }
$users = Get-ADUser @params

$cutoff = (Get-Date).AddDays(-$InactiveDays)
$findings = New-Object System.Collections.Generic.List[object]
function Add-Finding($u, $type, $detail) {
    $findings.Add([pscustomobject]@{
        Finding = $type; SamAccountName = $u.SamAccountName; Name = $u.Name; Enabled = $u.Enabled
        LastLogon = $u.LastLogonDate; PasswordLastSet = $u.PasswordLastSet; Detail = $detail
    })
}

foreach ($u in $users) {
    if ($u.Enabled -and $u.LastLogonDate -and $u.LastLogonDate -lt $cutoff) { Add-Finding $u 'Inactive' "No logon for $InactiveDays+ days" }
    if ($u.Enabled -and -not $u.LastLogonDate -and $u.whenCreated -lt $cutoff) { Add-Finding $u 'NeverLoggedOn' 'Enabled, created before cutoff, no logon recorded' }
    if ($u.Enabled -and $u.PasswordNeverExpires) { Add-Finding $u 'PasswordNeverExpires' 'Check whether this is a service account' }
}

$privileged = foreach ($g in $PrivilegedGroups) {
    try {
        Get-ADGroupMember -Identity $g -Recursive -ErrorAction Stop | Where-Object objectClass -eq 'user' | ForEach-Object {
            $u = Get-ADUser $_.SamAccountName -Properties Enabled, LastLogonDate
            [pscustomobject]@{ Group = $g; SamAccountName = $u.SamAccountName; Enabled = $u.Enabled; LastLogon = $u.LastLogonDate }
        }
    } catch { Write-Warning "Group '$g' not found or not readable: $($_.Exception.Message)" }
}
foreach ($p in ($privileged | Where-Object { -not $_.Enabled })) {
    $findings.Add([pscustomobject]@{ Finding = 'DisabledInPrivilegedGroup'; SamAccountName = $p.SamAccountName; Name = ''; Enabled = $false; LastLogon = $p.LastLogon; PasswordLastSet = $null; Detail = "Member of $($p.Group)" })
}

if (-not (Test-Path $OutputPath)) { New-Item -ItemType Directory -Path $OutputPath | Out-Null }
$stamp = Get-Date -Format 'yyyyMMdd-HHmm'
$findings | Export-Csv (Join-Path $OutputPath "ADUserAudit-findings-$stamp.csv") -NoTypeInformation -Encoding UTF8
$privileged | Export-Csv (Join-Path $OutputPath "ADUserAudit-privileged-$stamp.csv") -NoTypeInformation -Encoding UTF8

$summary = $findings | Group-Object Finding | Sort-Object Count -Descending | ForEach-Object { "<tr><td>$([System.Net.WebUtility]::HtmlEncode($_.Name))</td><td>$($_.Count)</td></tr>" }
$html = "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><title>AD User Audit</title><style>body{font-family:Segoe UI,Arial,sans-serif;margin:24px}td,th{padding:6px 12px;border-bottom:1px solid #ddd;text-align:left}</style></head><body><h1>AD User Audit</h1><p>$(Get-Date -Format 'yyyy-MM-dd HH:mm'). Users scanned: $($users.Count). Inactive threshold: $InactiveDays days.</p><table><tr><th>Finding</th><th>Count</th></tr>$($summary -join '')</table><p>Details are in the CSV files in the same folder.</p></body></html>"
$htmlFile = Join-Path $OutputPath "ADUserAudit-summary-$stamp.html"
Set-Content -Path $htmlFile -Value $html -Encoding UTF8
Write-Output "Scanned $($users.Count) users, $($findings.Count) findings. Summary: $htmlFile"
