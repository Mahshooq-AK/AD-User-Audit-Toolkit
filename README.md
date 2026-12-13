# AD User Audit Toolkit

> **New to this?** Read the [step-by-step PDF guide](AD-User-Audit-Toolkit-Guide.pdf). It is written for beginners.

Read-only PowerShell audit of Active Directory user accounts. It produces CSV findings and a short HTML summary.

## What it finds
- Enabled accounts with no logon for N days (default 90)
- Enabled accounts that have never logged on
- Enabled accounts with "password never expires"
- Disabled accounts that are still members of privileged groups
- A list of members of privileged groups such as Domain Admins

## Safe by design
- Read-only: it only runs `Get-ADUser`, `Get-ADGroupMember` and `Get-ADGroup`.
- No credentials, domain names or user data are stored in the repository. Reports go to a git-ignored `reports/` folder.
- Review reports before sharing them. They contain real account names.

## Requirements
- Windows PowerShell 5.1 or PowerShell 7 on Windows
- RSAT Active Directory module
- A normal domain account with read access

## Usage
```powershell
.\Get-ADUserAudit.ps1 -InactiveDays 90
.\Get-ADUserAudit.ps1 -SearchBase 'OU=Staff,DC=example,DC=local'
```

## Limits
`LastLogonDate` is replicated roughly every 14 days, so treat inactivity as a prompt to check, not proof. Always confirm with the account owner before disabling anything.

## License
MIT
