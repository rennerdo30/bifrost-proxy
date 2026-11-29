# Run by the Bifrost setup (elevated) before it writes the configuration.
# Makes %ProgramData%\Bifrost safe for the LocalSystem services:
#   - refuses reparse points (junctions/symlinks) in the folder,
#   - moves aside client.yaml/server.yaml not owned by SYSTEM or Administrators
#     (standard users may create folders in ProgramData and plant files there),
#   - makes Administrators the owner of everything and limits access to
#     SYSTEM and Administrators (the files hold upstream passwords and tokens).
# Exit codes: 0 ok, 2 reparse point found, 3 permission change failed.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Dir)
$ErrorActionPreference = 'Stop'
$trusted = @('S-1-5-18', 'S-1-5-32-544')
$reparse = [IO.FileAttributes]::ReparsePoint

if (Test-Path -LiteralPath $Dir) {
    if ((Get-Item -LiteralPath $Dir -Force).Attributes -band $reparse) {
        Write-Output "Refusing: $Dir is a reparse point."
        exit 2
    }
    foreach ($child in Get-ChildItem -LiteralPath $Dir -Recurse -Force -Attributes ReparsePoint) {
        Write-Output "Refusing: $($child.FullName) is a reparse point."
        exit 2
    }
    foreach ($name in 'client.yaml', 'server.yaml') {
        $file = Join-Path $Dir $name
        if (!(Test-Path -LiteralPath $file)) { continue }
        $owner = (Get-Acl -LiteralPath $file).GetOwner([Security.Principal.SecurityIdentifier]).Value
        if ($owner -notin $trusted) {
            $aside = '{0}.untrusted-{1:yyyyMMddHHmmss}' -f $file, (Get-Date)
            Move-Item -LiteralPath $file -Destination $aside
            Write-Output "Moved $name (owner $owner, not SYSTEM or Administrators) to $aside; a new default is written."
        }
    }
} else {
    New-Item -ItemType Directory -Path $Dir | Out-Null
}

$icacls = Join-Path $env:SystemRoot 'System32\icacls.exe'
& $icacls $Dir /setowner '*S-1-5-32-544' /T /C /Q
if ($LASTEXITCODE) { Write-Output "icacls /setowner failed ($LASTEXITCODE)"; exit 3 }
& $icacls $Dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /Q
if ($LASTEXITCODE) { Write-Output "icacls /grant failed ($LASTEXITCODE)"; exit 3 }
if (Get-ChildItem -LiteralPath $Dir -Force) {
    # Children drop explicit entries and inherit the folder's.
    & $icacls (Join-Path $Dir '*') /reset /T /C /Q
    if ($LASTEXITCODE) { Write-Output "icacls /reset failed ($LASTEXITCODE)"; exit 3 }
}
Write-Output "Secured $Dir."
exit 0
