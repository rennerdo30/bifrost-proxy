# Installer lifecycle test: fresh install, component changes on upgrade,
# configuration kept across upgrades and uninstall, silent uninstall, purge.
# DESTRUCTIVE: installs LocalSystem services and a firewall rule. Disposable,
# already elevated CI runners only; it refuses to run anywhere else and never
# requests elevation.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Setup,
    [Parameter(Mandatory)][string]$Version
)
$ErrorActionPreference = 'Stop'
if (!$env:CI -or !$env:GITHUB_ACTIONS) { throw 'Runs only on disposable CI runners (installs LocalSystem services).' }
if (![Environment]::Is64BitProcess) { throw 'Use x64 PowerShell.' }
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if (!([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'CI must already be elevated.' }

$dir = Join-Path $env:ProgramFiles 'Bifrost'
$data = Join-Path $env:ProgramData 'Bifrost'
$key = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\Bifrost'
$runKey = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run'
$runValue = 'Bifrost Quick Access'
$shortcut = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'Bifrost Quick Access.lnk'
foreach ($path in $dir, $data, $key, $shortcut) {
    if (Test-Path -LiteralPath $path) { throw "Refusing to touch an existing installation or data: $path" }
}
foreach ($svc in 'bifrost-client', 'bifrost-server') {
    if (Get-Service $svc -ErrorAction SilentlyContinue) { throw "A $svc service already exists." }
}

function Assert([bool]$Condition, [string]$Message) {
    if (!$Condition) { throw "FAILED: $Message" }
    Write-Host "ok: $Message"
}
function Invoke-Bounded([string]$File, [string[]]$Arguments, [int]$Seconds = 600) {
    $process = Start-Process -FilePath $File -ArgumentList $Arguments -PassThru -WindowStyle Hidden
    $null = $process.Handle # cache the handle, or ExitCode can read as $null
    Write-Host "Started PID $($process.Id): $File $Arguments (timeout $Seconds s)"
    try {
        if (!$process.WaitForExit($Seconds * 1000)) { $process.Kill($true); $process.WaitForExit(); throw "$File timed out" }
        return $process.ExitCode
    } finally { $process.Dispose() }
}
function Show-Log {
    Get-ChildItem $env:TEMP -Filter 'Bifrost-installer-*.log' -ErrorAction SilentlyContinue |
        ForEach-Object { Write-Host "--- $($_.Name)"; Get-Content $_.FullName -Tail 30 }
}
function Get-Svc([string]$Name) { Get-CimInstance Win32_Service -Filter "Name='$Name'" }
function Test-FirewallRule { [bool](Get-NetFirewallRule -DisplayName 'Bifrost Server' -ErrorAction SilentlyContinue) }
# True once anything answers HTTP at $Url, including an error status such as
# 401 from an API that requires a token; false if nothing listens in time.
function Wait-Http([string]$Url, [int]$Seconds = 60) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $deadline) {
        try { Invoke-RestMethod -Uri $Url -TimeoutSec 5 | Out-Null; return $true } catch {
            if ($_.Exception.Response) { return $true }
            Start-Sleep -Seconds 1
        }
    }
    return $false
}
function Install([string[]]$Options, [string]$What) {
    $code = Invoke-Bounded $Setup (@('/S') + $Options)
    if ($code -ne 0) { Show-Log }
    Assert ($code -eq 0) "$What exits 0"
}

try {
    # --- Fresh install: client service + app with autostart, no server.
    Install @('/UPSTREAM=proxy.example.com:7080') 'silent fresh install'
    foreach ($file in 'bifrost-client.exe', 'bifrost-server.exe', 'bifrost-quick.exe', 'bifrost.ico', 'LICENSE.txt', 'uninstall.exe', 'install-manifest.txt') {
        Assert (Test-Path -LiteralPath (Join-Path $dir $file)) "installed $file"
    }
    $client = Get-Svc 'bifrost-client'
    Assert ($client.State -eq 'Running') 'client service is running'
    Assert ($client.StartName -eq 'LocalSystem') 'client service runs as LocalSystem'
    Assert ($client.StartMode -eq 'Auto' -and $client.DelayedAutoStart) 'client service starts automatically (delayed)'
    $expectedPath = '"' + (Join-Path $dir 'bifrost-client.exe') + '"'
    Assert ($client.PathName.StartsWith($expectedPath) -and $client.PathName.Contains((Join-Path $data 'client.yaml'))) "client service command line ($($client.PathName))"
    $failure = (& sc.exe qfailure bifrost-client) -join "`n"
    Assert (([regex]::Matches($failure, 'RESTART')).Count -ge 3) 'client service restarts after failures'
    $sddl = (& sc.exe sdshow bifrost-client) -join ''
    Assert ($sddl.Contains('(A;;CCLCSWRPWPLOCRRC;;;IU)')) "signed-in users may start and stop the client service ($sddl)"
    Assert (!(Get-Service bifrost-server -ErrorAction SilentlyContinue)) 'no server service by default'
    Assert (!(Test-FirewallRule)) 'no firewall rule without the server'

    $clientYaml = Join-Path $data 'client.yaml'
    Assert (Test-Path -LiteralPath $clientYaml) 'client config created'
    Assert (Test-Path -LiteralPath (Join-Path $data 'server.yaml')) 'server config created'
    $yaml = Get-Content -LiteralPath $clientYaml -Raw
    Assert ($yaml.Contains("address: 'proxy.example.com:7080'")) '/UPSTREAM reached the client config'
    Assert ($yaml.Contains("output: '$data\logs\client.log'")) 'client logs go to ProgramData'
    $acl = Get-Acl -LiteralPath $data
    Assert ($acl.AreAccessRulesProtected) 'config folder does not inherit ProgramData permissions'
    $sids = $acl.Access | ForEach-Object { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } | Sort-Object -Unique
    Assert ((@($sids) -join ',') -eq 'S-1-5-18,S-1-5-32-544') "only SYSTEM and Administrators can access the configuration ($($sids -join ','))"
    Assert ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -eq 'S-1-5-32-544') 'Administrators own the configuration folder'
    Assert ((Get-Acl -LiteralPath $clientYaml).GetOwner([Security.Principal.SecurityIdentifier]).Value -eq 'S-1-5-32-544') 'Administrators own client.yaml'

    Assert (Wait-Http 'http://127.0.0.1:7383/api/v1/health') 'client service API answers'
    $headers = @{ 'X-Requested-With' = 'XMLHttpRequest' }
    $refused = $false
    try {
        Invoke-RestMethod -Method Put -Uri 'http://127.0.0.1:7383/api/v1/config' -Headers $headers -ContentType 'application/json' -Body '{"logging":{"output":"C:\\Windows\\Temp\\bifrost-ci.log"}}' -TimeoutSec 10 | Out-Null
    } catch { $refused = $true }
    Assert $refused 'the client API refuses changes outside api.allowed_config_updates'
    Invoke-RestMethod -Method Put -Uri 'http://127.0.0.1:7383/api/v1/config' -Headers $headers -ContentType 'application/json' -Body '{"servers":[{"name":"CI","address":"ci.example:7080","protocol":"http"}]}' -TimeoutSec 10 | Out-Null
    $servers = Invoke-RestMethod -Uri 'http://127.0.0.1:7383/api/v1/servers' -TimeoutSec 10
    Assert (@($servers | Where-Object name -eq 'CI').Count -eq 1) 'the client API applies server list changes'
    Assert ((Get-ItemProperty -LiteralPath $runKey -Name $runValue -ErrorAction SilentlyContinue).$runValue -like '*bifrost-quick.exe" --hidden') 'app starts hidden at sign-in'
    $shell = New-Object -ComObject WScript.Shell
    Assert ((Test-Path -LiteralPath $shortcut) -and $shell.CreateShortcut($shortcut).TargetPath -eq (Join-Path $dir 'bifrost-quick.exe')) 'Start menu entry opens the app'
    $entry = Get-ItemProperty -LiteralPath $key
    Assert ($entry.DisplayName -eq 'Bifrost' -and $entry.DisplayVersion -eq $Version) 'Installed apps name and version'
    Assert ($entry.QuietUninstallString -eq ('"' + (Join-Path $dir 'uninstall.exe') + '" /S')) 'silent uninstall command'
    Assert ($entry.EstimatedSize -gt 0 -and $entry.NoModify -eq 1 -and $entry.NoRepair -eq 1) 'Installed apps size and flags'

    # --- Upgrade adding the server; the edited client config survives.
    Add-Content -LiteralPath $clientYaml -Value '# ci-preserve'
    Install @('/SERVER') 'upgrade with /SERVER'
    Assert ((Get-Service bifrost-client).Status -eq 'Running') 'upgrade restarted the client service'
    Assert ((Get-Service bifrost-server).Status -eq 'Running') 'server service is running'
    Assert (Test-FirewallRule) 'firewall rule for the server exists'
    $rule = Get-NetFirewallRule -DisplayName 'Bifrost Server'
    Assert ("$($rule.Profile)" -notmatch 'Public|Any') "firewall rule is not open on public networks ($($rule.Profile))"
    Assert ((Get-Content -LiteralPath $clientYaml -Raw).Contains('# ci-preserve')) 'upgrade keeps the client config'
    Assert (Wait-Http 'http://127.0.0.1:7082/api/v1/health') 'server service API answers'
    $unauthorized = $false
    try { Invoke-RestMethod -Uri 'http://127.0.0.1:7082/api/v1/config' -TimeoutSec 10 | Out-Null } catch { $unauthorized = $true }
    Assert $unauthorized 'the server API requires the generated token'
    $serverYaml = Get-Content -LiteralPath (Join-Path $data 'server.yaml') -Raw
    Assert ($serverYaml -match "token: '([0-9A-Fa-f]{64})'") 'server config has a 256-bit API token'
    $auth = @{ Authorization = "Bearer $($Matches[1])" }
    Assert ($null -ne (Invoke-RestMethod -Uri 'http://127.0.0.1:7082/api/v1/config' -Headers $auth -TimeoutSec 10)) 'the server API accepts the generated token'

    # The client and server are co-located on the Windows runner. Exercise
    # the real Winsock bind via loopback and verify that an absent interface
    # cannot silently use the previously working system route.
    Assert (Wait-Http 'http://127.0.0.1:7383/api/v1/status') 'the client service API answers after upgrade'
    $clientApi = 'http://127.0.0.1:7383/api/v1'
    $network = Invoke-RestMethod -Uri "$clientApi/network/interfaces" -TimeoutSec 10
    $loopback = $network.interfaces | Where-Object { $_.loopback -and $_.up } | Select-Object -First 1
    Assert ($network.supported -and $null -ne $loopback) 'the client API lists the Windows loopback interface'
    $originalUpstream = (Invoke-RestMethod -Uri "$clientApi/config" -TimeoutSec 10).server.address
    foreach ($interface in @($loopback.name, 'bifrost-ci-missing-interface')) {
        $body = @{ server = @{ address = '127.0.0.1:7080'; interface = $interface } } | ConvertTo-Json -Compress
        $updated = Invoke-RestMethod -Method Put -Uri "$clientApi/config" -Headers $headers -ContentType 'application/json' -Body $body -TimeoutSec 10
        Assert (!$updated.restart_required) 'changing the upstream interface applies without restart'
        $status = Invoke-RestMethod -Uri "$clientApi/status" -TimeoutSec 10
        Assert ($status.server_interface -eq $interface) 'status reports the selected interface'
        if ($interface -eq $loopback.name) {
            Assert $status.server_connected 'the Windows client reaches its upstream via loopback'
        } else {
            Assert (!$status.server_connected -and $status.server_error -like "*$interface*") 'an unavailable interface does not fall back to the system route'
        }
    }
    $body = @{ server = @{ address = $originalUpstream; interface = '' } } | ConvertTo-Json -Compress
    Invoke-RestMethod -Method Put -Uri "$clientApi/config" -Headers $headers -ContentType 'application/json' -Body $body -TimeoutSec 10 | Out-Null

    # --- Upgrade removing the client and the app; then a plain upgrade keeps that.
    Install @('/NOCLIENT', '/NOGUI') 'upgrade with /NOCLIENT /NOGUI'
    Assert (!(Get-Service bifrost-client -ErrorAction SilentlyContinue)) '/NOCLIENT removes the client service'
    Assert (!(Test-Path -LiteralPath (Join-Path $dir 'bifrost-quick.exe'))) '/NOGUI removes the app'
    Assert (!(Test-Path -LiteralPath $shortcut)) '/NOGUI removes the Start menu entry'
    Assert (!(Get-ItemProperty -LiteralPath $runKey -Name $runValue -ErrorAction SilentlyContinue)) '/NOGUI removes the autostart entry'
    Install @() 'plain upgrade'
    Assert (!(Get-Service bifrost-client -ErrorAction SilentlyContinue)) 'a plain upgrade keeps the client service off'
    Assert ((Get-Service bifrost-server).Status -eq 'Running') 'a plain upgrade keeps the server service'
    Assert (!(Test-Path -LiteralPath (Join-Path $dir 'bifrost-quick.exe'))) 'a plain upgrade keeps the app off'
    Install @('/CLIENT', '/GUI', '/NOAUTOSTART') 'upgrade with /CLIENT /GUI /NOAUTOSTART'
    Assert ((Get-Service bifrost-client).Status -eq 'Running') 'client service is back'
    Assert (Test-Path -LiteralPath (Join-Path $dir 'bifrost-quick.exe')) 'app is back'
    Assert (!(Get-ItemProperty -LiteralPath $runKey -Name $runValue -ErrorAction SilentlyContinue)) '/NOAUTOSTART leaves autostart off'

    # --- Silent uninstall keeps the configuration. Run a copy outside the
    # install folder with _?= so the run is synchronous (the documented way).
    $copy = Join-Path $env:RUNNER_TEMP 'bifrost-uninstall-copy.exe'
    Copy-Item -LiteralPath (Join-Path $dir 'uninstall.exe') -Destination $copy -Force
    $code = Invoke-Bounded $copy @("/S _?=$dir")
    if ($code -ne 0) { Show-Log }
    Assert ($code -eq 0) "silent uninstall exits 0 (got $code)"
    foreach ($svc in 'bifrost-client', 'bifrost-server') {
        Assert (!(Get-Service $svc -ErrorAction SilentlyContinue)) "$svc service removed"
    }
    Assert (!(Test-FirewallRule)) 'firewall rule removed'
    Assert (!(Test-Path -LiteralPath $key)) 'Installed apps entry removed'
    Assert (!(Test-Path -LiteralPath $shortcut)) 'Start menu entry removed'
    Remove-Item -LiteralPath (Join-Path $dir 'uninstall.exe') -ErrorAction SilentlyContinue # _?= leaves it
    $deadline = (Get-Date).AddSeconds(30)
    while ((Test-Path -LiteralPath $dir) -and (Get-ChildItem -LiteralPath $dir -Force | Measure-Object).Count -gt 0 -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 250 }
    Assert (!(Get-ChildItem -LiteralPath $dir -Force -ErrorAction SilentlyContinue)) 'install folder emptied'
    Remove-Item -LiteralPath $dir -Force -ErrorAction SilentlyContinue
    Assert ((Get-Content -LiteralPath $clientYaml -Raw).Contains('# ci-preserve')) 'configuration survives uninstall'

    # --- Reinstall picks the configuration up again.
    Install @() 'reinstall'
    Assert ((Get-Content -LiteralPath $clientYaml -Raw).Contains('# ci-preserve')) 'reinstall reuses the configuration'

    # --- A config not owned by SYSTEM or Administrators (planted by a user
    # before setup ran) is moved aside and replaced.
    Copy-Item -LiteralPath (Join-Path $dir 'uninstall.exe') -Destination $copy -Force
    Assert ((Invoke-Bounded $copy @("/S _?=$dir")) -eq 0) 'uninstall before the planted-config check'
    & icacls.exe $clientYaml /setowner '*S-1-5-32-545' /Q | Out-Null
    Assert ($LASTEXITCODE -eq 0) 'test setup: client.yaml now owned by Users'
    Install @() 'install over a planted config'
    Assert ((Get-ChildItem -LiteralPath $data -Filter 'client.yaml.untrusted-*').Count -eq 1) 'the planted client.yaml was moved aside'
    Assert (!(Get-Content -LiteralPath $clientYaml -Raw).Contains('# ci-preserve')) 'a fresh client.yaml replaced it'

    # --- /PURGE removes the configuration.
    Copy-Item -LiteralPath (Join-Path $dir 'uninstall.exe') -Destination $copy -Force
    $code = Invoke-Bounded $copy @("/S /PURGE _?=$dir")
    if ($code -ne 0) { Show-Log }
    Assert ($code -eq 0) 'silent uninstall with /PURGE exits 0'
    Assert (!(Test-Path -LiteralPath $data)) '/PURGE removes the configuration'
    Write-Host 'Installer lifecycle passed.'
    exit 0
} catch {
    Show-Log
    throw
}
