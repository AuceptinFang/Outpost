param([Parameter(Mandatory=$true)][string]$Server)
$ErrorActionPreference = 'Stop'
$checkOnly = $Server -eq '--check'
if (!$checkOnly -and $Server -notmatch '^https://[^/]+/?$|^http://(localhost|127\.0\.0\.1):[0-9]+/?$') {
    throw 'Pass an HTTPS console origin, for example https://outpost.example.org'
}
if ($env:OS -ne 'Windows_NT' -or $env:PROCESSOR_ARCHITECTURE -ne 'AMD64') {
    throw 'Run this script in x64 PowerShell on Windows x64.'
}
$admin = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (!$checkOnly -and !$admin.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Open PowerShell as Administrator and run the command again.'
}
$dest = Join-Path $env:ProgramFiles 'Outpost'
$cli = Join-Path $dest 'outpost-client.exe'
$releases = 'https://github.com/AuceptinFang/Outpost/releases'

# The latest published release, as the CI release workflow created it.
function Get-LatestTag {
    $request = [Net.HttpWebRequest]::Create("$releases/latest")
    $request.Method = 'HEAD'
    $response = $request.GetResponse()
    $latest = $response.ResponseUri.AbsoluteUri
    $response.Close()
    if ($latest -notmatch '^https://github\.com/AuceptinFang/Outpost/releases/tag/(v[0-9]+\.[0-9]+\.[0-9]+)$') {
        throw 'Could not find the latest release on GitHub.'
    }
    return $Matches[1]
}

function Download-Checked($url, $path, $digest) {
    Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $path
    if ((Get-FileHash -Algorithm SHA256 -Path $path).Hash -ne $digest) {
        throw "SHA-256 mismatch for $url"
    }
}

function Get-Checksum($manifest, $file) {
    $hash = @(Get-Content $manifest | Where-Object { $_ -match ('^[0-9a-f]{64}  ' + [regex]::Escape($file) + '$') })
    if ($hash.Count -ne 1) { return $null }
    return $hash[0].Substring(0,64)
}

# The notification area companion ships in its own archive, so clients without
# it can still update. Releases without it are skipped.
function Install-Tray($base, $manifest, $tmp) {
    $file = 'outpost-tray-windows-x86_64.zip'
    $digest = Get-Checksum $manifest $file
    if (!$digest) { return }
    Download-Checked "$base/$file" "$tmp\tray.zip" $digest
    Expand-Archive "$tmp\tray.zip" "$tmp\tray"
    $exe = "$tmp\tray\outpost-tray.exe"
    if (!(Test-Path -PathType Leaf $exe)) { throw 'Missing outpost-tray.exe' }
    $tray = Join-Path $dest 'outpost-tray.exe'
    Get-Process -Name outpost-tray -ErrorAction SilentlyContinue |
        Where-Object { $_.Path -eq $tray } | Stop-Process -Force
    Copy-Item -Path $exe -Destination $dest -Force
    Start-Process -Wait -FilePath $tray -ArgumentList '--enable-login-item'
    # Explorer starts it unelevated in the signed-in session.
    Start-Process -FilePath explorer.exe -ArgumentList "`"$tray`""
    Write-Host 'Outpost is in the notification area and starts at sign-in.'
}
if (!$checkOnly -and $env:OUTPOST_CLIENT_DIR) {
    throw 'Unset OUTPOST_CLIENT_DIR before installing a system service.'
}
if (!$checkOnly -and (Get-Service -Name outpostd -ErrorAction SilentlyContinue)) {
    if (!(Test-Path $cli)) { throw 'An existing Outpost service uses a different location.' }
    if ((& $cli --help) -match 'update') {
        & $cli update
        if ($LASTEXITCODE) { Write-Warning 'Update failed. Keeping the installed version.' }
    }
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString())
    try {
        $base = "$releases/download/$(Get-LatestTag)"
        New-Item -ItemType Directory -Path $tmp | Out-Null
        Invoke-WebRequest -UseBasicParsing -Uri "$base/SHA256SUMS" -OutFile "$tmp\SHA256SUMS"
        Install-Tray $base "$tmp\SHA256SUMS" $tmp
    } catch {
        Write-Warning "Could not update the tray icon: $_"
    } finally {
        if (Test-Path $tmp) { Remove-Item -LiteralPath $tmp -Recurse -Force }
    }
    & $cli up --server $Server
    if ($LASTEXITCODE) { throw 'Login failed.' }
    return
}

$base = "$releases/download/$(Get-LatestTag)"
$file = 'outpost-windows-x86_64.zip'
$tmp = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString())
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    $manifest = Join-Path $tmp 'SHA256SUMS'
    Invoke-WebRequest -UseBasicParsing -Uri "$base/SHA256SUMS" -OutFile $manifest
    $digest = Get-Checksum $manifest $file
    if (!$digest) { throw 'Missing or duplicate checksum.' }
    Download-Checked "$base/$file" "$tmp\client.zip" $digest
    Download-Checked 'https://www.wintun.net/builds/wintun-0.14.1.zip' "$tmp\driver.zip" '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51'
    Expand-Archive "$tmp\client.zip" "$tmp\client"
    Expand-Archive "$tmp\driver.zip" "$tmp\driver"
    $files = @("$tmp\client\outpost-client.exe", "$tmp\client\outpostd.exe", "$tmp\driver\wintun\bin\amd64\wintun.dll", "$tmp\driver\wintun\LICENSE.txt")
    foreach ($path in $files) {
        if (!(Test-Path -PathType Leaf $path)) { throw "Missing $path" }
    }
    & "$tmp\client\outpost-client.exe" --version
    if ($LASTEXITCODE) { throw 'The downloaded client could not run.' }
    if ($checkOnly) { return }

    if (Test-Path $dest) {
        if ((Get-Item $dest).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Refusing a linked installation directory.' }
    } else {
        New-Item -ItemType Directory -Path $dest | Out-Null
    }
    Copy-Item -Path $files -Destination $dest
    & $cli install
    if ($LASTEXITCODE) { throw 'Service installation failed.' }
    try {
        Install-Tray $base $manifest $tmp
    } catch {
        Write-Warning "Could not install the tray icon: $_"
    }
    $path = [Environment]::GetEnvironmentVariable('Path','Machine')
    if (($path -split ';') -notcontains $dest) {
        [Environment]::SetEnvironmentVariable('Path', "$path;$dest", 'Machine')
    }
    $env:Path += ";$dest"
} finally {
    Remove-Item -LiteralPath $tmp -Recurse -Force
}
for ($attempt = 0; $attempt -lt 10; $attempt++) {
    & $cli status --json 2>$null | Out-Null
    if ($LASTEXITCODE -eq 0) { break }
    Start-Sleep -Seconds 1
}
if ($LASTEXITCODE) { throw 'The service is not ready. Check outpost-client status.' }
& $cli up --server $Server
if ($LASTEXITCODE) { throw 'Login failed. Retry with outpost-client up --server <url>.' }
