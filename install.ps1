# SmartNet Windows Installer
# Usage: irm https://raw.githubusercontent.com/lovelystarcc/smartnet/main/install.ps1 | iex

$ErrorActionPreference = "Stop"

Write-Host "Installing SmartNet CLI..."

$arch = if ([System.Environment]::Is64BitOperatingSystem) {
    if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { "arm64" } else { "amd64" }
} else {
    Write-Error "32-bit Windows is not supported."
    exit 1
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if ($isAdmin) {
    $installDir = "$env:ProgramFiles\SmartNet"
    $scope = "Machine"
} else {
    $installDir = "$env:LOCALAPPDATA\Programs\SmartNet"
    $scope = "User"
}

if (-not (Test-Path $installDir)) {
    New-Item -ItemType Directory -Path $installDir -Force | Out-Null
}

$targetBin = Join-Path $installDir "smartnet.exe"
$tmpDir = Join-Path $env:TEMP ("smartnet_install_" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null

Get-Process smartnet -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue

$binName = "smartnet-windows-$arch.exe"
$tmpBin = Join-Path $tmpDir $binName
$downloadUrl = "https://github.com/lovelystarcc/smartnet/releases/latest/download/$binName"
$checksumUrl = "https://github.com/lovelystarcc/smartnet/releases/latest/download/checksums.txt"
$checksumFile = Join-Path $tmpDir "checksums.txt"

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

try {
    Write-Host "Downloading $binName from GitHub..."
    Invoke-WebRequest -Uri $downloadUrl -OutFile $tmpBin -UseBasicParsing
    Invoke-WebRequest -Uri $checksumUrl -OutFile $checksumFile -UseBasicParsing

    $expectedHash = $null
    foreach ($line in (Get-Content -Path $checksumFile)) {
        $parts = ($line.Trim() -split "\s+")
        if ($parts.Length -ge 2) {
            $assetName = $parts[1].TrimStart("*")
            if ($assetName -eq $binName) {
                $expectedHash = $parts[0].ToLowerInvariant()
                break
            }
        }
    }
    if (-not $expectedHash) {
        throw "Security Error: Checksum for $binName not found in checksums.txt."
    }

    $actualHash = (Get-FileHash -Path $tmpBin -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualHash -ne $expectedHash) {
        throw "Security Error: SHA-256 checksum mismatch for $binName! Expected: $expectedHash, Actual: $actualHash"
    }
    Write-Host "Checksum verified ($actualHash)"

    Move-Item -Path $tmpBin -Destination $targetBin -Force

    # Ensure wintun.dll is present for Virtual TUN mode
    $wintunDst = Join-Path $installDir "wintun.dll"
    if (-not (Test-Path $wintunDst)) {
        try {
            Write-Host "Installing WinTUN driver (wintun.dll)..."
            $wintunZip = Join-Path $tmpDir "wintun.zip"
            $wintunExtract = Join-Path $tmpDir "wintun_extract"
            $wintunExpectedHash = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"
            Invoke-WebRequest -Uri "https://www.wintun.net/builds/wintun-0.14.1.zip" -OutFile $wintunZip -UseBasicParsing
            $wintunActualHash = (Get-FileHash -Path $wintunZip -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($wintunActualHash -ne $wintunExpectedHash) {
                throw "wintun.zip SHA-256 mismatch: $wintunActualHash"
            }
            Expand-Archive -Path $wintunZip -DestinationPath $wintunExtract -Force
            $wintunSrc = Join-Path $wintunExtract "wintun\bin\$arch\wintun.dll"
            if (Test-Path $wintunSrc) {
                Copy-Item -Path $wintunSrc -Destination $wintunDst -Force
                Write-Host "WinTUN installed to $wintunDst"
            } else {
                Write-Warning "wintun.dll for architecture $arch not found in archive; TUN mode may require manual WinTUN setup."
            }
        } catch {
            Write-Warning "Failed to install wintun.dll automatically: $_. CLI installed, but TUN mode may require wintun.dll in $installDir."
        }
    }
} finally {
    Remove-Item -Path $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
}

$currentPath = [System.Environment]::GetEnvironmentVariable("Path", $scope)
if ($currentPath -split ";" -notcontains $installDir) {
    $newPath = "$currentPath;$installDir"
    [System.Environment]::SetEnvironmentVariable("Path", $newPath, $scope)
    $env:Path += ";$installDir"
}

Write-Host "Installed to $targetBin"

try {
    & "$targetBin" version
} catch {}

Write-Host ""
Write-Host "Quick start:"
Write-Host "  smartnet setup <url> [name]"
Write-Host "  smartnet on"
Write-Host "  smartnet test"
Write-Host "  smartnet off"
