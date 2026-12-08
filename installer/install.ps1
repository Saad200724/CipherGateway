# CipherGateway Windows 10/11 1-Click Bundle Installer
# Installs CipherGateway-Shield-Windows.exe + Chrome Extension 2.0 + Protected Chrome Shortcut
$ErrorActionPreference = "Stop"

$InstallDir = Join-Path $env:LOCALAPPDATA "CipherGateway"
$ExtDir = Join-Path $InstallDir "extension"
$ExeTarget = Join-Path $InstallDir "CipherGateway-Shield-Windows.exe"
$SourceDir = Split-Path -Parent $MyInvocation.MyCommand.Path

Write-Host ""
Write-Host "====================================================" -ForegroundColor Cyan
Write-Host "  CipherGateway Zero-Trust AI Firewall Installer" -ForegroundColor Green
Write-Host "====================================================" -ForegroundColor Cyan
Write-Host "Installing to: $InstallDir"

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path $ExtDir | Out-Null

# 1. Copy Desktop Sentinel EXE
$ExeSrc = Join-Path $SourceDir "CipherGateway-Shield-Windows.exe"
if (Test-Path $ExeSrc) {
    Copy-Item -Path $ExeSrc -Destination $ExeTarget -Force
    Write-Host "[OK] Installed CipherGateway-Shield-Windows.exe" -ForegroundColor Green
} else {
    Write-Host "[WARN] Local EXE not bundled; skipping binary copy." -ForegroundColor Yellow
}

# 2. Extract / Copy Chrome Extension 2.0
$ExtZip = Join-Path $SourceDir "extension.zip"
$ExtSrcFolder = Join-Path $SourceDir "extension"
if (Test-Path $ExtZip) {
    Expand-Archive -Path $ExtZip -DestinationPath $ExtDir -Force
    Write-Host "[OK] Installed Chrome Extension 2.0 to $ExtDir" -ForegroundColor Green
} elseif (Test-Path $ExtSrcFolder) {
    Copy-Item -Path "$ExtSrcFolder\*" -Destination $ExtDir -Recurse -Force
    Write-Host "[OK] Installed Chrome Extension 2.0 to $ExtDir" -ForegroundColor Green
}

# 3. Create Desktop & Start Menu Shortcuts
$WshShell = New-Object -ComObject WScript.Shell
$DesktopDir = [Environment]::GetFolderPath("Desktop")
$StartMenuDir = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\CipherGateway"
New-Item -ItemType Directory -Force -Path $StartMenuDir | Out-Null

if (Test-Path $ExeTarget) {
    foreach ($dir in @($DesktopDir, $StartMenuDir)) {
        $sc = $WshShell.CreateShortcut((Join-Path $dir "CipherGateway Shield.lnk"))
        $sc.TargetPath = $ExeTarget
        $sc.WorkingDirectory = $InstallDir
        $sc.Description = "CipherGateway Zero-Trust AI Firewall (Local :8000)"
        $sc.Save()
    }
    # Auto-start on Windows login
    $RunKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
    Set-ItemProperty -Path $RunKey -Name "CipherGatewayShield" -Value "`"$ExeTarget`"" -ErrorAction SilentlyContinue
}

# 4. Find Chrome & Create Auto-Loaded Extension Shortcut ("Chrome (CipherGateway Protected)")
$ChromePaths = @(
    "$env:ProgramFiles\Google\Chrome\Application\chrome.exe",
    "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe",
    "$env:LocalAppData\Google\Chrome\Application\chrome.exe"
)
$ChromeExe = $ChromePaths | Where-Object { Test-Path $_ } | Select-Object -First 1

if ($ChromeExe) {
    foreach ($dir in @($DesktopDir, $StartMenuDir)) {
        $sc = $WshShell.CreateShortcut((Join-Path $dir "Chrome (CipherGateway Protected).lnk"))
        $sc.TargetPath = $ChromeExe
        $sc.Arguments = "--load-extension=`"$ExtDir`""
        $sc.Description = "Launch Google Chrome with CipherGateway Extension 2.0 auto-loaded"
        $sc.Save()
    }
    Write-Host "[OK] Created 'Chrome (CipherGateway Protected)' auto-load shortcut" -ForegroundColor Green
}

# Copy extension path to clipboard for easy Load Unpacked in existing Chrome profiles
try { Set-Clipboard -Value $ExtDir } catch {}

# 5. Launch CipherGateway Shield in background
if (Test-Path $ExeTarget) {
    Start-Process -FilePath $ExeTarget -WorkingDirectory $InstallDir
}

Add-Type -AssemblyName System.Windows.Forms
[System.Windows.Forms.MessageBox]::Show(
    "CipherGateway installed successfully!`n`n" +
    "1. Desktop Sentinel (:8000) is running.`n" +
    "2. Extension folder: $ExtDir (copied to clipboard)`n" +
    "3. Use the 'Chrome (CipherGateway Protected)' desktop shortcut to launch Chrome with the extension auto-loaded!",
    "CipherGateway Setup Complete",
    [System.Windows.Forms.MessageBoxButtons]::OK,
    [System.Windows.Forms.MessageBoxIcon]::Information
) | Out-Null
