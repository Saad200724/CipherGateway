# CipherGateway Windows 10/11 1-Click Bundle Installer
# Installs CipherGateway-Shield-Windows.exe + Chrome/Edge/Brave Extension 2.0 + Auto-Load Shortcuts
$ErrorActionPreference = "Stop"

$InstallDir = Join-Path $env:LOCALAPPDATA "CipherGateway"
$ExtDir = Join-Path $InstallDir "extension"
$ExeTarget = Join-Path $InstallDir "CipherGateway-Shield-Windows.exe"
$SourceDir = Split-Path -Parent $MyInvocation.MyCommand.Path

# Optional: Set Chrome Web Store Extension ID once published for silent IDM-style auto-install
$WebStoreExtensionId = ""

Write-Host ""
Write-Host "====================================================" -ForegroundColor White
Write-Host "  CipherGateway Zero-Trust AI Firewall Installer" -ForegroundColor White
Write-Host "====================================================" -ForegroundColor White
Write-Host "Installing to: $InstallDir"

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path $ExtDir | Out-Null

# 1. Stop any running instance so EXE can be updated cleanly
Get-Process -Name "CipherGateway-Shield-Windows" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 400

# 2. Copy Desktop Sentinel EXE
$ExeSrc = Join-Path $SourceDir "CipherGateway-Shield-Windows.exe"
if (Test-Path $ExeSrc) {
    Copy-Item -Path $ExeSrc -Destination $ExeTarget -Force
    Write-Host "[OK] Installed CipherGateway-Shield-Windows.exe" -ForegroundColor Green
} else {
    Write-Host "[WARN] Local EXE not bundled; skipping binary copy." -ForegroundColor Yellow
}

# 3. Extract / Copy Extension 2.0
$ExtZip = Join-Path $SourceDir "extension.zip"
$ExtSrcFolder = Join-Path $SourceDir "extension"
if (Test-Path $ExtZip) {
    Expand-Archive -Path $ExtZip -DestinationPath $ExtDir -Force
    Write-Host "[OK] Installed Extension 2.0 to $ExtDir" -ForegroundColor Green
} elseif (Test-Path $ExtSrcFolder) {
    Copy-Item -Path "$ExtSrcFolder\*" -Destination $ExtDir -Recurse -Force
    Write-Host "[OK] Installed Extension 2.0 to $ExtDir" -ForegroundColor Green
}

# 4. Desktop & Start Menu Shortcuts + Windows Auto-Start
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
    $RunKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
    Set-ItemProperty -Path $RunKey -Name "CipherGatewayShield" -Value "`"$ExeTarget`"" -ErrorAction SilentlyContinue
}

# 5. Detect Chrome, Microsoft Edge, and Brave -> Create Auto-Loaded Browser Shortcuts
$Browsers = @(
    @{ Name = "Chrome"; RegExt = "HKCU:\Software\Google\Chrome\Extensions"; Paths = @(
        "$env:ProgramFiles\Google\Chrome\Application\chrome.exe",
        "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe",
        "$env:LocalAppData\Google\Chrome\Application\chrome.exe"
    )},
    @{ Name = "Edge"; RegExt = "HKCU:\Software\Microsoft\Edge\Extensions"; Paths = @(
        "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe",
        "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe"
    )},
    @{ Name = "Brave"; RegExt = "HKCU:\Software\BraveSoftware\Brave-Browser\Extensions"; Paths = @(
        "$env:ProgramFiles\BraveSoftware\Brave-Browser\Application\brave.exe",
        "${env:ProgramFiles(x86)}\BraveSoftware\Brave-Browser\Application\brave.exe",
        "$env:LocalAppData\BraveSoftware\Brave-Browser\Application\brave.exe"
    )}
)

$ConfiguredBrowsers = @()
foreach ($b in $Browsers) {
    $exePath = $b.Paths | Where-Object { Test-Path $_ } | Select-Object -First 1
    if ($exePath) {
        $ConfiguredBrowsers += $b.Name
        foreach ($dir in @($DesktopDir, $StartMenuDir)) {
            $sc = $WshShell.CreateShortcut((Join-Path $dir "$($b.Name) (CipherGateway Protected).lnk"))
            $sc.TargetPath = $exePath
            $sc.Arguments = "--load-extension=`"$ExtDir`""
            $sc.Description = "Launch $($b.Name) with CipherGateway Extension 2.0 auto-loaded"
            $sc.Save()
        }
        # Register Chrome Web Store update_url when WebStoreExtensionId is configured (IDM-style)
        if (-not [string]::IsNullOrWhiteSpace($WebStoreExtensionId)) {
            $extReg = Join-Path $b.RegExt $WebStoreExtensionId
            New-Item -Path $extReg -Force | Out-Null
            Set-ItemProperty -Path $extReg -Name "update_url" -Value "https://clients2.google.com/service/update2/crx"
        }
    }
}

try { Set-Clipboard -Value $ExtDir } catch {}

# 6. Launch CipherGateway Shield Desktop Sentinel
if (Test-Path $ExeTarget) {
    Start-Process -FilePath $ExeTarget -WorkingDirectory $InstallDir
}

$BrowserListText = if ($ConfiguredBrowsers.Count -gt 0) { $ConfiguredBrowsers -join ", " } else { "Chromium browsers" }
Add-Type -AssemblyName System.Windows.Forms
[System.Windows.Forms.MessageBox]::Show(
    "CipherGateway installed successfully!`n`n" +
    "1. Desktop Sentinel (:8000) is running in the system tray.`n" +
    "2. Extension folder: $ExtDir (copied to clipboard)`n" +
    "3. Auto-loaded shortcuts created for: $BrowserListText`n`n" +
    "Note: Launch '<Browser> (CipherGateway Protected)' to auto-load immediately, or paste the copied path into chrome://extensions -> Load Unpacked.",
    "CipherGateway Setup Complete",
    [System.Windows.Forms.MessageBoxButtons]::OK,
    [System.Windows.Forms.MessageBoxIcon]::Information
) | Out-Null
