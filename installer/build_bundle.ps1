# Builds:
# 1) docs/downloads/CipherGateway-Chrome-Extension.zip (for 1-click web download)
# 2) CipherGateway-Setup-Windows.exe (1-click self-extracting Windows bundle via iexpress.exe)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$Staging = Join-Path $Root "build\bundle_staging"
$DownloadsDir = Join-Path $Root "docs\downloads"

New-Item -ItemType Directory -Force -Path $Staging | Out-Null
New-Item -ItemType Directory -Force -Path $DownloadsDir | Out-Null

# 1. Package Chrome Extension ZIP (read-only safe via Python zipfile)
$ExtZipDocs = Join-Path $DownloadsDir "CipherGateway-Chrome-Extension.zip"
$ExtZipStage = Join-Path $Staging "extension.zip"
if (Test-Path $ExtZipDocs) { Remove-Item $ExtZipDocs -Force }
& "$Root\backend\venv\Scripts\python.exe" -c "import os, zipfile; z=zipfile.ZipFile(r'$ExtZipDocs','w',zipfile.ZIP_DEFLATED); [z.write(os.path.join(dp,f), os.path.relpath(os.path.join(dp,f), r'$Root\extension')) for dp,_,fs in os.walk(r'$Root\extension') for f in fs]; z.close()"
Copy-Item $ExtZipDocs $ExtZipStage -Force
Write-Host "[OK] Built $ExtZipDocs"

# 2. Prepare staging payload for IExpress
Copy-Item "$Root\installer\install.ps1" (Join-Path $Staging "install.ps1") -Force
$CmdShim = "@echo off`r`npowershell.exe -NoProfile -ExecutionPolicy Bypass -File `"%~dp0install.ps1`"`r`n"
Set-Content -Path (Join-Path $Staging "run_install.bat") -Value $CmdShim -Encoding ASCII

$ExeSrc = Join-Path $Root "CipherGateway-Shield-Windows.exe"
$HasExe = Test-Path $ExeSrc
if ($HasExe) {
    Copy-Item $ExeSrc (Join-Path $Staging "CipherGateway-Shield-Windows.exe") -Force
}

$OutSetup = Join-Path $Root "CipherGateway-Setup-Windows.exe"
if (Test-Path $OutSetup) { Remove-Item $OutSetup -Force }

$SedPath = Join-Path $Staging "bundle.sed"
$FilesList = @"
FILE0="run_install.bat"
FILE1="install.ps1"
FILE2="extension.zip"
"@
$FileRefs = @"
%FILE0%=
%FILE1%=
%FILE2%=
"@
if ($HasExe) {
    $FilesList += "`r`nFILE3=`"CipherGateway-Shield-Windows.exe`""
    $FileRefs += "`r`n%FILE3%="
}

$SedContent = @"
[Version]
Class=IEXPRESS
SEDVersion=3
[Options]
PackagePurpose=InstallApp
ShowInstallProgramWindow=1
HideExtractAnimation=0
UseLongFileName=1
InsideCompressed=0
CAB_FixedSize=0
CAB_ResvCodeSigning=0
RebootMode=N
InstallPrompt=Install CipherGateway Shield (Windows Desktop Sentinel + Chrome Extension 2.0)?
DisplayLicense=
FinishMessage=
TargetName=$OutSetup
FriendlyName=CipherGateway Zero-Trust AI Firewall Setup
AppLaunched=cmd.exe /c run_install.bat
PostInstallCmd=<None>
AdminQuietInstCmd=
UserQuietInstCmd=
SourceFiles=SourceFiles
[Strings]
$FilesList
[SourceFiles]
SourceFiles0=$Staging
[SourceFiles0]
$FileRefs
"@
Set-Content -Path $SedPath -Value $SedContent -Encoding ASCII

Start-Process -FilePath "iexpress.exe" -ArgumentList "/N", $SedPath -Wait
if (Test-Path $OutSetup) {
    $sizeMB = [math]::Round((Get-Item $OutSetup).Length / 1MB, 2)
    Write-Host "[OK] Built 1-Click Windows Bundle Installer: $OutSetup ($sizeMB MB)" -ForegroundColor Green
} else {
    throw "IExpress failed to produce $OutSetup"
}
