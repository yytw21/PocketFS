# Builds the release artifacts into dist\:
#   PocketFS-Setup-<version>.exe  Windows installer (bundles WinFsp, adb and the APK)
#   PocketFS-<version>.apk        signed Android app
# Needs: NSIS 3, the Android SDK, a WinFsp MSI (official, signed) and the release
# signing file described in android\app\build.gradle.kts.
param(
    [Parameter(Mandatory = $true)][string]$WinFspMsi,
    [string]$Version = "",
    [string]$AndroidSdk = $(if ($env:ANDROID_HOME) { $env:ANDROID_HOME } else { "$env:LOCALAPPDATA\Android\Sdk" }),
    [string]$Makensis = "C:\Program Files (x86)\NSIS\makensis.exe"
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

if (-not $Version) {
    $Version = (Select-String -Path crates\pocketfs-host\Cargo.toml -Pattern '^version = "(.+)"').Matches[0].Groups[1].Value
}
$sig = Get-AuthenticodeSignature $WinFspMsi
if ($sig.Status -ne "Valid" -or $sig.SignerCertificate.Subject -notmatch "NAVIMATICS") {
    throw "WinFsp MSI is not the officially signed package: $($sig.Status) $($sig.SignerCertificate.Subject)"
}

Write-Host "== Rust release build"
cargo build --release
if ($LASTEXITCODE) { throw "cargo build failed" }

Write-Host "== Android release build"
Push-Location android
.\gradlew.bat assembleRelease --no-daemon --console=plain
if ($LASTEXITCODE) { Pop-Location; throw "gradle build failed" }
Pop-Location
$apk = "android\app\build\outputs\apk\release\app-release.apk"
$buildTools = (Get-ChildItem "$AndroidSdk\build-tools" | Sort-Object { [version]$_.Name } | Select-Object -Last 1).FullName
& "$buildTools\apksigner.bat" verify $apk
if ($LASTEXITCODE) { throw "release APK is not signed; see android\app\build.gradle.kts" }

Write-Host "== Staging"
$stage = "dist\stage"
Remove-Item $stage -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force $stage | Out-Null
Copy-Item target\release\pocketfs-gui.exe, target\release\pocketfs-host.exe $stage
Copy-Item $apk "$stage\pocketfs-agent.apk"
Copy-Item "$AndroidSdk\platform-tools\adb.exe", "$AndroidSdk\platform-tools\AdbWinApi.dll", "$AndroidSdk\platform-tools\AdbWinUsbApi.dll" $stage
Copy-Item $WinFspMsi "$stage\winfsp.msi"
Copy-Item LICENSE "$stage\LICENSE.txt"
Copy-Item installer\THIRD-PARTY-NOTICES.txt $stage

Write-Host "== Installer"
& $Makensis /V2 "/DVERSION=$Version" installer\pocketfs.nsi
if ($LASTEXITCODE) { throw "makensis failed" }
Copy-Item $apk "dist\PocketFS-$Version.apk" -Force

Get-ChildItem "dist\PocketFS-Setup-$Version.exe", "dist\PocketFS-$Version.apk" | ForEach-Object {
    "{0}  {1:N1} MB  sha256 {2}" -f $_.Name, ($_.Length / 1MB), (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower()
}
