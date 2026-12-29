# Build an unsigned MSIX package of OSB Bridge for Microsoft Store upload.
#
# Runs on Windows with the Windows SDK (makeappx.exe and makepri.exe), for
# example a GitHub windows-latest runner. Produces, in the output folder:
#   osb-bridge-<version>-<arch>.msix        one package per architecture
#   osb-bridge-<version>.msixbundle        bundle of all architecture packages
#   osb-bridge-<version>.msixupload        zip of the bundle, for Partner Center
#
# The package is intentionally unsigned: the Microsoft Store re-signs MSIX
# packages after certification.
#
# Usage (PowerShell):
#   packaging\msix\build-msix.ps1 [-PackageVersion 1.0.2.0] [-Arch x64,arm64] [-OutDir dist-msix]
#                                 [-AllowPlaceholders]
#
# Identity values are taken from the environment variables
# OSB_STORE_IDENTITY_NAME, OSB_STORE_PUBLISHER and OSB_STORE_PUBLISHER_DISPLAY_NAME
# when set; otherwise the placeholders in AppxManifest.xml stay. Without
# -AllowPlaceholders the script fails if any placeholder is still present, so a
# package with placeholder identity is never uploaded by mistake.

[CmdletBinding()]
param(
  [string]$PackageVersion = "1.0.2.0",
  [string[]]$Arch = @("x64", "arm64"),
  [string]$OutDir = "dist-msix",
  [switch]$AllowPlaceholders
)

$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = Resolve-Path (Join-Path $here "..\..")
Set-Location $root

if ($PackageVersion -notmatch '^[1-9][0-9]*\.[0-9]+\.[0-9]+\.0$') {
  throw "PackageVersion must be Major.Minor.Build.0 with Major > 0 (Store rules); got '$PackageVersion'"
}
$Arch = $Arch | ForEach-Object { $_ -split ',' } | Where-Object { $_ }
foreach ($a in $Arch) { if ($a -notin @("x64", "arm64")) { throw "unsupported arch '$a'" } }

function Find-SdkTool([string]$name) {
  $kits = Join-Path ${env:ProgramFiles(x86)} "Windows Kits\10\bin"
  if (Test-Path $kits) {
    $found = Get-ChildItem $kits -Directory | Where-Object { $_.Name -match '^10\.' } |
      Sort-Object { [version]$_.Name } -Descending |
      ForEach-Object { Join-Path $_.FullName "x64\$name" } |
      Where-Object { Test-Path $_ } | Select-Object -First 1
    if ($found) { return $found }
  }
  $cmd = Get-Command $name -ErrorAction SilentlyContinue
  if ($cmd) { return $cmd.Source }
  throw "$name not found. Install the Windows SDK."
}

$makeappx = Find-SdkTool "makeappx.exe"
$makepri = Find-SdkTool "makepri.exe"
Write-Host "makeappx: $makeappx"
Write-Host "makepri:  $makepri"

$out = Join-Path $root $OutDir
if (Test-Path $out) { Remove-Item $out -Recurse -Force }
New-Item -ItemType Directory -Path $out | Out-Null

$goArch = @{ "x64" = "amd64"; "arm64" = "arm64" }
$packages = @()

foreach ($a in $Arch) {
  $layout = Join-Path $out "layout-$a"
  New-Item -ItemType Directory -Path (Join-Path $layout "Assets") | Out-Null

  # Manifest with identity substitution and this architecture.
  [xml]$manifest = Get-Content (Join-Path $here "AppxManifest.xml") -Raw
  $ns = New-Object System.Xml.XmlNamespaceManager($manifest.NameTable)
  $ns.AddNamespace("m", "http://schemas.microsoft.com/appx/manifest/foundation/windows10")
  $identity = $manifest.SelectSingleNode("/m:Package/m:Identity", $ns)
  $props = $manifest.SelectSingleNode("/m:Package/m:Properties", $ns)
  if ($env:OSB_STORE_IDENTITY_NAME) { $identity.SetAttribute("Name", $env:OSB_STORE_IDENTITY_NAME) }
  if ($env:OSB_STORE_PUBLISHER) { $identity.SetAttribute("Publisher", $env:OSB_STORE_PUBLISHER) }
  if ($env:OSB_STORE_PUBLISHER_DISPLAY_NAME) {
    $props.SelectSingleNode("m:PublisherDisplayName", $ns).InnerText = $env:OSB_STORE_PUBLISHER_DISPLAY_NAME
  }
  $identity.SetAttribute("Version", $PackageVersion)
  $identity.SetAttribute("ProcessorArchitecture", $a)
  $manifestText = $manifest.OuterXml
  if (-not $AllowPlaceholders -and $manifestText -match 'Placeholder') {
    throw "Manifest still contains identity placeholders. Set OSB_STORE_IDENTITY_NAME, OSB_STORE_PUBLISHER and OSB_STORE_PUBLISHER_DISPLAY_NAME, or pass -AllowPlaceholders for a test build."
  }
  $settings = New-Object System.Xml.XmlWriterSettings
  $settings.Encoding = New-Object System.Text.UTF8Encoding($false)
  $settings.Indent = $true
  $writer = [System.Xml.XmlWriter]::Create((Join-Path $layout "AppxManifest.xml"), $settings)
  $manifest.Save($writer)
  $writer.Close()

  # Visual assets (everything except the 300x300 Store listing logos).
  Get-ChildItem (Join-Path $here "Assets") -Filter *.png |
    Where-Object { $_.Name -notin @("StoreTile300x300.png", "StoreLogo300x300.png") } |
    Copy-Item -Destination (Join-Path $layout "Assets")

  # Tray executable, same reproducible flags as the release workflow.
  $env:CGO_ENABLED = "0"; $env:GOOS = "windows"; $env:GOARCH = $goArch[$a]
  & go build -trimpath -buildvcs=false -ldflags "-s -w -H windowsgui -buildid=" -o (Join-Path $layout "osb-bridge.exe") .
  if ($LASTEXITCODE -ne 0) { throw "go build failed for $a" }
  Remove-Item Env:GOOS; Remove-Item Env:GOARCH

  # resources.pri indexes the scale/targetsize asset variants.
  $priConfig = Join-Path $out "priconfig-$a.xml"
  & $makepri createconfig /cf $priConfig /dq en-US /pv 10.0.0 /o
  if ($LASTEXITCODE -ne 0) { throw "makepri createconfig failed" }
  & $makepri new /pr $layout /cf $priConfig /of (Join-Path $layout "resources.pri") /mn (Join-Path $layout "AppxManifest.xml") /o
  if ($LASTEXITCODE -ne 0) { throw "makepri new failed" }

  $pkg = Join-Path $out "osb-bridge-$PackageVersion-$a.msix"
  & $makeappx pack /d $layout /p $pkg /o
  if ($LASTEXITCODE -ne 0) { throw "makeappx pack failed for $a" }
  $packages += $pkg
  Write-Host "built $pkg"
}

# Bundle every architecture so the Store delivers the right package to each PC.
$bundleDir = Join-Path $out "bundle"
New-Item -ItemType Directory -Path $bundleDir | Out-Null
$packages | Copy-Item -Destination $bundleDir
$bundle = Join-Path $out "osb-bridge-$PackageVersion.msixbundle"
& $makeappx bundle /d $bundleDir /p $bundle /bv $PackageVersion /o
if ($LASTEXITCODE -ne 0) { throw "makeappx bundle failed" }
Remove-Item $bundleDir -Recurse -Force
Write-Host "built $bundle"

# .msixupload is a zip that contains the single .msixbundle.
$stage = Join-Path $out "upload"
New-Item -ItemType Directory -Path $stage | Out-Null
Copy-Item $bundle -Destination $stage
$zip = Join-Path $out "osb-bridge-$PackageVersion.zip"
Compress-Archive -Path (Join-Path $stage "*") -DestinationPath $zip -Force
$upload = Join-Path $out "osb-bridge-$PackageVersion.msixupload"
Move-Item $zip $upload -Force
Remove-Item $stage -Recurse -Force

Get-ChildItem $out -File | Where-Object { $_.Extension -in @(".msix", ".msixbundle", ".msixupload") } | ForEach-Object {
  $h = (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower()
  "$h  $($_.Name)"
} | Set-Content (Join-Path $out "SHA256SUMS-msix.txt")
Get-Content (Join-Path $out "SHA256SUMS-msix.txt")
