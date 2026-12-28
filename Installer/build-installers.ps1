param(
    [string]$Version = "1.0.0"
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
$env:DOTNET_CLI_TELEMETRY_OPTOUT = "1"

# Generate RTF license from root GPL-3.0 LICENSE file for WiX UI
$licenseText = Get-Content (Join-Path $repoRoot "LICENSE") -Raw
$escaped = $licenseText.Replace("\", "\\").Replace("{", "\{").Replace("}", "\}").Replace("`r`n", "\par`r`n").Replace("`n", "\par`n")
$rtf = "{\rtf1\ansi\deff0{\fonttbl{\f0 Segoe UI;}}\fs18 " + $escaped + "}"
[System.IO.File]::WriteAllText((Join-Path $PSScriptRoot "License.rtf"), $rtf, [System.Text.Encoding]::ASCII)

$targets = @(
    @{ Platform = "x64";   Rid = "win-x64";   WixArch = "x64";   Label = "x86_64" },
    @{ Platform = "ARM64"; Rid = "win-arm64"; WixArch = "arm64"; Label = "ARM64" }
)

foreach ($t in $targets) {
    $pubDir = Join-Path $repoRoot "artifacts\publish\$($t.Rid)"
    if (-not (Test-Path (Join-Path $pubDir "FrostSSH.exe"))) {
        throw "Publish output missing for $($t.Rid) at $pubDir. Run dotnet publish first."
    }

    $outMsi = Join-Path $repoRoot "artifacts\FrostSSH-v$Version-$($t.Rid).msi"
    Write-Host "Building MSI ($($t.Label)) -> $outMsi"
    Push-Location $repoRoot
    try {
        dotnet tool run wix build Installer\FrostSSH.wxs `
            -ext WixToolset.UI.wixext/5.0.2 `
            -arch $t.WixArch `
            -d "ProductVersion=$Version.0" `
            -d "ArchLabel=$($t.Label)" `
            -d "PublishDir=$pubDir" `
            -o $outMsi
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    }
    finally {
        Pop-Location
    }
}
