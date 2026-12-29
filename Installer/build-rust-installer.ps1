param(
    [string]$Version = "1.0.0",
    [ValidateSet("x64", "arm64", "all")]
    [string]$Arch = "x64",
    [switch]$SkipCargoBuild
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
$env:DOTNET_CLI_TELEMETRY_OPTOUT = "1"

function Find-VsDevBatch {
    param([string]$TargetArch)
    $batName = if ($TargetArch -eq "arm64") { "vcvarsamd64_arm64.bat" } else { "vcvars64.bat" }

    $vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
    if (Test-Path $vswhere) {
        $installPath = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2>$null
        if ($installPath) {
            $candidate = Join-Path $installPath "VC\Auxiliary\Build\$batName"
            if (Test-Path $candidate) { return $candidate }
        }
    }

    $roots = @(
        $env:ProgramW6432,
        "C:\Program Files",
        $env:ProgramFiles,
        "${env:ProgramFiles(x86)}"
    ) | Where-Object { $_ } | Select-Object -Unique

    foreach ($base in $roots) {
        $vsRoot = Join-Path $base "Microsoft Visual Studio"
        if (-not (Test-Path $vsRoot)) { continue }
        foreach ($verDir in (Get-ChildItem $vsRoot -Directory -ErrorAction SilentlyContinue | Sort-Object Name -Descending)) {
            foreach ($editionDir in (Get-ChildItem $verDir.FullName -Directory -ErrorAction SilentlyContinue)) {
                $candidate = Join-Path $editionDir.FullName "VC\Auxiliary\Build\$batName"
                if (Test-Path $candidate) { return $candidate }
            }
        }
    }

    return $null
}

# 1. Generate RTF license from root GPL-3.0 LICENSE file for WiX UI
$licenseText = Get-Content (Join-Path $repoRoot "LICENSE") -Raw
$escaped = $licenseText.Replace("\", "\\").Replace("{", "\{").Replace("}", "\}").Replace("`r`n", "\par`r`n").Replace("`n", "\par`n")
$rtf = "{\rtf1\ansi\deff0{\fonttbl{\f0 Segoe UI;}}\fs18 " + $escaped + "}"
[System.IO.File]::WriteAllText((Join-Path $PSScriptRoot "License.rtf"), $rtf, [System.Text.Encoding]::ASCII)

$allTargets = @(
    @{ Arch = "x64";   RustTarget = "x86_64-pc-windows-msvc";  Rid = "win-x64";   WixArch = "x64";   Label = "x86_64" },
    @{ Arch = "arm64"; RustTarget = "aarch64-pc-windows-msvc"; Rid = "win-arm64"; WixArch = "arm64"; Label = "ARM64" }
)

$selectedTargets = if ($Arch -eq "all") { $allTargets } else { $allTargets | Where-Object { $_.Arch -eq $Arch } }
$artifactsDir = Join-Path $repoRoot "artifacts"
New-Item -ItemType Directory -Force -Path $artifactsDir | Out-Null

$hostArch = if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { "arm64" } else { "x64" }

foreach ($t in $selectedTargets) {
    $isNativeHost = ($t.Arch -eq $hostArch)
    $exePath = if ($isNativeHost) {
        Join-Path $repoRoot "rust\target\release\frostssh.exe"
    } else {
        Join-Path $repoRoot "rust\target\$($t.RustTarget)\release\frostssh.exe"
    }

    if (-not $SkipCargoBuild) {
        Write-Host "Building Rust release binary ($($t.Label) / $($t.RustTarget))..."
        $vcvars = Find-VsDevBatch -TargetArch $t.Arch
        $targetArg = if ($isNativeHost) { "" } else { " --target $($t.RustTarget)" }
        $cargoCmd = "cargo build --release --manifest-path rust\Cargo.toml$targetArg --bin frostssh"

        Push-Location $repoRoot
        try {
            if ($vcvars) {
                Write-Host "Using MSVC environment: $vcvars"
                $tempBat = Join-Path $env:TEMP "frostssh-cargo-build.cmd"
                @(
                    "@echo off"
                    "call `"$vcvars`" >nul || exit /b 1"
                    $cargoCmd
                ) | Set-Content -Path $tempBat -Encoding ASCII
                try {
                    & cmd.exe /c $tempBat
                }
                finally {
                    Remove-Item $tempBat -ErrorAction SilentlyContinue
                }
            } else {
                & cmd.exe /c $cargoCmd
            }
            if ($LASTEXITCODE -ne 0) {
                throw "Cargo release build failed for $($t.RustTarget) with exit code $LASTEXITCODE."
            }
        }
        finally {
            Pop-Location
        }
    }

    if (-not (Test-Path $exePath)) {
        throw "Expected release executable not found at $exePath"
    }

    $outMsi = Join-Path $artifactsDir "FrostSSH-Rust-v$Version-$($t.Rid).msi"
    Write-Host "Building WiX MSI ($($t.Label)) -> $outMsi"

    Push-Location $repoRoot
    try {
        dotnet tool run wix build Installer\FrostSSH-Rust.wxs `
            -ext WixToolset.UI.wixext/5.0.2 `
            -arch $t.WixArch `
            -d "ProductVersion=$Version.0" `
            -d "ArchLabel=$($t.Label)" `
            -d "ExePath=$exePath" `
            -o $outMsi
        if ($LASTEXITCODE -ne 0) {
            throw "WiX build failed with exit code $LASTEXITCODE."
        }
    }
    finally {
        Pop-Location
    }

    $sizeMb = [Math]::Round((Get-Item $outMsi).Length / 1MB, 2)
    Write-Host "Created installer: $outMsi ($sizeMb MB)"

    # Also produce a portable ZIP archive matching the WinUI release layout
    $stageDir = Join-Path $artifactsDir "publish\rust-$($t.Rid)"
    if (Test-Path $stageDir) { Remove-Item $stageDir -Recurse -Force }
    New-Item -ItemType Directory -Force -Path $stageDir | Out-Null
    Copy-Item $exePath (Join-Path $stageDir "FrostSSH.exe")
    Copy-Item (Join-Path $repoRoot "LICENSE") (Join-Path $stageDir "LICENSE.txt")

    $outZip = Join-Path $artifactsDir "FrostSSH-Rust-v$Version-$($t.Rid).zip"
    if (Test-Path $outZip) { Remove-Item $outZip -Force }
    Compress-Archive -Path (Join-Path $stageDir "*") -DestinationPath $outZip -CompressionLevel Optimal
    $zipMb = [Math]::Round((Get-Item $outZip).Length / 1MB, 2)
    Write-Host "Created portable archive: $outZip ($zipMb MB)"
}
