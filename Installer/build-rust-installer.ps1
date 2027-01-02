param(
    [string]$Version = "1.0.10",
    [ValidateSet("x64", "arm64", "all")]
    [string]$Arch = "x64",
    [switch]$SkipCargoBuild
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
$env:DOTNET_CLI_TELEMETRY_OPTOUT = "1"

function Find-VsInstallRoot {
    $vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
    if (Test-Path $vswhere) {
        $installPath = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.ARM64 -property installationPath 2>$null
        if (-not $installPath -or -not (Test-Path $installPath)) {
            $installPath = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2>$null
        }
        if ($installPath -and (Test-Path $installPath)) { return $installPath }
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
                if ((Test-Path (Join-Path $editionDir.FullName "VC\Auxiliary\Build\vcvars64.bat")) -or
                    (Test-Path (Join-Path $editionDir.FullName "VC\Auxiliary\Build\vcvarsarm64.bat"))) {
                    return $editionDir.FullName
                }
            }
        }
    }

    return $null
}

function Find-Arm64CrossLinkerSetup {
    param([string]$VsRoot)

    $msvcRoot = Join-Path $VsRoot "VC\Tools\MSVC"
    if (-not (Test-Path $msvcRoot)) { return $null }

    $msvcVer = Get-ChildItem $msvcRoot -Directory -ErrorAction SilentlyContinue |
        Sort-Object Name -Descending |
        Where-Object {
            (Test-Path (Join-Path $_.FullName "bin\Hostx64\x64\link.exe")) -and
            (Test-Path (Join-Path $_.FullName "lib\arm64\msvcrt.lib"))
        } |
        Select-Object -First 1

    if (-not $msvcVer) { return $null }

    $sdkRoot = "${env:ProgramFiles(x86)}\Windows Kits\10\Lib"
    if (-not (Test-Path $sdkRoot)) { return $null }

    $sdkVer = Get-ChildItem $sdkRoot -Directory -ErrorAction SilentlyContinue |
        Sort-Object Name -Descending |
        Where-Object {
            (Test-Path (Join-Path $_.FullName "um\arm64")) -and
            (Test-Path (Join-Path $_.FullName "ucrt\arm64"))
        } |
        Select-Object -First 1

    if (-not $sdkVer) { return $null }

    return @{
        LinkExe  = Join-Path $msvcVer.FullName "bin\Hostx64\x64\link.exe"
        MsvcLib  = Join-Path $msvcVer.FullName "lib\arm64"
        SdkUm    = Join-Path $sdkVer.FullName "um\arm64"
        SdkUcrt  = Join-Path $sdkVer.FullName "ucrt\arm64"
    }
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
$vsRoot = Find-VsInstallRoot

foreach ($t in $selectedTargets) {
    $isNativeHost = ($t.Arch -eq $hostArch)
    $exePath = if ($isNativeHost) {
        Join-Path $repoRoot "rust\target\release\frostssh.exe"
    } else {
        Join-Path $repoRoot "rust\target\$($t.RustTarget)\release\frostssh.exe"
    }

    if (-not $SkipCargoBuild) {
        Write-Host "Building Rust release binary ($($t.Label) / $($t.RustTarget))..."
        $vcvars64 = if ($vsRoot) { Join-Path $vsRoot "VC\Auxiliary\Build\vcvars64.bat" } else { $null }
        $vcvarsArm64Native = if ($vsRoot) { Join-Path $vsRoot "VC\Auxiliary\Build\vcvarsarm64.bat" } else { $null }
        $vcvarsArm64 = if ($vsRoot) { Join-Path $vsRoot "VC\Auxiliary\Build\vcvarsamd64_arm64.bat" } else { $null }
        $targetArg = if ($isNativeHost) { "" } else { " --target $($t.RustTarget)" }
        $cargoCmd = "cargo build --release --manifest-path rust\Cargo.toml$targetArg --bin frostssh"

        $tempLinkerBat = $null
        $envLines = @()
        $vcvarsToUse = if ($isNativeHost -and $hostArch -eq "arm64" -and $vcvarsArm64Native -and (Test-Path $vcvarsArm64Native)) {
            $vcvarsArm64Native
        } else {
            $vcvars64
        }

        if ($t.Arch -eq "arm64" -and -not $isNativeHost) {
            $arm64Check = if ($vsRoot) { Find-Arm64CrossLinkerSetup -VsRoot $vsRoot } else { $null }
            if (-not $arm64Check) {
                throw "MSVC ARM64 CRT libraries (lib\arm64\msvcrt.lib) were not found. Open Visual Studio Installer -> Modify -> Individual components -> install 'MSVC C++ ARM64/ARM64EC build tools (Latest)', then re-run."
            }
            $clangDirs = @(@(
                (Join-Path $vsRoot "VC\Tools\Llvm\x64\bin"),
                (Join-Path $vsRoot "VC\Tools\Llvm\bin"),
                "C:\Program Files\LLVM\bin"
            ) | Where-Object { $_ -and (Test-Path (Join-Path $_ "clang.exe")) })
            if ($clangDirs.Count -gt 0) {
                $envLines += "set `"PATH=$($clangDirs[0]);%PATH%`""
                Write-Host "Added Clang to PATH for ARM64 crypto assembly: $($clangDirs[0])"
            } elseif (-not (Get-Command clang -ErrorAction SilentlyContinue)) {
                throw "Clang (clang.exe) is required to cross-compile ring's ARM64 crypto assembly. Install 'C++ Clang Compiler for Windows' in Visual Studio Installer or run 'winget install LLVM.LLVM', then re-run."
            }
            if ($vcvarsArm64 -and (Test-Path $vcvarsArm64) -and (Test-Path (Join-Path $vsRoot "VC\Tools\MSVC\*\bin\Hostx64\arm64\link.exe"))) {
                $vcvarsToUse = $vcvarsArm64
            } else {
                $tempLinkerBat = Join-Path $env:TEMP "frostssh-arm64-link.cmd"
                @(
                    "@echo off"
                    "`"$($arm64Check.LinkExe)`" /LIBPATH:`"$($arm64Check.MsvcLib)`" /LIBPATH:`"$($arm64Check.SdkUm)`" /LIBPATH:`"$($arm64Check.SdkUcrt)`" %*"
                ) | Set-Content -Path $tempLinkerBat -Encoding ASCII
                $envLines += "set `"CARGO_TARGET_AARCH64_PC_WINDOWS_MSVC_LINKER=$tempLinkerBat`""
                Write-Host "Configured ARM64 cross-linker wrapper using $($arm64Check.MsvcLib)"
            }
        }

        Push-Location $repoRoot
        try {
            if ($vcvarsToUse -and (Test-Path $vcvarsToUse)) {
                Write-Host "Using MSVC environment: $vcvarsToUse"
                $tempBat = Join-Path $env:TEMP "frostssh-cargo-build.cmd"
                $lines = @(
                    "@echo off"
                    "call `"$vcvarsToUse`" >nul || exit /b 1"
                ) + $envLines + @($cargoCmd)
                $lines | Set-Content -Path $tempBat -Encoding ASCII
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
            if ($tempLinkerBat) { Remove-Item $tempLinkerBat -ErrorAction SilentlyContinue }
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
