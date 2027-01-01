# Download the Qwen2.5 GGUF models SPAWN apps need, verify SHA-256, and place
# each file where that app's loader looks. No telemetry and no other network calls.
#
# Usage: powershell -ExecutionPolicy Bypass -File tools\get-models.ps1 [--app atlas|wraith|all] [--with-1.5b]
[CmdletBinding()]
param(
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$Remaining
)

$ErrorActionPreference = "Stop"

$ScriptDir = $PSScriptRoot
if (-not $ScriptDir) { $ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path }
$RepoRoot = Split-Path -Parent $ScriptDir

$App = "all"
$With15b = $false

function Show-Usage {
    Write-Host "Usage: tools\get-models.ps1 [--app atlas|wraith|all] [--with-1.5b]"
    Write-Host ""
    Write-Host "With no arguments, install the baseline model for every app."
    Write-Host "  --app atlas|wraith|all   Install models for one app, or all apps (default)."
    Write-Host "  --with-1.5b              Also install the optional Qwen2.5-1.5B-Instruct Q4_K_M upgrade."
}

if ($Remaining) {
    for ($i = 0; $i -lt $Remaining.Count; $i++) {
        $arg = $Remaining[$i]
        switch -Exact ($arg) {
            "--app" {
                if ($i + 1 -ge $Remaining.Count) {
                    Write-Host "get-models: --app needs atlas, wraith, or all"
                    exit 2
                }
                $i++
                $App = $Remaining[$i]
            }
            "--with-1.5b" { $With15b = $true }
            "-h" { Show-Usage; exit 0 }
            "--help" { Show-Usage; exit 0 }
            default {
                if ($arg.StartsWith("--app=")) {
                    $App = $arg.Substring(6)
                } else {
                    Write-Host "get-models: unknown option $arg"
                    Show-Usage
                    exit 2
                }
            }
        }
    }
}

if (@("atlas", "wraith", "all") -notcontains $App) {
    Write-Host "get-models: --app must be atlas, wraith, or all"
    exit 2
}

$ReleaseBase = "https://github.com/SPAWN-agentic/spawn-agentic/releases/download/models-v1"
$Models = @{
    "coder" = @{
        File = "qwen2.5-coder-0.5b-instruct-q4_0.gguf"
        Sha  = "9739055e046d62a937e5b7879012209ef40ebea8a1569a96028de491f3f091d5"
        Hf   = "https://huggingface.co/Qwen/Qwen2.5-Coder-0.5B-Instruct-GGUF/resolve/main/qwen2.5-coder-0.5b-instruct-q4_0.gguf"
    }
    "wraith05" = @{
        File = "qwen2.5-0.5b-instruct-q4_k_m.gguf"
        Sha  = "74a4da8c9fdbcd15bd1f6d01d621410d31c6fc00986f5eb687824e7b93d7a9db"
        Hf   = "https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct-GGUF/resolve/main/qwen2.5-0.5b-instruct-q4_k_m.gguf"
    }
    "upgrade15" = @{
        File = "qwen2.5-1.5b-instruct-q4_k_m.gguf"
        Sha  = "6a1a2eb6d15622bf3c96857206351ba97e1af16c30d7a74ee38970e434e9407e"
        Hf   = "https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF/resolve/main/qwen2.5-1.5b-instruct-q4_k_m.gguf"
    }
}

function Get-Sha256([string]$Path) {
    return (Get-FileHash -Algorithm SHA256 -Path $Path).Hash.ToLowerInvariant()
}

function Test-FileOk([string]$Path, [string]$Expected) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $false }
    return ((Get-Sha256 $Path) -eq $Expected)
}

function Get-RemoteFile([string]$Url, [string]$Dest) {
    $curl = Get-Command curl.exe -ErrorAction SilentlyContinue
    if ($curl) {
        & curl.exe -L --fail --retry 3 --retry-delay 2 --silent --show-error -o $Dest $Url
        if ($LASTEXITCODE -ne 0) { throw "download failed: $Url" }
        return
    }
    Invoke-WebRequest -Uri $Url -OutFile $Dest -UseBasicParsing
}

function Get-VerifiedFile([string]$FileName, [string]$Expected, [string]$HfUrl, [string]$Dest) {
    $part = "$Dest.part"
    $releaseUrl = "$ReleaseBase/$FileName"
    if (Test-Path -LiteralPath $part) { Remove-Item -LiteralPath $part -Force }

    Write-Host "downloading $FileName"
    try {
        Get-RemoteFile $releaseUrl $part
        Write-Host "source: GitHub Release models-v1"
    } catch {
        Write-Host "GitHub Release download failed; trying Hugging Face"
        if (Test-Path -LiteralPath $part) { Remove-Item -LiteralPath $part -Force }
        try {
            Get-RemoteFile $HfUrl $part
            Write-Host "source: Hugging Face"
        } catch {
            if (Test-Path -LiteralPath $part) { Remove-Item -LiteralPath $part -Force }
            throw "get-models: could not download $FileName from the Release or Hugging Face"
        }
    }

    $actual = Get-Sha256 $part
    if ($actual -ne $Expected) {
        Remove-Item -LiteralPath $part -Force
        throw "get-models: SHA-256 mismatch for $FileName (expected $Expected, got $actual). The file was deleted."
    }
    if (Test-Path -LiteralPath $Dest) { Remove-Item -LiteralPath $Dest -Force }
    Move-Item -LiteralPath $part -Destination $Dest
}

# AtlasLayout resolves models under the inner atlas/atlas root.
$AtlasDir = Join-Path $RepoRoot "atlas\atlas\brain\models"

# WRAITH Python: honor WRAITH_HOME, then the user profile .wraith folder.
if ($env:WRAITH_HOME) {
    $WraithPyHome = $env:WRAITH_HOME
} elseif ($env:USERPROFILE) {
    $WraithPyHome = Join-Path $env:USERPROFILE ".wraith"
} else {
    $WraithPyHome = Join-Path $HOME ".wraith"
}
$WraithPyDir = Join-Path $WraithPyHome "ai\models"

# WRAITH Rust default_models_dir: USERPROFILE\.wraith\ai\models, else HOME.
if ($env:USERPROFILE) {
    $WraithRsDir = Join-Path $env:USERPROFILE ".wraith\ai\models"
} elseif ($env:HOME) {
    $WraithRsDir = Join-Path $env:HOME ".wraith\ai\models"
} else {
    $WraithRsDir = Join-Path ".wraith" "ai\models"
}

$NeedAtlas = ($App -eq "atlas" -or $App -eq "all")
$NeedWraith = ($App -eq "wraith" -or $App -eq "all")

$WorkDir = Join-Path ([System.IO.Path]::GetTempPath()) ("spawn-get-models-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $WorkDir | Out-Null
$Summary = New-Object System.Collections.Generic.List[string]

function Install-One([hashtable]$Model, [string[]]$DestDirs) {
    $fileName = $Model.File
    $expected = $Model.Sha
    $cached = Join-Path $WorkDir $fileName
    $needFetch = $false

    foreach ($dir in $DestDirs) {
        $dest = Join-Path $dir $fileName
        if (Test-FileOk $dest $expected) {
            $Summary.Add("skipped  $dest (already present and verified)")
        } else {
            if (Test-Path -LiteralPath $dest) {
                Write-Host "replacing $dest (SHA-256 did not match)"
                Remove-Item -LiteralPath $dest -Force
            }
            $needFetch = $true
        }
    }

    if (-not $needFetch) { return }

    if (-not (Test-FileOk $cached $expected)) {
        Get-VerifiedFile $fileName $expected $Model.Hf $cached
    }

    foreach ($dir in $DestDirs) {
        if (-not (Test-Path -LiteralPath $dir)) {
            New-Item -ItemType Directory -Path $dir | Out-Null
        }
        $dest = Join-Path $dir $fileName
        if (Test-FileOk $dest $expected) { continue }
        Copy-Item -LiteralPath $cached -Destination $dest -Force
        if (-not (Test-FileOk $dest $expected)) {
            Remove-Item -LiteralPath $dest -Force
            throw "get-models: SHA-256 mismatch after placing $dest. The file was deleted."
        }
        $Summary.Add("installed $dest")
    }
}

try {
    Write-Host "SPAWN model setup"
    Write-Host "app: $App"
    if ($With15b) {
        Write-Host "upgrade: Qwen2.5-1.5B-Instruct Q4_K_M"
    } else {
        Write-Host "upgrade: none (pass --with-1.5b to add the 1.5B model)"
    }

    if ($NeedAtlas) {
        Write-Host "ATLAS models dir: $AtlasDir"
        New-Item -ItemType Directory -Path $AtlasDir -Force | Out-Null
        Install-One $Models.coder @($AtlasDir)
        if ($With15b) { Install-One $Models.upgrade15 @($AtlasDir) }
    }

    if ($NeedWraith) {
        Write-Host "WRAITH Python models dir: $WraithPyDir"
        Write-Host "WRAITH Rust models dir: $WraithRsDir"
        New-Item -ItemType Directory -Path $WraithPyDir -Force | Out-Null
        New-Item -ItemType Directory -Path $WraithRsDir -Force | Out-Null
        $same = ([System.IO.Path]::GetFullPath($WraithPyDir) -eq [System.IO.Path]::GetFullPath($WraithRsDir))
        if ($same) {
            Install-One $Models.wraith05 @($WraithPyDir)
            if ($With15b) { Install-One $Models.upgrade15 @($WraithPyDir) }
        } else {
            Install-One $Models.wraith05 @($WraithPyDir, $WraithRsDir)
            if ($With15b) { Install-One $Models.upgrade15 @($WraithPyDir, $WraithRsDir) }
        }
    }

    Write-Host ""
    Write-Host "Summary"
    foreach ($line in $Summary) { Write-Host $line }
    Write-Host "SHA-256 values were checked against the pinned hashes for Models v1."
    Write-Host "Qwen2.5 models are from the Qwen team and licensed under Apache 2.0."
} finally {
    if (Test-Path -LiteralPath $WorkDir) {
        Remove-Item -LiteralPath $WorkDir -Recurse -Force
    }
}
