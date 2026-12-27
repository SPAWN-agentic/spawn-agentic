# WRAITH quickstart (Windows PowerShell 5.1+): Python check, RAM-based model choice,
# official GGUF download with SHA-256 verification, wraith.pth wiring, CAT Harness defaults.
#
# Usage: powershell -ExecutionPolicy Bypass -File scripts\quickstart.ps1 [-Model auto|0.5b|1.5b] [-DryRun] [-SkipDownload] [-DataDir DIR]
[CmdletBinding()]
param(
    [ValidateSet("auto", "0.5b", "1.5b")]
    [string]$Model = "auto",
    [switch]$DryRun,
    [switch]$SkipDownload,
    [string]$DataDir = ""
)

$ErrorActionPreference = "Stop"

# PowerShell 5.1: $PSScriptRoot is not available in param() defaults, so resolve paths here.
$ScriptDir = $PSScriptRoot
if (-not $ScriptDir) { $ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path }
$RepoRoot = Split-Path -Parent $ScriptDir

if (-not $DataDir) {
    if ($env:WRAITH_HOME) { $DataDir = $env:WRAITH_HOME } else { $DataDir = Join-Path $env:USERPROFILE ".wraith" }
}

$Models = @{
    "0.5b" = @{
        Url = "https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct-GGUF/resolve/main/qwen2.5-0.5b-instruct-q4_k_m.gguf"
        Sha = "74a4da8c9fdbcd15bd1f6d01d621410d31c6fc00986f5eb687824e7b93d7a9db"
        File = "qwen2.5-0.5b-instruct-q4_k_m.gguf"
        Profile = "general"
    }
    "1.5b" = @{
        Url = "https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF/resolve/main/qwen2.5-1.5b-instruct-q4_k_m.gguf"
        Sha = "6a1a2eb6d15622bf3c96857206351ba97e1af16c30d7a74ee38970e434e9407e"
        File = "qwen2.5-1.5b-instruct-q4_k_m.gguf"
        Profile = "qwen15b"
    }
}

$Python = $null
$PythonArgs = @()
foreach ($candidate in @(@("py", "-3"), @("python", ""), @("python3", ""))) {
    $exe = $candidate[0]
    if (-not (Get-Command $exe -ErrorAction SilentlyContinue)) { continue }
    $pre = @()
    if ($candidate[1]) { $pre = @($candidate[1]) }
    try {
        $check = & $exe @pre -c "import sys; print(sys.version_info[0] * 100 + sys.version_info[1])" 2>$null
        if ($LASTEXITCODE -eq 0 -and [int]$check -ge 311) {
            $Python = $exe
            $PythonArgs = $pre
            break
        }
    } catch { }
}
if (-not $Python) {
    Write-Error "quickstart: Python 3.11+ was not found. Install it from https://www.python.org/downloads/ and enable the py launcher."
    exit 1
}
Write-Host "python: $Python $($PythonArgs -join ' ')"

$RamGB = 0
try {
    $cs = Get-CimInstance -ClassName Win32_ComputerSystem
    $RamGB = [math]::Round($cs.TotalPhysicalMemory / 1GB)
} catch {
    try {
        Add-Type -AssemblyName Microsoft.VisualBasic
        $RamGB = [math]::Round((New-Object Microsoft.VisualBasic.Devices.ComputerInfo).TotalPhysicalMemory / 1GB)
    } catch { $RamGB = 0 }
}
Write-Host "ram: $RamGB GB"

if ($Model -eq "auto") {
    if ($RamGB -ge 16) { $Model = "1.5b" } else { $Model = "0.5b" }
}
$Pick = $Models[$Model]
$ModelDir = Join-Path (Join-Path $DataDir "ai") "models"
$Target = Join-Path $ModelDir $Pick.File
Write-Host "model: Qwen2.5-$($Model.Replace('b','B'))-Instruct Q4_K_M -> profile $($Pick.Profile)"
Write-Host "target: $Target"

if ($DryRun) {
    Write-Host "dry run: would download $($Pick.Url) (unless present), verify sha256 $($Pick.Sha),"
    Write-Host "dry run: wire wraith.pth for $RepoRoot, and write CAT Harness defaults in $(Join-Path $DataDir 'config.json')"
    exit 0
}

New-Item -ItemType Directory -Force -Path $ModelDir | Out-Null
if ($SkipDownload) {
    Write-Host "download skipped"
} elseif ((Test-Path $Target) -and ((Get-FileHash -Algorithm SHA256 -Path $Target).Hash.ToLower() -eq $Pick.Sha)) {
    Write-Host "model already present and verified"
} else {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $ProgressPreference = "SilentlyContinue"
    Invoke-WebRequest -Uri $Pick.Url -OutFile "$Target.part" -UseBasicParsing
    $PartSha = (Get-FileHash -Algorithm SHA256 -Path "$Target.part").Hash.ToLower()
    if ($PartSha -ne $Pick.Sha) {
        Remove-Item -Force -Path "$Target.part"
        Write-Error "quickstart: SHA-256 mismatch for the download of $($Pick.File) (expected $($Pick.Sha), got $PartSha). Nothing was moved into place."
        exit 1
    }
    Move-Item -Force -Path "$Target.part" -Destination $Target
}
$ModelOk = "0"
if (Test-Path $Target) {
    $Actual = (Get-FileHash -Algorithm SHA256 -Path $Target).Hash.ToLower()
    if ($Actual -ne $Pick.Sha) {
        Write-Error "quickstart: SHA-256 mismatch for $($Pick.File) (expected $($Pick.Sha), got $Actual). The model was not configured."
        exit 1
    }
    Write-Host "sha256 verified: $($Pick.Sha)"
    $ModelOk = "1"
} else {
    Write-Host "model file not present; profile hash left unset"
}

$Site = (& $Python @PythonArgs -c "import sysconfig; print(sysconfig.get_paths()['purelib'])").Trim()
if (-not (Test-Path $Site)) {
    $Site = (& $Python @PythonArgs -c "import site; print(site.getusersitepackages())").Trim()
    New-Item -ItemType Directory -Force -Path $Site | Out-Null
}
try {
    Set-Content -Path (Join-Path $Site "wraith.pth") -Value $RepoRoot -Encoding ASCII
    Write-Host "wired: $(Join-Path $Site 'wraith.pth')"
} catch {
    $UserSite = (& $Python @PythonArgs -c "import site; print(site.getusersitepackages())").Trim()
    New-Item -ItemType Directory -Force -Path $UserSite | Out-Null
    Set-Content -Path (Join-Path $UserSite "wraith.pth") -Value $RepoRoot -Encoding ASCII
    Write-Host "wired: $(Join-Path $UserSite 'wraith.pth')"
}

$env:WRAITH_HOME = $DataDir
Push-Location $RepoRoot
try { & $Python @PythonArgs -m wraith init | Out-Null } finally { Pop-Location }

$env:WRAITH_QS_PROFILE = $Pick.Profile
$env:WRAITH_QS_FILE = "models/" + $Pick.File
$env:WRAITH_QS_SHA = $Pick.Sha
$env:WRAITH_QS_OK = $ModelOk
$ConfigScript = @'
import json, os
from pathlib import Path

home = Path(os.environ["WRAITH_HOME"])
path = home / "config.json"
data = json.loads(path.read_text(encoding="utf-8"))
ai = data.setdefault("ai", {})
ai["idle_seconds"] = 90
ai["router"] = True
ai["doctrine"] = "lite"
profile = os.environ["WRAITH_QS_PROFILE"]
models = ai.setdefault("models", {
    "general": {"path": "general.gguf", "sha256": ""},
    "qwen15b": {"path": "qwen2.5-1.5b-instruct-q4_k_m.gguf", "sha256": ""},
})
entry = models.setdefault(profile, {})
entry["path"] = os.environ["WRAITH_QS_FILE"]
if os.environ["WRAITH_QS_OK"] == "1":
    entry["sha256"] = os.environ["WRAITH_QS_SHA"]
ai["active_model"] = profile
path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
print("config: CAT Harness defaults written (idle_seconds 90, router true, doctrine lite, active_model " + profile + ")")
'@
$TempPy = Join-Path ([IO.Path]::GetTempPath()) ("wraith-quickstart-" + [guid]::NewGuid().ToString("N") + ".py")
Set-Content -Path $TempPy -Value $ConfigScript -Encoding UTF8
try { & $Python @PythonArgs $TempPy } finally { Remove-Item -Force -ErrorAction SilentlyContinue $TempPy }

Write-Host "launch: cd `"$RepoRoot`"; py -m wraith app"
Write-Host "   or: cd `"$RepoRoot`"; py -m wraith console"
