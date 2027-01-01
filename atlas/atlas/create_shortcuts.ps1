param(
    [string]$AtlasDir = ''
)

$ErrorActionPreference = 'Stop'

if (-not $AtlasDir) {
    if ($PSScriptRoot) {
        $AtlasDir = $PSScriptRoot
    } else {
        $AtlasDir = Split-Path -Parent $MyInvocation.MyCommand.Path
    }
}
$AtlasDir = [System.IO.Path]::GetFullPath($AtlasDir)
$launcher = Join-Path $AtlasDir 'atlas.bat'
$icon = Join-Path $AtlasDir 'assets\atlas.ico'

if (-not (Test-Path -LiteralPath $launcher)) {
    throw "ATLAS launcher not found: $launcher"
}
if (-not (Test-Path -LiteralPath $icon)) {
    throw "ATLAS icon not found: $icon"
}

$vbsPath = Join-Path $AtlasDir 'launch_atlas_ui.vbs'
$vbsLines = @(
    'Set fso = CreateObject("Scripting.FileSystemObject")',
    'baseDir = fso.GetParentFolderName(WScript.ScriptFullName)',
    'Set sh = CreateObject("WScript.Shell")',
    'sh.CurrentDirectory = baseDir',
    'sh.Run "cmd /c """ & baseDir & "\atlas.bat"" ui", 0, False'
)
Set-Content -LiteralPath $vbsPath -Value $vbsLines -Encoding ASCII

$shell = New-Object -ComObject WScript.Shell
$folders = @(
    [Environment]::GetFolderPath('Desktop'),
    [Environment]::GetFolderPath('Programs')
)
foreach ($folder in $folders) {
    if ($folder) {
        if (-not (Test-Path -LiteralPath $folder)) {
            New-Item -ItemType Directory -Path $folder -Force | Out-Null
        }
        $shortcut = $shell.CreateShortcut((Join-Path $folder 'ATLAS.lnk'))
        $shortcut.TargetPath = Join-Path $env:SystemRoot 'System32\wscript.exe'
        $shortcut.Arguments = '"' + $vbsPath + '"'
        $shortcut.WorkingDirectory = $AtlasDir
        $shortcut.IconLocation = $icon + ',0'
        $shortcut.Description = 'ATLAS - Offline Coding Agent'
        $shortcut.Save()
    }
}
