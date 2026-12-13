param(
    [switch]$InstallUv,
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$ForwardArgs
)

$ErrorActionPreference = 'Stop'

# 顯示語言：--lang 參數 > MEMORY_INSTALLER_LANG > Windows 使用者語言清單第一項（無法取得時用介面語言）；zh 開頭為中文，其餘英文
$UiLang = $env:MEMORY_INSTALLER_LANG
if (-not $UiLang) { try { $UiLang = (Get-WinUserLanguageList)[0].LanguageTag } catch { $UiLang = (Get-UICulture).Name } }
for ($i = 0; $i -lt $ForwardArgs.Count; $i++) {
    if ($ForwardArgs[$i] -like '--lang=*') { $UiLang = $ForwardArgs[$i].Substring(7) }
    elseif ($ForwardArgs[$i] -eq '--lang' -and $i + 1 -lt $ForwardArgs.Count) { $UiLang = $ForwardArgs[$i + 1] }
}
$UiZh = ($UiLang -like 'zh*')
function Msg($Zh, $En) { if ($UiZh) { return $Zh } else { return $En } }
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$InstallPy = Join-Path $ScriptDir 'install.py'
if (-not (Test-Path -LiteralPath $InstallPy -PathType Leaf)) {
    $InstallPy = Join-Path $ScriptDir 'memory_install.py'
}
if (-not (Test-Path -LiteralPath $InstallPy -PathType Leaf)) {
    Write-Error (Msg "[錯誤] 找不到同目錄下的 install.py 或 memory_install.py" "[error] install.py or memory_install.py not found in this directory") -ErrorAction Continue
    exit 2
}

function Find-UvBinary {
    $cmd = Get-Command uv -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $candidates = @(
        (Join-Path $env:USERPROFILE '.local\bin\uv.exe'),
        (Join-Path $env:USERPROFILE '.cargo\bin\uv.exe')
    )
    foreach ($cand in $candidates) {
        if (Test-Path -LiteralPath $cand -PathType Leaf) {
            return $cand
        }
    }
    return $null
}

function Find-Python311 {
    foreach ($cand in @('py', 'python', 'python3')) {
        $cmd = Get-Command $cand -ErrorAction SilentlyContinue
        if (-not $cmd) { continue }
        try {
            if ($cand -eq 'py') {
                & $cmd.Source -3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)" *> $null
                if ($LASTEXITCODE -eq 0) { return @($cmd.Source, '-3') }
            } else {
                & $cmd.Source -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)" *> $null
                if ($LASTEXITCODE -eq 0) { return @($cmd.Source) }
            }
        } catch {
            continue
        }
    }
    return $null
}

$UvBin = Find-UvBinary
if ($UvBin) {
    & $UvBin run --no-project $InstallPy @ForwardArgs
    exit $LASTEXITCODE
}

$PyCmd = Find-Python311
if ($PyCmd) {
    if ($PyCmd.Count -gt 1) {
        & $PyCmd[0] $PyCmd[1] $InstallPy @ForwardArgs
    } else {
        & $PyCmd[0] $InstallPy @ForwardArgs
    }
    exit $LASTEXITCODE
}

Write-Error (Msg "[提示] 系統缺少 uv 與 Python 3.11+（預設不自動下載）。官方安裝指令：irm https://astral.sh/uv/install.ps1 | iex" "[notice] Neither uv nor Python 3.11+ was found (nothing is downloaded by default). Official install command: irm https://astral.sh/uv/install.ps1 | iex") -ErrorAction Continue
$consent = $InstallUv.IsPresent
if (-not $consent -and [Environment]::UserInteractive -and -not [Console]::IsInputRedirected) {
    $ans = Read-Host (Msg "是否同意立即執行官方安裝程式安裝 uv？[y/N]" "Run the official installer to install uv now? [y/N]")
    if ($ans -match '^[Yy]') {
        $consent = $true
    }
}
if ($consent) {
    Invoke-RestMethod https://astral.sh/uv/install.ps1 | Invoke-Expression
    $UvBin = Find-UvBinary
} else {
    Write-Error (Msg "[中止] 未偵測到 uv 或 Python 3.11+，預設不自動下載。" "[aborted] uv or Python 3.11+ not found; nothing is downloaded by default.") -ErrorAction Continue
    exit 2
}

if (-not $UvBin) {
    Write-Error (Msg "[錯誤] 仍無法找到 uv.exe。" "[error] uv.exe still not found.") -ErrorAction Continue
    exit 2
}

& $UvBin run --no-project $InstallPy @ForwardArgs
exit $LASTEXITCODE
