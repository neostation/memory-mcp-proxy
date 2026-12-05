param(
    [switch]$InstallUv,
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$ForwardArgs
)

$ErrorActionPreference = 'Stop'
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$InstallPy = Join-Path $ScriptDir 'install.py'
if (-not (Test-Path -LiteralPath $InstallPy -PathType Leaf)) {
    $InstallPy = Join-Path $ScriptDir 'memory_install.py'
}
if (-not (Test-Path -LiteralPath $InstallPy -PathType Leaf)) {
    Write-Error "[錯誤] 找不到同目錄下的 install.py 或 memory_install.py" -ErrorAction Continue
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

Write-Error "[提示] 系統缺少 uv 與 Python 3.11+（預設不自動下載）。官方安裝指令：irm https://astral.sh/uv/install.ps1 | iex" -ErrorAction Continue
$consent = $InstallUv.IsPresent
if (-not $consent -and [Environment]::UserInteractive -and -not [Console]::IsInputRedirected) {
    $ans = Read-Host "是否同意立即執行官方安裝程式安裝 uv？[y/N]"
    if ($ans -match '^[Yy]') {
        $consent = $true
    }
}
if ($consent) {
    Invoke-RestMethod https://astral.sh/uv/install.ps1 | Invoke-Expression
    $UvBin = Find-UvBinary
} else {
    Write-Error "[中止] 未偵測到 uv 或 Python 3.11+，預設不自動下載。" -ErrorAction Continue
    exit 2
}

if (-not $UvBin) {
    Write-Error "[錯誤] 仍無法找到 uv.exe。" -ErrorAction Continue
    exit 2
}

& $UvBin run --no-project $InstallPy @ForwardArgs
exit $LASTEXITCODE
