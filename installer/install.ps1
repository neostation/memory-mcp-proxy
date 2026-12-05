param(
    [switch]$InstallUv,
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$ForwardArgs
)

$ErrorActionPreference = 'Stop'
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$InstallPy = Join-Path $ScriptDir 'install.py'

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

$UvBin = Find-UvBinary
if (-not $UvBin) {
    Write-Error "[提示] 系統缺少 uv（memory_mcp_proxy 與安裝引導需要 uv）。官方安裝指令：irm https://astral.sh/uv/install.ps1 | iex" -ErrorAction Continue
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
        Write-Error "[中止] 未偵測到 uv，預設不自動下載。" -ErrorAction Continue
        exit 2
    }
}

if (-not $UvBin) {
    Write-Error "[錯誤] 仍無法找到 uv.exe。" -ErrorAction Continue
    exit 2
}

& $UvBin run --no-project $InstallPy @ForwardArgs
exit $LASTEXITCODE
