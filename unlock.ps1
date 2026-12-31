# unlock.ps1 — разблокировка колонки в один клик на Windows: прошивка + стенд + ARP-MITM (Npcap) + ожидание root.
#
#   .\unlock.ps1 --dry-run          # план без изменений в сети (админ не нужен)
#   .\unlock.ps1                    # полный цикл: сам попросит UAC (raw-кадры и firewall — только админ)
#   .\unlock.ps1 -p yandexmini      # прошивка для конкретной платформы
#   .\unlock.ps1 --no-mitm          # без ARP-MITM: «DNS на роутере руками» (как в README)
#   .\unlock.ps1 --interface "Wi-Fi" --ip 192.168.1.50
#
# Всё делает scripts\unlock.py; отсюда — права, python и Npcap (https://npcap.com/,
# при установке оставить галочку «WinPcap API-compatible Mode»).
# У скрипта нет param(): всё, что передали, уходит python как есть (иначе PowerShell перехватит -p/-v).

$ErrorActionPreference = "Continue"
$Base = Split-Path -Parent $PSCommandPath
Set-Location $Base

# --- настройки стенда (как --preserve-env в unlock.sh): через UAC окружение не переходит, тащим с собой ---
$Keep = @("LOCAL_IP", "BIND_IP", "COLUMN_IPS", "SYNC_LOCAL", "SYNC_PROXY", "UNBOUND_PRIVACY",
          "SYNC_RETRIES", "SYNC_RETRY_DELAY", "MIRROR_URL", "CATALOG_URL", "CATALOG_EXTRA_URL")
$envArg = @($args | Where-Object { $_ -like "--env=*" }) | Select-Object -First 1
if ($envArg) {
    # повышенный экземпляр: раскладываем то, что собрал первый
    $args = @($args | Where-Object { $_ -notlike "--env=*" })
    foreach ($pair in ($envArg.Substring(6) -split "\|")) {
        if ($pair) { $k, $v = $pair -split "=", 2; Set-Item "Env:$k" $v }
    }
} else {
    $pairs = @()
    foreach ($k in $Keep) {
        $v = [Environment]::GetEnvironmentVariable($k)
        if ($v) { $pairs += "$k=$v" }
    }
    if ($pairs.Count -gt 0) { $envArg = "--env=" + ($pairs -join "|") }
}

# --- права администратора (dry-run работает и без них) ---
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin -and -not ($args -contains "--dry-run")) {
    Write-Host "[*] нужны права администратора (raw-кадры через Npcap, правила firewall) — перезапускаю с UAC…"
    $quoted = @($args | ForEach-Object { "`"$_`"" })
    if ($envArg) { $quoted += "`"$envArg`"" }
    # -NoExit: окно с выводом unlock остаётся открытым, пока его не закроешь
    Start-Process powershell -Verb RunAs -WorkingDirectory $Base `
        -ArgumentList (@("-NoProfile", "-ExecutionPolicy", "Bypass", "-NoExit", "-File", "`"$PSCommandPath`"") + $quoted)
    exit
}

# --- Npcap (нужен только настоящему прогону с MITM) ---
$npcap = (Test-Path "$env:SystemRoot\System32\Npcap\wpcap.dll") -or (Test-Path "$env:SystemRoot\System32\wpcap.dll")
if (-not $npcap -and -not ($args -contains "--dry-run") -and -not ($args -contains "--no-mitm")) {
    Write-Host "[!] Npcap не найден: MITM на Windows шлёт raw-кадры через него."
    Write-Host "    Поставь с https://npcap.com/ (галочка «WinPcap API-compatible Mode» должна остаться включённой)"
    Write-Host "    или запусти .\unlock.ps1 --no-mitm — без MITM, DNS на роутере руками."
    exit 1
}

# --- python: как start.ps1 ---
$py = (Get-Command python -ErrorAction SilentlyContinue).Source
if (-not $py) { $py = (Get-Command py -ErrorAction SilentlyContinue).Source }
if (-not $py) {
    $cand = @()
    $cand += Get-ChildItem "C:\Python*\python.exe" -ErrorAction SilentlyContinue
    $cand += Get-ChildItem "$env:LOCALAPPDATA\Programs\Python\Python*\python.exe" -ErrorAction SilentlyContinue
    $cand += Get-ChildItem "$env:ProgramFiles\Python*\python.exe" -ErrorAction SilentlyContinue
    if ($cand.Count -gt 0) { $py = ($cand | Sort-Object FullName -Descending | Select-Object -First 1).FullName }
}
if (-not $py) { Write-Host "[!] python не найден: установи с python.org (галочка Add to PATH)"; exit 1 }
# стенду нужен TLS 1.3 -> OpenSSL >= 1.1.1 (сборки python.org и py-лаунчер этому удовлетворяют)
& $py -c "import ssl,sys; sys.exit(0 if ssl.OPENSSL_VERSION_INFO >= (1,1,1) else 1)" 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Host "[!] $py : нужен Python 3.8+ с python.org (OpenSSL >= 1.1.1; сборка из Microsoft Store не подходит)"
    exit 1
}
Write-Host "[*] python: $py"

& $py "$Base\scripts\unlock.py" @args
exit $LASTEXITCODE
