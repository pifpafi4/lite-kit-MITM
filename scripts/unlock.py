#!/usr/bin/env python3
r"""
unlock.py — разблокировка колонки в один клик: прошивка, стенд, MITM, ожидание root.

Делает то, что README разводит на ручные шаги: подбирает прошивку, поднимает
стенд (DNS + HTTPS, без dnsmasq), находит колонку по MAC, ставит ARP-MITM
(колонка без правки роутера начинает видеть наш DNS), следит за событиями и
ждёт `:5555`. Остаётся ручным только физическое: перезагрузка/сброс колонки.

    sudo ./unlock.sh                 # полный цикл (macOS/Linux)
    .\unlock.ps1                     # полный цикл (Windows: сам попросит UAC, нужен Npcap)
    ./unlock.sh --dry-run            # показать план и выйти, права не нужны
    sudo python3 scripts/unlock.py -p yandexmicro
    sudo python3 scripts/unlock.py --no-mitm   # режим «DNS на роутере руками»
"""

import argparse
import json
import os
import shutil
import signal
import subprocess
import sys
import time

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(BASE, "scripts"))

import netinfo
import mitm

WIN = sys.platform == "win32"
EVENT_LOG = os.path.join(BASE, "log", "events.log")
RUN_DIR = os.path.join(BASE, "run")
SERVER_PID = os.path.join(RUN_DIR, "server.pid")
DEFAULT_PLATFORM = "yandexmicro"
# проверенные версии (README); свежее берём из firmware/catalog.json
KNOWN_VERSIONS = {
    "yandexmicro": "0.369.1.46.4778262442.20261013.297",
    "yandexmini": "1.305.4.16.3237824040.20250721",
    "yandexmini_2": "0.369.1.46.4778262943.20261013.299",
    "cucumber": "0.369.1.46.4778262955.20261013.160",
}
ADB_WAIT_HINT_SEC = 600          # столько тишины — прежде чем советовать перезагрузку
GUARD_BEAT_SEC = 300             # «страж» после root: сердцебиение раз в 5 минут
# DnsFallbackMap в quasar.cfg колонки: когда стенд ей не понравился, она идёт на этот IP в обход DNS
FALLBACK_IPS = ("213.180.193.230",)


def say(msg):
    print(msg, flush=True)


def sh(name):
    """Как пользователю набрать скрипт: на Windows у каждого .sh есть парный .ps1."""
    return ".\\" + name[:-3] + ".ps1" if WIN else "./" + name


def install_cmd(platform):
    """Установка прошивки для подсказок (сам вызов — в ensure_firmware)."""
    return f".\\install-firmware.ps1 -Platform {platform}" if WIN else f"./install-firmware.sh -p {platform}"


def adb_exe():
    """adb: из PATH или tools\\adb.exe (как check.ps1); None — нет."""
    exe = (shutil.which("adb.exe") or shutil.which("adb")) if WIN else shutil.which("adb")
    if not exe and WIN:
        exe = os.path.join(BASE, "tools", "adb.exe")
        if not os.path.exists(exe):
            exe = None
    return exe


def ask(prompt, default=True, yes=False):
    if yes:
        return default
    try:
        r = input(f"{prompt} [{'Y/n' if default else 'y/N'}]: ").strip().lower()
    except EOFError:
        return default
    return default if not r else r in ("y", "д", "yes", "да")


def http_port():
    return int(os.environ.get("HTTP_PORT", "80"))


def https_port():
    return int(os.environ.get("HTTPS_PORT", "443"))


def dns_port():
    return int(os.environ.get("DNS_PORT", "53"))


# --- preflight ---
def preflight(args, net):
    problems, warnings = [], []
    mitm_on = not args.no_mitm and not args.dry_run
    if mitm_on and sys.platform not in ("darwin", "linux", "win32"):
        warnings.append("авто-MITM — только Windows/macOS/Linux; включаю --no-mitm (DNS на роутере руками)")
        args.no_mitm, mitm_on = True, False
    privileged = any(p < 1024 for p in (http_port(), https_port(), dns_port()))
    # Windows: порты <1024 не привилегированные, но raw-кадры (Npcap) и правила firewall — только админ
    if not args.dry_run and not netinfo.is_admin() and (mitm_on or privileged or WIN):
        problems.append("нужны права администратора: .\\unlock.ps1 сам попросит UAC (raw-кадры через Npcap, "
                        "правила firewall)" if WIN else
                        "нужен root: sudo ./unlock.sh (MITM шлёт сырые кадры, порты <1024 привилегированные)")
    # свой прошлый стенд — не «занятый порт»: глушим (в dry-run только сообщаем); протухший pid — убираем
    if os.path.exists(SERVER_PID):
        if not _pidfile_alive():
            os.remove(SERVER_PID)
        elif args.dry_run:
            say(f"[*] стенд уже запущен (pid в {os.path.relpath(SERVER_PID, BASE)}) — unlock перезапустит его")
        else:
            stop_server()
    # порты проверяем на LAN-адресе: стенд слушает только его (BIND_IP), чтобы не мешать
    # DNS-клиенту VPN (Tailscale/fake-IP держат 53 на других адресах)
    busy_tcp, busy_udp = netinfo.busy_ports([http_port(), https_port()], udp=(dns_port(),), host=net["our_ip"])
    if busy_tcp or busy_udp:
        holder = ("Windows: порт 53 часто держит служба «Общий доступ к подключению Интернета» (ICS)" if WIN
                  else "Linux: systemd-resolved/avahi держат 53")
        problems.append(f"порты заняты: TCP {busy_tcp} UDP {busy_udp} — {sh('stop.sh')}, или освободи ({holder})")
    if not adb_exe():
        hint = "положи adb.exe в tools\\ или добавь platform-tools в PATH" if WIN else "brew install android-platform-tools"
        warnings.append(f"adb не найден — ADB проверю по порту :5555, но shell не покажу ({hint})")
    if not WIN and not shutil.which("curl"):        # Windows: прошивку качает install-firmware.ps1 (Invoke-WebRequest)
        problems.append("нужен curl для скачивания прошивки")
    return problems, warnings


# --- сеть ---
def discover_network(args):
    ifname, our_ip, gw_ip = netinfo.lan_interface(args.interface)
    if args.gateway:
        gw_ip = args.gateway
    if not gw_ip:
        raise netinfo.NetworkError(
            f"не знаю шлюз для {ifname} (VPN?) — укажи --gateway <ip роутера>")
    _, our_mac = netinfo.iface_info(ifname)
    if not our_mac:
        raise netinfo.NetworkError(f"у {ifname} нет MAC")
    say(f"[*] сеть: интерфейс {ifname}, машина {our_ip}, шлюз {gw_ip}")
    gw_mac = netinfo.resolve_mac(gw_ip, ifname)
    if not gw_mac:
        raise netinfo.NetworkError(f"шлюз {gw_ip} не отвечает на ping/ARP")
    say(f"[*] шлюз: {netinfo.mac_str(gw_mac)}")
    # IPv6: если роутер раздаёт его (а с ним DNS fe80::1), колонка уходит к Яндексу мимо IPv4-подмены.
    # Перехватываем и его: NDP-подмена маршрутизатора + те же ответы DNS.
    net = {"ifname": ifname, "our_ip": our_ip, "our_mac": our_mac, "gw_ip": gw_ip, "gw_mac": gw_mac,
           "router_ll": None, "router_mac6": None}
    router_ll = netinfo.ipv6_router(ifname)
    if router_ll:
        router_mac6 = netinfo.ndp_mac(router_ll, ifname)
        if router_mac6:
            net["router_ll"], net["router_mac6"] = router_ll, router_mac6
            v6dns = ", ".join(netinfo.ipv6_dns_servers()) or "?"
            say(f"[*] IPv6: маршрутизатор {router_ll} ({netinfo.mac_str(router_mac6)}), DNS {v6dns} — "
                "подменяю и его, иначе колонка уходит по IPv6 мимо стенда")
        else:
            say(f"[!] IPv6-маршрутизатор {router_ll} есть, но MAC не найден — IPv6 не перехватывается; "
                "если колонка не дойдёт до стенда, выключи IPv6 на роутере")
    elif netinfo.has_global_ipv6(ifname):
        say("[!] у интерфейса есть глобальный IPv6, но маршрутизатор не найден — IPv6 не перехватывается")
    return net


def victim_from_args(args, net):
    """Явно заданная колонка (--ip/--mac): проверяем, что это не мы и не шлюз."""
    if not args.ip and not args.mac:
        return None
    ip, mac = args.ip, (netinfo.mac_bytes(args.mac) if args.mac else None)
    if ip:
        if ip in (net["our_ip"], net["gw_ip"]):
            raise netinfo.NetworkError("--ip не может быть нашей машиной или шлюзом")
        if not mac:
            say(f"[*] пингую {ip} и беру MAC из ARP…")
            mac = netinfo.resolve_mac(ip, net["ifname"])
            if not mac:
                raise netinfo.NetworkError(f"{ip} не отвечает — колонка включена?")
    if mac and mac in (net["our_mac"], net["gw_mac"]):
        raise netinfo.NetworkError("--mac не может быть нашей машиной или шлюзом")
    if mac and not mac.startswith(netinfo.YANDEX_MAC) and not ask(
            f"MAC {netinfo.mac_str(mac)} не похож на Яндекс (b8:87:6e:…) — точно это колонка?", False, args.yes):
        raise netinfo.NetworkError("отменено")
    return {"ip": ip, "mac": mac}


def find_speaker(net, known, args, timeout=300):
    """Колонка по MAC b8:87:6e (как check.sh): ARP + периодический ping-sweep."""
    if known:
        return known["ip"], known["mac"]
    deadline = time.time() + timeout
    last_sweep = 0.0
    say("[*] ищу колонку (MAC b8:87:6e) — включи/перезагрузи её питанием, если не найдётся…")
    while time.time() < deadline:
        found = netinfo.neighbors(ifname=net["ifname"])
        if len(found) == 1:
            ip, mac = found[0]
            say(f"[+] колонка: {ip} ({netinfo.mac_str(mac)})")
            return ip, mac
        if len(found) > 1:
            say("[?] найдено несколько колонок Яндекса:")
            for i, (ip, mac) in enumerate(found, 1):
                say(f"    {i}) {ip}  {netinfo.mac_str(mac)}")
            n = ""
            if not args.yes:
                try:
                    n = input("Номер (Enter = 1): ").strip()
                except EOFError:
                    n = ""
            ip, mac = found[int(n) - 1 if n else 0]
            return ip, mac
        if time.time() - last_sweep > 15:
            last_sweep = time.time()
            netinfo.ping_sweep(net["our_ip"])
        time.sleep(2)
    raise netinfo.NetworkError(f"колонку не нашёл за 5 минут — она в этой сети? (см. {sh('diag.sh')})")


# --- прошивка ---
def verified_version(platform):
    """Последняя проверенная версия платформы из firmware/catalog.json, иначе из README-списка."""
    try:
        cat = json.load(open(os.path.join(BASE, "firmware", "catalog.json"), encoding="utf-8"))
        vers = [(v, m) for v, m in (cat.get(platform) or {}).items() if m.get("verified")]

        def key(v):
            try:
                return [int(x) for x in v.split(".")]
            except ValueError:
                return [0]
        if vers:
            return sorted(vers, key=lambda vm: key(vm[0]))[-1][0]
    except Exception:
        pass
    return KNOWN_VERSIONS.get(platform)


def firmware_ready(platform, version=None):
    d = os.path.join(BASE, "firmware", platform)
    if version and os.path.exists(os.path.join(d, f"{version}.zip")):
        return f"{platform}/{version}.zip"
    zips = [f for f in os.listdir(d) if f.endswith(".zip")] if os.path.isdir(d) else []
    return f"{platform}/{zips[0]}" if zips else None


def _alive(pid):
    """Жив ли процесс. На Windows os.kill(pid, 0) УБИВАЕТ процесс (любой сигнал, кроме CTRL_*,
    там это TerminateProcess) — поэтому OpenProcess + код выхода."""
    if WIN:
        import ctypes
        k = ctypes.windll.kernel32
        k.OpenProcess.restype = ctypes.c_void_p
        k.GetExitCodeProcess.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong)]
        h = k.OpenProcess(0x1000, False, pid)             # PROCESS_QUERY_LIMITED_INFORMATION
        if not h:
            return False
        try:
            code = ctypes.c_ulong()
            return not k.GetExitCodeProcess(h, ctypes.byref(code)) or code.value == 259   # STILL_ACTIVE
        finally:
            k.CloseHandle(h)
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _pidfile_alive():
    try:
        return _alive(int(open(SERVER_PID).read().strip()))
    except (ValueError, OSError):
        return False


def _as_calling_user():
    """Префикс команды, чтобы под sudo выполниться от того, кто вызвал (SUDO_USER): иначе прошивка
    станет root-владельцем и без sudo её потом не перезаписать. (префикс, запуск от пользователя?)"""
    user = os.environ.get("SUDO_USER")
    if not WIN and os.geteuid() == 0 and user:
        return ["sudo", "-u", user, "env", f"PATH={os.environ.get('PATH', '/usr/bin:/bin')}"], True
    return [], False


def ensure_firmware(args):
    """Прошивка на диске или установка через install-firmware.sh/.ps1. Возвращает (platform, version)."""
    if args.no_firmware:
        say("[*] прошивка: --no-firmware — только ADB, без даунгрейда")
        return None
    platform = args.platform or DEFAULT_PLATFORM
    version = args.version or verified_version(platform)
    ready = firmware_ready(platform, version)
    if ready:
        say(f"[+] прошивка на месте: {ready}")
        return platform, version
    say(f"[*] прошивки {platform} нет в firmware/ — ставлю через {sh('install-firmware.sh')} ({version or 'меню'})…")
    if WIN:
        installer = ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
                     os.path.join(BASE, "install-firmware.ps1"), "-Platform", platform] + \
                    (["-Version", version] if version else [])
    else:
        installer = ["bash", os.path.join(BASE, "install-firmware.sh"), "-p", platform] + \
                    (["-v", version] if version else [])
    prefix, dropped = _as_calling_user()
    r = subprocess.run(prefix + installer)
    if r.returncode != 0 and dropped:
        # не вышло от пользователя (нет sudo -u / прав на запись) — обычный путь
        r = subprocess.run(installer)
    if r.returncode != 0 or not firmware_ready(platform, version):
        raise RuntimeError(f"прошивка не скачалась — запусти {install_cmd(platform)} вручную и повтори")
    return platform, version


# --- стенд ---
def stop_server(stand=None):
    pid = None
    if os.path.exists(SERVER_PID):
        try:
            pid = int(open(SERVER_PID).read().strip())
        except (ValueError, OSError):
            pid = None
    if stand is not None:
        pid = stand.pid
    if pid:
        try:
            if stand is not None:            # наш ребёнок: terminate + wait, иначе останется зомби
                stand.terminate()
                try:
                    stand.wait(2)
                except subprocess.TimeoutExpired:
                    stand.kill()
                    stand.wait(2)
            else:
                # Windows: SIGTERM здесь это TerminateProcess — «мягкого» пути нет, как и в stop.ps1
                os.kill(pid, signal.SIGTERM)
                for _ in range(20):           # даём закрыть сокеты и дописать лог
                    if not _alive(pid):
                        break
                    time.sleep(0.1)
                if _alive(pid):
                    os.kill(pid, signal.SIGKILL)
            say(f"[*] стенд (pid {pid}) остановлен")
        except OSError:
            pass
    try:
        os.remove(SERVER_PID)
    except OSError:
        pass


def firewall_rules():
    """Windows: разрешить входящие на порты стенда — те же два правила, что start.ps1
    (имена совпадают, так что правила не плодятся). Без них колонка до стенда не достучится."""
    if WIN:
        ports = f"{dns_port()},{http_port()},{https_port()}"
        for proto, rule, name in (("TCP", ports, "lite-kit"), ("UDP", str(dns_port()), "lite-kit dns")):
            subprocess.run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={name}"],
                           capture_output=True)
            subprocess.run(["netsh", "advfirewall", "firewall", "add", "rule", f"name={name}", "dir=in",
                            "action=allow", f"protocol={proto}", f"localport={rule}", "profile=any"],
                           capture_output=True)


def keep_awake():
    """Windows: не давать системе уснуть, пока идёт прошивка (macOS это делает caffeinate в unlock.sh)."""
    if WIN:
        try:
            import ctypes
            ctypes.windll.kernel32.SetThreadExecutionState(0x80000001)    # ES_CONTINUOUS | ES_SYSTEM_REQUIRED
        except Exception:
            pass


def start_stand(net):
    """equasar_server.py --dns с LOCAL_IP локалки (без dnsmasq). Порты — 80/443/53 или HTTP_PORT/… из env."""
    stop_server()
    os.makedirs(RUN_DIR, exist_ok=True)
    os.makedirs(os.path.dirname(EVENT_LOG), exist_ok=True)
    if os.path.exists(os.path.join(RUN_DIR, "no_downgrade")):
        say("[!] run/no_downgrade стоит — прошивку колонке стенд не отдаст: "
            "удали run/no_downgrade или запусти unlock с --no-firmware")
    # стенд слушает ТОЛЬКО LAN-адрес: 0.0.0.0:53 сталкивается с DNS-клиентом VPN (fake-IP/Tailscale)
    # и «убивает» сеть на самой машине
    env = dict(os.environ, LOCAL_IP=net["our_ip"], BIND_IP=net["our_ip"], PYTHONUNBUFFERED="1")
    firewall_rules()
    logf = open(os.path.join(BASE, "log", "server.log"), "ab")
    proc = subprocess.Popen(
        [sys.executable, os.path.join(BASE, "scripts", "equasar_server.py"), "--dns"],
        cwd=BASE, env=env, stdout=logf, stderr=subprocess.STDOUT,
        # Windows: отдельная группа — Ctrl+C в консоли достаётся только unlock, стенд он снимает сам (cleanup)
        creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if WIN else 0)
    with open(SERVER_PID, "w") as f:
        f.write(str(proc.pid))
    http, https, me = http_port(), https_port(), net["our_ip"]
    deadline = time.time() + 8
    while time.time() < deadline and proc.poll() is None:
        if netinfo.port_open(me, http, 0.3) and netinfo.port_open(me, https, 0.3):
            break
        time.sleep(0.2)
    if proc.poll() is not None:
        say("---- log/server.log (хвост) ----")
        try:
            with open(os.path.join(BASE, "log", "server.log"), errors="replace") as f:
                print("".join(f.readlines()[-15:]))
        except OSError:
            pass
        raise RuntimeError("стенд упал при старте — смотри log/server.log")
    if not netinfo.port_open(me, https, 1.0):
        raise RuntimeError(f"стенд не слушает {me}:{https} — порт занят? (см. preflight)")
    import dnscheck                      # scripts/ уже в sys.path
    try:
        got = dnscheck.query(net["our_ip"], "quasar.yandex.net", port=dns_port())
    except Exception as e:
        raise RuntimeError(f"DNS стенда не отвечает на :{dns_port()}: {e!r}")
    if got != net["our_ip"]:
        raise RuntimeError(f"DNS стенда ответил {got!r} вместо {net['our_ip']}")
    say(f"[+] стенд поднят (pid {proc.pid}): DNS :{dns_port()}, HTTP :{http}, HTTPS :{https}, "
        f"quasar.yandex.net -> {got}")
    return proc


# --- события стенда ---
def watch_events(state):
    """Новые строки log/events.log -> человекочитаемый прогресс. Возвращает позицию файла."""
    pos = state.get("events_pos", 0)
    try:
        size = os.path.getsize(EVENT_LOG)
        if pos > size:                       # лог пересоздали
            pos = 0
        if size == pos:
            return pos
        with open(EVENT_LOG, "r", encoding="utf-8") as f:
            f.seek(pos)
            for line in f:
                try:
                    ev = json.loads(line)
                except ValueError:
                    continue
                kind = ev.get("event")
                if kind == "sync":
                    say(f"  >> ADB-команда отдана колонке (sync, источник: {ev.get('source')})")
                    # колонка представилась другой платформой, а прошивки для неё нет — докачать
                    plat = ev.get("platform")
                    if plat and plat != state.get("platform") and not firmware_ready(plat):
                        state["mismatch"] = plat
                elif kind == "ota_manifest":
                    cur = ev.get("current") or "?"
                    say(f"  >> колонке предложена прошивка {ev.get('version')} (у неё {cur})")
                    if "factory" in cur.lower():
                        say("     это factory-образ из раздела recovery: он стенду доверяет и сейчас")
                        say("     скачивает прошивку для отката (≈67 МБ). НЕ выдёргивай питание —")
                        say("     установка займёт 5–20 минут, потом колонка сама перезагрузится.")
                elif kind == "ota_file":
                    say("  >> колонка СКАЧАЛА прошивку целиком — ждём перезагрузки (индикатор мигает)")
                    state["ota_recent"] = time.time()
                elif kind == "ota_mismatch":
                    say(f"  !! у колонки платформа {ev.get('speaker')}, а прошивка для {ev.get('firmware')}")
                    state["mismatch"] = ev.get("speaker")
                elif kind == "tls_fail":
                    reason = ev.get("reason") or "?"
                    say(f"  !! TLS: колонка дошла до стенда, но рукопожатие не прошло: {reason}")
                    if ev.get("hello"):
                        say(f"     {ev['hello']}")
                    if "UNKNOWN_CA" in reason.upper():
                        say("     колонка не доверяет КОРНЮ цепочки стенда (AAA Certificate Services, набор eQuasar).")
                        say("     В прошивке 0.380.1.18 (17.12.2026) этот корень удалён из CA-бандла колонки —")
                        say("     на 0.380+ перехват quasar.yandex.net невозможен, пока нет другой цепочки.")
                        say("  Путь без вскрытия — ЗАВОДСКОЙ СБРОС при работающем стенде:")
                        say("     выдерни питание → вставь → как только индикатор засветится, сразу зажми «паузу» (▶‖)")
                        say("     и держи: индикатор жёлтый, колонка голосом поздоровалась заводски — сброс есть. Он грузит factory-образ из")
                        say("     раздела recovery (2023 г.), он стенду доверяет и откатит колонку на .46,")
                        say("     а .46 уже включит ADB. Настройку Wi-Fi пройти в приложении «Дом с Алисой».")
                        say("     Подробнее: docs/unlock-mitm.md, раздел «unknown ca»")
                    elif "BAD_CERTIFICATE" in reason.upper():
                        say("     так отвечает factory-образ после сброса: у колонки почти наверняка ещё не")
                        say("     выставлены часы (серт стенда действует с 20.10.2026). Ждём синхронизации:")
                        say("     время ей выдаёт MITM (NTP), обход к настоящему Яндексу перекрыт — она вернётся")
                        say("     к стенду сама. Приложение может ругаться «нет интернета» — не обращай внимания.")
                elif kind == "ota_none" and ev.get("blocked"):
                    say("  !! стенд отказался отдавать прошивку (run/no_downgrade)")
            return f.tell()
    except OSError:
        return pos


# --- ADB ---
def adb(args_, timeout=8):
    exe = adb_exe()
    if not exe:
        return None
    try:
        return subprocess.run([exe, *args_], capture_output=True, text=True, errors="replace", timeout=timeout)
    except subprocess.TimeoutExpired:
        return None


def try_root(ip, reported):
    """Подключиться к :5555 и проверить uid. reported — о чём уже сказали."""
    if not netinfo.port_open(ip, 5555, 0.8):
        return reported
    if reported.get("open") != ip:
        say(f"[+] :5555 ОТКРЫТ на {ip} — подключаюсь…")
        adb(["connect", f"{ip}:5555"])
        reported["open"] = ip
    r = adb(["-s", f"{ip}:5555", "shell", "id"])
    if r and "uid=0" in (r.stdout or ""):
        say(f"    id: {(r.stdout or '').strip()}")
        return {"root": ip}
    return reported


def success_banner(ip):
    say("")
    say("==============================================================")
    say(f"  КОЛОНКА РАЗБЛОКИРОВАНА: {ip}:5555, root получен")
    say(f"    adb connect {ip}:5555")
    say("    adb shell id          # uid=0(root)")
    say("    adb shell             # консоль колонки")
    say("  Дальше: docs/root-opkg.md (Entware) и docs/sync-adb.md")
    say("  Свой ИИ на колонке (YaJarvis): "
        "curl -fsSL https://github.com/newfpv/YaJarvis/releases/latest/download/install.sh | sh")
    say("==============================================================")


def cleanup(m, stand):
    """Снять подмену (честные ARP), закрыть L2, остановить стенд. Можно вызывать при любом исходе."""
    if m:
        spoofed = getattr(m, "stats", None) is not None     # NoMitm ничего не подменял
        try:
            m.stop(restore=True)
            if spoofed:
                say("[*] ARP-подмена снята, кэш колонки возвращён шлюзу")
        except Exception as e:
            say(f"[!] подмена снялась нечисто: {e!r} — кэш колонки восстановится сам за ~30 с")
        if getattr(m, "backend", None):
            try:
                m.backend.close()
            except Exception:
                pass
    if stand:
        try:
            stop_server(stand)                    # печатает «стенд (pid) остановлен»
        except Exception as e:
            say(f"[!] не смог остановить стенд: {e!r} — {sh('stop.sh')}")
            try:
                stand.kill()
            except Exception:
                pass


def guard(state, m, stand):
    """После root держим стенд + MITM до выхода: без них колонка сама обновится и ADB закроется."""
    say("")
    say("Стенд и MITM продолжают работать: Яндекс не накатит обновление и не выключит ADB.")
    say("Второй терминал уже можно открыть и работать с колонкой по adb / ставить YaJarvis.")
    say("Выход: Ctrl+C (ARP и сеть вернутся сами).")
    last_beat = time.time()
    while True:
        time.sleep(2)
        state["events_pos"] = watch_events(state)
        if stand.poll() is not None:
            raise RuntimeError("стенд умер — смотри log/server.log")
        st = getattr(m, "stats", None)
        if st and m._stop.is_set():
            raise RuntimeError("MITM остановился (ошибка L2) — перезапусти unlock")
        if time.time() - last_beat > GUARD_BEAT_SEC:
            last_beat = time.time()
            if st:
                who = netinfo.ip_str(m.victim_ip) if m.victim_ip else "?"
                say(f"[*] страж: работает — DNS перехвачено {st['dns']}, кадров шлюзу {st['fwd']}, колонка {who}")
            else:
                say("[*] страж: работает")


# --- ожидание root ---
def watch(state, m, stand, args):
    """Ждём :5555 у колонки, показывая события. Возвращает IP с root."""
    reported = {}
    last_progress = time.time()
    last_beat = 0.0
    while True:
        time.sleep(2)
        state["events_pos"] = watch_events(state)
        st = getattr(m, "stats", None)
        # раз в 30 с — куда колонка шлёт трафик: по этому видно, дошла ли она до стенда
        if st and time.time() - last_beat > 30:
            last_beat = time.time()
            seen = f"{int(time.time() - m.last_seen)} с назад" if m.last_seen else "ещё ничего"
            say(f"[*] колонка через нас: последний кадр {seen}; DNS перехвачено {st['dns']}, "
                f"шлюзу {st['fwd']}, NDP-ответов {st['ndp']}, времени выдано {st.get('ntp', 0)}, "
                f"обходов сорвано {st.get('rst', 0)}; куда: {m.top_dst(6)}")
        if state.get("mismatch"):
            plat = state.pop("mismatch")
            if args.no_firmware:
                say(f"[i] колонка представилась как {plat}; --no-firmware — прошивку не докачиваю")
            elif plat in state.setdefault("failed", set()):
                say(f"[!] для {plat} прошивку уже не вышло скачать — поставь вручную: {install_cmd(plat)}")
            else:
                say(f"[*] колонке нужна прошивка для {plat} — докачиваю…")
                try:
                    args.platform, args.version = plat, None
                    got = ensure_firmware(args)
                    if got:
                        state["platform"] = got[0]
                        say(f"[+] прошивка {got[0]} готова — стенд отдаст её на следующем check_updates")
                except Exception as e:
                    state["failed"].add(plat)
                    say(f"[!] не вышло: {e} — поставь вручную и перезапусти unlock")
        ip = netinfo.ip_str(m.victim_ip) if m.victim_ip else None
        if ip:
            reported = try_root(ip, reported) or reported
            if reported.get("root"):
                return ip
        if time.time() - last_progress > ADB_WAIT_HINT_SEC:
            last_progress = time.time()
            say("[…] тихо. На прошивке 0.380+ колонка стенду серт не примет — нужен заводской сброс")
            say("    при работающем стенде: питание → как только индикатор засветится, сразу «пауза» (▶‖) до жёлтого")
            say("    индикатора и заводского приветствия;")
            say("    factory-образ из recovery доверяет стенду, скачает .46, и уже .46 откроет ADB.")
            say("    Wi-Fi колонке дать в приложении «Дом с Алисой» (эта же сеть), телефон можно не трогать.")
        if stand.poll() is not None:
            raise RuntimeError("стенд умер — смотри log/server.log")


def make_dns_answer(our_ip):
    """Ответы DNS для перехватчика: имена стенда -> наш IP (A) / NODATA (AAAA).

    Остальное — None: кадр уйдёт шлюзу как есть, и настоящий DNS ответит колонке сам.
    Никаких upstream-запросов внутри горячего цикла — иначе перехватчик блокируется.
    """
    import equasar_server as es

    def answer(query, client_ip):
        try:
            qname, qtype = es._dns_qname(query)
        except Exception:
            return None
        if qname not in es.DNS_NAMES:
            return None
        ips = [our_ip] if qtype == 1 else []
        try:
            es.log_dns(f"{client_ip} {'A' if qtype == 1 else 'TYPE' + str(qtype)} "
                       f"{es._dns_name(qname)} -> {','.join(ips) if ips else 'NODATA'} (MITM)")
            return es._dns_reply(query, ips) if ips else es._dns_reply(query)
        except Exception:
            return None
    return answer


def make_tls_kill():
    """Для перехватчика: True, если в начале TCP — ClientHello с SNI за имя стенда.
    Такое соединение идёт не к стенду (иначе кадр не попал бы в перехватчик) — колонка
    обходит DNS через резервный IP или старый кэш; его рвём, иначе она уйдёт к настоящему Яндексу."""
    import equasar_server as es

    def kill(payload):
        try:
            sni = es.parse_client_hello(payload).get("sni")
            return bool(sni) and sni.encode("ascii", "replace").lower() in es.DNS_NAMES
        except Exception:
            return False
    return kill


class NoMitm:
    """Заглушка с интерфейсом Mitm для --no-mitm (режим «DNS на роутере руками»)."""

    stats = None

    def __init__(self, speaker_ip):
        self.victim_ip = netinfo.ip_bytes(speaker_ip) if speaker_ip else None

    def stop(self, restore=True):
        pass


def main():
    p = argparse.ArgumentParser(description="Разблокировка Яндекс Станции в один клик (Windows / macOS / Linux)")
    p.add_argument("-p", "--platform", help="платформа прошивки (yandexmicro/yandexmini/…)")
    p.add_argument("-v", "--version", help="версия прошивки (иначе последняя проверенная)")
    p.add_argument("--interface", help="сетевой интерфейс (по умолчанию — авто, в обход VPN; "
                                       "на Windows — имя адаптера, например \"Ethernet\" или \"Wi-Fi\")")
    p.add_argument("--gateway", help="IP шлюза, если автоопределение не сработало")
    p.add_argument("--ip", help="IP колонки, если не находится по MAC b8:87:6e")
    p.add_argument("--mac", help="MAC колонки (вместо автоопределения)")
    p.add_argument("--no-firmware", action="store_true", help="не предлагать прошивку: только включить ADB")
    p.add_argument("--no-mitm", action="store_true",
                   help="без ARP-MITM: стенд + инструкция «DNS на роутере» (как раньше)")
    p.add_argument("--dry-run", action="store_true", help="показать план и выйти (права не нужны)")
    p.add_argument("--yes", action="store_true", help="не задавать вопросов")
    args = p.parse_args()

    try:
        net = discover_network(args)
        problems, warnings = preflight(args, net)
    except netinfo.NetworkError as e:
        say(f"[X] {e}")
        return 1
    for w in warnings:
        say(f"[!] {w}")
    if problems:
        for x in problems:
            say(f"[X] {x}")
        return 1

    try:
        victim = victim_from_args(args, net)
    except (netinfo.NetworkError, ValueError) as e:
        say(f"[X] {e}")
        return 1

    # прошивка: в dry-run только показать план
    if args.dry_run:
        plat = args.platform or DEFAULT_PLATFORM
        ver = args.version or verified_version(plat)
        ready = firmware_ready(plat, ver)
        if not ready:
            say(f"[*] прошивка: нет — будет ставиться {plat} {ver or ''}".strip())
        else:
            say(f"[*] прошивка: есть: {ready}")
        found = netinfo.neighbors(ifname=net["ifname"])
        if victim and victim["ip"]:
            found = [(victim["ip"], victim["mac"])]
        say("[*] колонки в ARP (b8:87:6e): "
            + (", ".join(f"{i} ({netinfo.mac_str(m)})" for i, m in found) or "не найдены — включи колонку"))
        if not args.no_mitm:
            say(f"[*] план: ARP-MITM на {net['ifname']} (колонка -> мы -> шлюз {net['gw_ip']}), "
                "DNS колонки перехватывается на лету")
        else:
            say(f"[*] план: без MITM — поставь DNS на роутере = {net['our_ip']}")
        say("[*] dry-run завершён, ничего не тронуто")
        return 0

    try:
        fw = ensure_firmware(args)
    except RuntimeError as e:
        say(f"[X] {e}")
        return 1

    try:
        ip_speaker, mac_speaker = find_speaker(net, victim, args)
    except netinfo.NetworkError as e:
        say(f"[X] {e}")
        return 1
    if not mac_speaker.startswith(netinfo.YANDEX_MAC) and not ask(
            f"MAC {netinfo.mac_str(mac_speaker)} не похож на Яндекс — продолжаем?", False, args.yes):
        return 1

    stand = None
    m = None
    state = {"events_pos": os.path.getsize(EVENT_LOG) if os.path.exists(EVENT_LOG) else 0,
             "platform": fw[0] if fw else None}
    code = 0
    keep_awake()
    try:
        stand = start_stand(net)
        if args.no_mitm:
            say(f"[*] MITM выключен (--no-mitm): поставь DNS на роутере = {net['our_ip']},")
            say("    затем перезагрузи колонку питанием или сбрось в factory")
            m = NoMitm(ip_speaker)
        else:
            backend = mitm.open_backend(net["ifname"])
            m = mitm.Mitm(backend, mac_speaker, net["our_mac"], net["our_ip"], net["gw_ip"],
                          net["gw_mac"], make_dns_answer(net["our_ip"]), victim_ip=ip_speaker,
                          log=say, router_ll=net.get("router_ll"), router_mac6=net.get("router_mac6"),
                          block_ips=FALLBACK_IPS, tls_kill=make_tls_kill())
            m.start()
            say(f"[*] MITM работает: колонка {ip_speaker} теперь считает нас шлюзом"
                + (" (IPv4 и IPv6)." if m.v6_on else " (только IPv4)."))
            say("    На запросы времени (NTP) отвечаем сами; обход DNS через резервный IP Яндекса перекрыт.")
            say("    Перезагрузи колонку ПИТАНИЕМ (выдерни на 10 с), чтобы она переподключилась и синкнулась.")
        root_ip = watch(state, m, stand, args)
        success_banner(root_ip)
        guard(state, m, stand)
    except KeyboardInterrupt:
        say("\n[*] прервано")
        code = 1
    except SystemExit:
        raise
    except Exception as e:
        say(f"[X] {e}")
        code = 1
    finally:
        cleanup(m, stand)
    return code


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    if WIN:      # SIGTERM на Windows не приходит; Ctrl+Break — его аналог, снимать подмену надо и тут
        signal.signal(signal.SIGBREAK, lambda *_: sys.exit(1))
    sys.exit(main())
