#!/usr/bin/env python3
"""
netinfo.py — сеть для стенда: LAN-интерфейс в обход VPN, шлюз, соседи по ARP, свободные порты.

macOS: при включённом VPN маршрут по умолчанию ведёт в utun, поэтому локалку ищем
по шлюзу из DHCP (ipconfig getoption <if> router), а не по default route.
Linux: маршрут по умолчанию не через tun*/wg*.
Windows: физические адаптеры (Virtual = False) с адресом от DHCP и default-маршрутом;
VPN-, Hyper-V-, VirtualBox-адаптеры идут после них. Инвентарь — PowerShell (NetAdapter/NetTCPIP
отдаёт объекты, не зависящие от языка системы), ARP-таблица — arp -a (быстрый, в заголовке
интерфейса «--- 0x<f>» лежит индекс интерфейса).

Импортируется scripts/unlock.py и scripts/mitm.py; side-effects нет.
"""

import base64
import concurrent.futures
import errno
import os
import re
import socket
import subprocess
import sys
import time

DARWIN = sys.platform == "darwin"
WIN = sys.platform == "win32"
YANDEX_MAC = b"\xb8\x87\x6e"        # OUI Intertech — Яндекс Станции (как в check.sh)
_MAC_RE = re.compile(r"((?:[0-9a-f]{1,2}:){5}[0-9a-f]{1,2})", re.I)
_IP_RE = re.compile(r"\b((?:\d{1,3}\.){3}\d{1,3})\b")
# виртуальные интерфейсы, за которыми локалки с колонкой не бывает
_SKIP = ("lo", "utun", "tun", "tap", "wg", "bridge", "br-", "veth", "feth", "awdl", "llw",
         "ap", "docker", "virbr", "zt", "ppp", "gif", "stf", "bond", "dummy")


class NetworkError(Exception):
    pass


def mac_bytes(mac):
    """'d4:b7:9:f2:cb:e6' (macOS печатает без ведущих нулей), '2C-F0-5D-74-36-11' (Windows) или 6 байт -> 6 байт."""
    if isinstance(mac, (bytes, bytearray)):
        if len(mac) != 6:
            raise ValueError("MAC должен быть 6 байт")
        return bytes(mac)
    b = bytes(int(x, 16) for x in mac.replace("-", ":").split(":"))
    if len(b) != 6:
        raise ValueError(f"«{mac}» не похож на MAC")
    return b


def mac_str(b):
    return ":".join("%02x" % x for x in b)


def ip_bytes(ip):
    return socket.inet_aton(ip)


def ip_str(b):
    return socket.inet_ntoa(b)


def _run(cmd, timeout=6):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                              timeout=timeout).stdout
    except Exception:
        return ""


def _virtual(ifname):
    low = ifname.lower()
    return low == "lo" or any(low.startswith(p) for p in _SKIP)


def is_admin():
    """root на macOS/Linux, администратор на Windows (Npcap по умолчанию пускает на L2 только админов)."""
    if WIN:
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return not hasattr(os, "geteuid") or os.geteuid() == 0


# --- Windows: PowerShell как источник данных ---
# Вывод принудительно UTF-8 (иначе русские имена адаптеров зависят от кодовой страницы консоли);
# скрипт уходит -EncodedCommand — никаких проблем с кавычками.
_PS_UTF8 = "[Console]::OutputEncoding=[Text.Encoding]::UTF8; $ProgressPreference='SilentlyContinue'; "
_PS_INVENTORY = (
    "Get-NetAdapter | ForEach-Object { 'A|{0}|{1}|{2}|{3}|{4}|{5}|{6}' -f "
    "$_.Name,$_.Status,$_.MacAddress,$_.Virtual,$_.InterfaceGuid,$_.ifIndex,$_.InterfaceDescription };"
    "Get-NetIPAddress -AddressFamily IPv4 | ForEach-Object { '4|{0}|{1}|{2}' -f "
    "$_.InterfaceIndex,$_.IPAddress,$_.PrefixOrigin };"
    "Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |"
    "ForEach-Object { 'R|{0}|{1}|{2}' -f $_.ifIndex,$_.NextHop,($_.RouteMetric + $_.InterfaceMetric) }"
)
# {i} — фильтр по адаптеру (-InterfaceIndex N), остальное форматирование делает сам PowerShell
_PS_IPV6 = (
    "Get-NetRoute -AddressFamily IPv6 -DestinationPrefix '::/0'{i} -ErrorAction SilentlyContinue |"
    "ForEach-Object { 'R|{0}' -f $_.NextHop };"
    "Get-NetIPAddress -AddressFamily IPv6{i} -ErrorAction SilentlyContinue | ForEach-Object { 'A|{0}' -f $_.IPAddress };"
    "Get-DnsClientServerAddress -AddressFamily IPv6{i} -ErrorAction SilentlyContinue |"
    "ForEach-Object { 'D|{0}' -f ($_.ServerAddresses -join ',') }"
)
_INV = {"at": 0.0, "rows": []}       # инвентарь адаптеров: PowerShell стоит ~1 с, не дёргаем лишний раз


def _ps(script, timeout=20):
    try:
        enc = base64.b64encode((_PS_UTF8 + script).encode("utf-16-le")).decode("ascii")
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                            "-EncodedCommand", enc], capture_output=True, timeout=timeout)
        return r.stdout.decode("utf-8", "replace")
    except Exception:
        return ""


def _adapters():
    """[{alias, status, mac, virtual, guid, index, desc, ip4, dhcp, gw}] — адаптеры Windows (кэш 30 с).

    ip4 — адрес без 169.254.* (если есть), gw — NextHop default-маршрута с наименьшей метрикой.
    """
    if time.time() - _INV["at"] < 30:
        return _INV["rows"]
    rows, ip4, routes = [], {}, {}
    for line in _ps(_PS_INVENTORY).splitlines():
        p = [x.strip() for x in line.split("|")]
        if p[0] == "A" and len(p) >= 7:
            try:
                index = int(p[6])
            except ValueError:
                continue
            rows.append({"alias": p[1], "status": p[2], "mac": p[3], "virtual": p[4] == "True",
                         "guid": p[5], "index": index, "desc": p[7] if len(p) > 7 else "",
                         "ip4": None, "dhcp": False, "gw": None})
        elif p[0] == "4" and len(p) >= 3 and _IP_RE.fullmatch(p[2]):
            ip4.setdefault(p[1], []).append((p[2], p[3] == "Dhcp"))
        elif p[0] == "R" and len(p) >= 4 and _IP_RE.fullmatch(p[2]) and p[2] != "0.0.0.0":
            try:
                metric = int(p[3])
            except ValueError:
                continue
            if p[1] not in routes or metric < routes[p[1]][1]:
                routes[p[1]] = (p[2], metric)
    for a in rows:
        addrs = ip4.get(str(a["index"]), [])
        a["ip4"], a["dhcp"] = next(((ip, d) for ip, d in addrs if not ip.startswith("169.254.")),
                                   addrs[0] if addrs else (None, False))
        a["gw"] = routes.get(str(a["index"]), (None, 0))[0]
    _INV.update(at=time.time(), rows=rows)
    return rows


def _find_adapter(ifname):
    """Адаптер по имени ('Ethernet 3'), GUID ('{8402…}' / '8402…') или имени Npcap
    ('\\Device\\NPF_{8402…}'); None, если такого нет."""
    if not ifname:
        return None
    key = ifname.lower()
    npf = key.rsplit("\\", 1)[-1]
    for a in _adapters():
        guid = a["guid"].lower()
        if key in (a["alias"].lower(), guid, guid.strip("{}")) or npf == "npf_" + guid:
            return a
    return None


def _ifindex(ifname):
    a = _find_adapter(ifname) if ifname else None
    return a["index"] if a else None


def npcap_device(ifname):
    """Имя адаптера в Npcap: \\Device\\NPF_{InterfaceGuid} (GUID — NetCfgInstanceId адаптера)."""
    a = _find_adapter(ifname)
    if not a or not a["guid"]:
        live = ", ".join(f"{x['alias']} ({x['desc']})" for x in _adapters() if x["status"] == "Up") or "нет активных"
        raise NetworkError(f"адаптер «{ifname}» не найден — список: {live}")
    return "\\Device\\NPF_{" + a["guid"].strip("{}") + "}"


def _up_adapters():
    return [a for a in _adapters() if a["status"] == "Up" and a["ip4"]]


# --- интерфейсы ---
def iface_info(ifname):
    """(IPv4, MAC) интерфейса или (None, None)."""
    if WIN:
        a = _find_adapter(ifname)
        if not a:
            return None, None
        try:
            return a["ip4"], (mac_bytes(a["mac"]) if a["mac"] else None)
        except ValueError:
            return a["ip4"], None
    darwin = DARWIN
    try:
        cmd = ["ifconfig", ifname] if darwin else ["ip", "addr", "show", "dev", ifname]
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=5).stdout
    except Exception:
        return None, None
    ip = mac = None
    for line in out.splitlines():
        s = line.strip()
        if ip is None and s.startswith("inet "):
            ip = s.split()[1].split("/")[0]
        if mac is None and ((darwin and s.startswith("ether ")) or (not darwin and "link/ether" in s)):
            try:
                mac = mac_bytes(s.split()[1])
            except (ValueError, IndexError):
                pass
    return ip, mac


def ipv4_interfaces():
    """[(интерфейс, IPv4)] — только физические/активные, без VPN, loopback и мостов."""
    out, rows = "", []
    if WIN:
        # физические первыми; виртуальный берём, только если через него идёт default-маршрут
        # (Hyper-V с внешним коммутатором: адрес живёт на vEthernet, а не на самой сетевой)
        cands = [(a["alias"], a["ip4"], a["virtual"]) for a in _up_adapters() if not a["virtual"] or a["gw"]]
        return [r[:2] for r in sorted(cands, key=lambda r: r[2])]
    if DARWIN:
        # en0: flags=… / ether … / inet 192.168.1.3 … / status: active  — статус идёт ПОСЛЕ inet
        cur, active, inet = None, False, []
        for line in _run(["ifconfig", "-a"]).splitlines():
            if line and not line[0].isspace():
                if cur and active and inet and not _virtual(cur):
                    rows.append((cur, inet[0]))
                cur, active, inet = line.split(":")[0], False, []
                continue
            s = line.strip()
            if s == "status: active":
                active = True
            elif s.startswith("inet "):
                inet.append(s.split()[1])
        if cur and active and inet and not _virtual(cur):
            rows.append((cur, inet[0]))
    else:
        out = _run(["ip", "-o", "-4", "addr", "show"])
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 4 and parts[2] == "inet" and not _virtual(parts[1]):
                rows.append((parts[1], parts[3].split("/")[0]))
    return rows


def _dhcp_router(ifname):
    if WIN:
        a = _find_adapter(ifname)
        return a["gw"] if a and a["dhcp"] else None
    if not DARWIN:
        return None
    gw = _run(["ipconfig", "getoption", ifname, "router"], timeout=3).strip()
    return gw if gw and _IP_RE.fullmatch(gw) else None


def _route_gateway(ifname):
    """Шлюз из таблицы маршрутов для интерфейса; None, если default идёт мимо него (VPN)."""
    if WIN:
        a = _find_adapter(ifname)
        return a["gw"] if a else None
    if DARWIN:
        # default            192.168.1.1        UGScIg                en0
        # default            link#21            UCSg                utun4      <- не IP
        for line in _run(["netstat", "-rn", "-f", "inet"]).splitlines():
            p = line.split()
            if len(p) >= 4 and p[0] == "default" and p[-1] == ifname and _IP_RE.fullmatch(p[1]):
                return p[1]
        return None
    # default via 192.168.1.1 dev wlan0 proto dhcp ...  |  default dev wlan0 scope link
    for line in _run(["ip", "-4", "route", "show", "default"]).splitlines():
        p = line.split()
        if "dev" in p and p[p.index("dev") + 1] == ifname:
            return p[p.index("via") + 1] if "via" in p else None
    return None


def lan_interface(explicit=None):
    """(интерфейс, наш IPv4, шлюз IPv4) — локалка в обход VPN.

    explicit: взять этот интерфейс (шлюз — из DHCP/маршрута, иначе caller пусть даст --gateway).
    """
    if explicit:
        ip, _ = iface_info(explicit)
        if not ip:
            raise NetworkError(f"у {explicit} нет IPv4 — интерфейс выключен?")
        return explicit, ip, _dhcp_router(explicit) or _route_gateway(explicit)
    cands = ipv4_interfaces()
    if DARWIN:
        # сначала тот, у кого DHCP выдал шлюз: это и есть настоящая локалка при VPN
        for ifname, ip in cands:
            gw = _dhcp_router(ifname)
            if gw:
                return ifname, ip, gw
    for ifname, ip in cands:
        gw = _route_gateway(ifname)
        if gw:
            return ifname, ip, gw
    hint = "ifconfig -a" if DARWIN else ("Get-NetAdapter" if WIN else "ip -4 addr")
    raise NetworkError("не нашёл локальную сеть (возможно, VPN) — укажи --interface <имя> [--gateway <ip>]; "
                       "список: " + hint)


# --- соседи ---
# Windows arp -a: заголовок «Интерфейс: 192.168.1.2 --- 0xf» (0xf = индекс интерфейса, слово переведено
# может быть), затем строки «192.168.1.1  d4-b7-09-f2-cb-e6  динамический»
_ARP_IF = re.compile(r"((?:\d{1,3}\.){3}\d{1,3})\s+-+\s+0x([0-9a-fA-F]+)")
_ARP_ROW = re.compile(r"^\s*((?:\d{1,3}\.){3}\d{1,3})\s+((?:[0-9A-Fa-f]{2}-){5}[0-9A-Fa-f]{2})")


def _arp_table(text=None):
    """[(ip, mac, ifindex|None)] из вывода arp -a без broadcast/multicast. Чистая функция —
    text подставляют тесты (русская и английская локали различаются только переведённым словом)."""
    rows, index = [], None
    for line in (_run(["arp", "-a"], timeout=4) if text is None else text).splitlines():
        m = _ARP_IF.search(line)
        if m:
            index = int(m.group(2), 16)
            continue
        m = _ARP_ROW.match(line)
        if not m:
            continue
        try:
            mac = mac_bytes(m.group(2))
        except ValueError:
            continue
        if not mac[0] & 1:
            rows.append((m.group(1), mac, index))
    return rows


def _arp_lookup(ip, ifname=None):
    """MAC соседа из ARP-таблицы или None; (incomplete)/FAILED — не MAC."""
    if WIN:
        index = _ifindex(ifname)
        return next((mac for i, mac, k in _arp_table() if i == ip and (index is None or k in (None, index))),
                    None)
    if DARWIN:
        # ? (192.168.1.1) at d4:b7:9:f2:cb:e6 on en0 ifscope [ethernet]
        out = _run(["arp", "-n", ip], timeout=3)
        m, line = _MAC_RE.search(out), out
        if m and " on " in line:
            on = line.split(" on ", 1)[1].split()[0]
            if ifname and on != ifname:
                return None
            return mac_bytes(m.group(1))
        return None
    # 192.168.1.1 dev wlan0 lladdr d4:b7:9:f2:cb:e6 REACHABLE
    out = _run(["ip", "neigh", "show", ip], timeout=3)
    m = _MAC_RE.search(out)
    if not m:
        # ? (192.168.1.1) at d4:b7:9:f2:cb:e6 [ether] on wlan0
        out = _run(["arp", "-n", ip], timeout=3)
        m = _MAC_RE.search(out)
    if m and (not ifname or ("dev " + ifname) in out or (" on " + ifname) in out):
        return mac_bytes(m.group(1))
    return None


def _ping(ip):
    if WIN:
        cmd = ["ping", "-n", "1", "-w", "300", ip]
    else:
        cmd = ["ping", "-c", "1", "-W", "300" if DARWIN else "1", "-t", "2" if DARWIN else "1", ip]
    try:
        subprocess.run(cmd, capture_output=True, timeout=3)
    except Exception:
        pass


def resolve_mac(ip, ifname=None):
    """MAC соседа; если записи в ARP нет — пингуем и ждём (DHCP-кэш прогревается)."""
    _ping(ip)
    for _ in range(6):
        mac = _arp_lookup(ip, ifname)
        if mac:
            return mac
        time.sleep(0.4)
    return None


def neighbors(prefix=YANDEX_MAC, ifname=None):
    """[(ip, mac)] из ARP-таблицы с нужным префиксом MAC (по умолчанию — Яндекс)."""
    rows = []
    if WIN:
        index = _ifindex(ifname)
        rows = [(ip, mac) for ip, mac, k in _arp_table() if index is None or k in (None, index)]
    elif DARWIN:
        # ? (192.168.1.50) at b8:87:6e:12:34:56 on en0 ifscope [ethernet]
        for line in _run(["arp", "-an"], timeout=4).splitlines():
            mip, mm = _IP_RE.search(line), _MAC_RE.search(line)
            if not (mip and mm) or " on " not in line:
                continue
            on = line.split(" on ", 1)[1].split()[0]
            if ifname and on != ifname:
                continue
            rows.append((mip.group(1), mac_bytes(mm.group(1))))
    else:
        # 192.168.1.50 dev wlan0 lladdr b8:87:6e:12:34:56 REACHABLE|STALE|DELAY|PERMANENT
        for line in _run(["ip", "neigh", "show"], timeout=4).splitlines():
            p = line.split()
            if len(p) < 5 or p[3] != "lladdr":
                continue
            if ifname and (len(p) < 3 or p[2] != ifname):
                continue
            try:
                rows.append((p[0], mac_bytes(p[4])))
            except ValueError:
                pass
    return sorted({(ip, m) for ip, m in rows if m.startswith(prefix)})


def ping_sweep(ip, workers=128):
    """Прогреваем ARP: пингуем все адреса своей /24 (как check.sh)."""
    net = ip.rsplit(".", 1)[0]
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        list(ex.map(_ping, (f"{net}.{i}" for i in range(1, 255))))


def _ipv6_info(ifname=None):
    """{'routes': […], 'addrs': […], 'dns': […]} — маршруты ::/0, адреса и DNS-серверы IPv6
    адаптера (Windows); без ifname — всех адаптеров."""
    index = _ifindex(ifname)
    out = _ps(_PS_IPV6.replace("{i}", f" -InterfaceIndex {index}" if index else ""))
    info = {"routes": [], "addrs": [], "dns": []}
    for line in out.splitlines():
        kind, _, val = line.partition("|")
        if kind == "R" and val:
            info["routes"].append(val.split("%")[0])
        elif kind == "A" and val:
            info["addrs"].append(val.split("%")[0])
        elif kind == "D":
            info["dns"] += [s for s in val.split(",") if s]
    return info


def has_global_ipv6(ifname):
    """Есть ли у интерфейса глобальный IPv6 (не fe80::) — по нему колонка может обойти стенд."""
    if WIN:
        return any(not a.lower().startswith("fe80:") and a != "::1" for a in _ipv6_info(ifname)["addrs"])
    if DARWIN:
        return any("inet6" in l and "fe80::" not in l for l in _run(["ifconfig", ifname, "inet6"]).splitlines())
    return bool(_run(["ip", "-6", "addr", "show", "dev", ifname, "scope", "global"]).strip())


def ipv6_dns_servers(ifname=None):
    """IPv6-DNS, которые роутер раздал в этой сети (RDNSS/DHCPv6). По ним колонка тоже может уйти мимо стенда.
    ifname (Windows): только этот адаптер — иначе в список попадают DNS виртуальных адаптеров."""
    if WIN:
        # fec0:0:0:ffff::1-3 — заглушки Windows «DNS не задан», не настоящие серверы
        return sorted({s for s in _ipv6_info(ifname)["dns"] if ":" in s and not s.lower().startswith("fec0:")})
    out = _run(["scutil", "--dns"]) if DARWIN else ""
    servers = re.findall(r"nameserver\[\d+\]\s*:\s*([0-9a-fA-F:]+%?\S*)", out)
    if not DARWIN:
        try:
            with open("/etc/resolv.conf", encoding="utf-8") as f:
                servers = [l.split()[1] for l in f if l.startswith("nameserver")]
        except OSError:
            servers = []
    return sorted({s for s in servers if ":" in s})


def ipv6_router(ifname):
    """Link-local IPv6-адрес маршрутизатора этой сети (обычно fe80::1) или None, если IPv6 нет."""
    if WIN:
        return next((r for r in _ipv6_info(ifname)["routes"] if ":" in r and r != "::"), None)
    if DARWIN:
        # fe80::1%en0 if=en0, flags=OT, pref=medium, expire=28m58s
        for line in _run(["ndp", "-rn"]).splitlines():
            m = re.match(r"([0-9A-Fa-f:]+)%(\S+)\s+if=(\S+?)[,\s]", line)
            if m and m.group(3) == ifname and m.group(1) != "fe80::":
                return m.group(1)
        return None
    # default via fe80::1 dev wlan0 proto ra metric 1024
    for line in _run(["ip", "-6", "route", "show", "default"]).splitlines():
        p = line.split()
        if "via" in p and "dev" in p and p[p.index("dev") + 1] == ifname:
            return p[p.index("via") + 1].split("%")[0]
    return None


def _ndp_lookup(addr6, ifname):
    if WIN:
        index = _ifindex(ifname)
        out = _ps("Get-NetNeighbor -AddressFamily IPv6 -IPAddress '%s' -ErrorAction SilentlyContinue |"
                  "ForEach-Object { '{0}|{1}|{2}' -f $_.LinkLayerAddress,$_.State,$_.InterfaceIndex }" % addr6)
        for line in out.splitlines():
            p = [x.strip() for x in line.split("|")]
            if len(p) != 3 or p[1] in ("Incomplete", "Unreachable", ""):
                continue
            try:
                if index and p[2] and int(p[2]) != index:
                    continue
                return mac_bytes(p[0])
            except ValueError:
                continue
        return None
    if DARWIN:
        # fe80::1%en0   d4:b7:9:f2:cb:e6   en0 13s   R  R      (incomplete) — не MAC
        for line in _run(["ndp", "-an"]).splitlines():
            p = line.split()
            if len(p) >= 3 and p[0].split("%")[0] == addr6 and p[2] == ifname and "(incomplete)" not in line:
                try:
                    return mac_bytes(p[1])
                except (ValueError, IndexError):
                    pass
        return None
    # fe80::1 dev wlan0 lladdr d4:b7:9:f2:cb:e6 router REACHABLE
    m = _MAC_RE.search(_run(["ip", "-6", "neigh", "show", addr6]))
    return mac_bytes(m.group(1)) if m else None


def ndp_mac(addr6, ifname):
    """MAC IPv6-маршрутизатора; если записи в NDP нет — пингуем его и ждём."""
    if WIN:
        index = _ifindex(ifname)
        cmd = ["ping", "-6", "-n", "1", "-w", "500", addr6 + (f"%{index}" if index else "")]
    elif DARWIN:
        cmd = ["ping6", "-c", "1", "-i", "1", f"{addr6}%{ifname}"]
    else:
        cmd = ["ping", "-6", "-c", "1", "-W", "1", addr6]
    try:
        subprocess.run(cmd, capture_output=True, timeout=3)
    except Exception:
        pass
    for _ in range(6):
        mac = _ndp_lookup(addr6, ifname)
        if mac:
            return mac
        time.sleep(0.4)
    return None


def port_open(ip, port, timeout=0.6):
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def busy_ports(ports, udp=(53,), host="0.0.0.0"):
    """([занятые TCP], [занятые UDP]) на адресе host; порт, который нельзя занять без root, не считается занятым.
    На Windows привилегированных портов нет: не смог занять — значит занят (53 часто держит ICS/DNS-клиент)."""
    def probe(port, socktype):
        s = socket.socket(socket.AF_INET, socktype)
        try:
            s.bind((host, port))
            return False
        except OSError as e:
            if getattr(e, "winerror", None):
                return True
            return e.errno not in (errno.EACCES, errno.EPERM)
        finally:
            s.close()
    tcp = [p for p in ports if probe(p, socket.SOCK_STREAM)]
    udpl = [p for p in udp if probe(p, socket.SOCK_DGRAM)]
    return tcp, udpl
