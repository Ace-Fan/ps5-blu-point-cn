#!/usr/bin/env python3
"""
PS5 DHCPv6 工具的跨平台网络抽象层。

Works on Linux, macOS and Windows, on any network interface and any IPv4/IPv6
subnet.  No hardcoded 10.77.0.x addresses are required:

  * 网卡自动识别（默认路由网卡，或 --iface / --ifindex）
  * Target PS5 IPv4 discovery from NDP/ARP neighbour tables (EUI-64 or MAC),
    with optional --arp-scan 兜底 and --target-ip override
  * RA 前缀取自网卡真实 IPv6 前缀（或 --ra-prefix）
  * Router LAN mode (same L2 domain through a router's switch) and routed mode
    经 DHCPv6 Relay-Forward / Relay-Reply (RFC 8415)

All of the legacy helper names (resolve_interface, create_socket, send_ra,
send_pkt, wait_msg, ping_alive, ...) are kept for backwards compatibility with
poc.py / vuln_test.py / exploit.py.
"""

import errno
import ipaddress
import os
import re
import select
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time

IS_WINDOWS = sys.platform == 'win32'
IS_MACOS = sys.platform == 'darwin'
IS_LINUX = sys.platform.startswith('linux')

# ─── DHCPv6 常量 ─────────────────────────────────────────────

DHCP6_SOLICIT   = 1
DHCP6_ADVERTISE = 2
DHCP6_REQUEST   = 3
DHCP6_RELAY_FORW = 12
DHCP6_RELAY_REPL = 13
DHCP6_RECONFIGURE = 11
DHCP6_REPLY     = 7
DHCP6_RELEASE   = 8

OPT_CLIENTID    = 1
OPT_SERVERID    = 2
OPT_IA_NA       = 3
OPT_IA_ADDR     = 5
OPT_STATUS      = 13
OPT_DNS_SERVERS = 23
OPT_CLIENT_LINKLAYER_ADDR = 9
OPT_RELAY_MSG   = 12

DHCP6_CLIENT_PORT = 546
DHCP6_SERVER_PORT = 547

MSG_NAMES = {
    1: 'Solicit', 2: 'Advertise', 3: 'Request', 5: 'Renew',
    6: 'Rebind', 7: 'Reply', 8: 'Release', 11: 'Reconfigure',
    12: 'Relay-Forward', 13: 'Relay-Reply',
}

# ─── 全局状态 ─────────────────────────────────────────────────

VERBOSE = False
_ifindex = None
_ifname = None
_scopeid = None
_mac = None
_ipv4 = None
_prefixlen = None
_ipv6_ll = None
_ipv6_prefixes = []
_gateway = None
_target_ip = None
_target_ip_explicit = False
_ra_prefix = None
_router_lifetime = 1800
_relay_ctx = None
_relay_mode = False
_ra_count = 0


def is_admin():
    """当前进程是否具备管理员（Windows）/ root（Linux、macOS）权限。"""
    if IS_WINDOWS:
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return True
    try:
        return os.geteuid() == 0
    except AttributeError:
        return True


def _shell_execute_runas(exe, params, cwd):
    """通过 UAC 以管理员身份启动进程；成功返回 True。"""
    import ctypes
    rc = ctypes.windll.shell32.ShellExecuteW(None, 'runas', exe, params,
                                              cwd, 1)
    return rc > 32


def ensure_admin(skip_elevation=False):
    """Windows 下非管理员时通过 UAC 自动重新以管理员身份启动自身。

    返回 True  —— 已是管理员（或是非 Windows / 主动跳过提权）；
    返回 None  —— 已在新弹出的管理员窗口中启动，当前进程应直接退出（exit 0）；
    返回 False —— 用户取消了 UAC 提权或启动失败。
    """
    if not IS_WINDOWS:
        if is_admin() or skip_elevation:
            return True
        print('  [*] 需要 ROOT 权限才能发送原始 ICMPv6 报文（当前用户：%s）。'
              % (os.environ.get('USER') or os.environ.get('LOGNAME') or 'unknown'),
              flush=True)
        return False
    if is_admin():
        return True
    if skip_elevation or os.environ.get('PS5JAIL_ELEVATED') == '1':
        return True
    exe = sys.executable
    if getattr(sys, 'frozen', False):
        params = subprocess.list2cmdline(sys.argv[1:])
    else:
        params = subprocess.list2cmdline(
            [os.path.abspath(sys.argv[0])] + sys.argv[1:])
    print('  [*] 需要管理员权限，正在申请 UAC 提权（请在弹出的窗口点「是」）...',
          flush=True)
    os.environ['PS5JAIL_ELEVATED'] = '1'
    try:
        ok = _shell_execute_runas(exe, params, os.getcwd())
    except Exception:
        ok = False
    if not ok:
        os.environ.pop('PS5JAIL_ELEVATED', None)
        return False
    return None


def ensure_windows_firewall(port=547, timeout=8):
    """确保 Windows 防火墙放行入站 UDP port（PS5 的 DHCPv6 Solicit 需能到达本机）。"""
    if not IS_WINDOWS:
        return True
    if os.environ.get('PS5JAIL_FW_OK') == '1':
        return True
    rule = 'PS5Jail DHCPv6 UDP %d' % port
    try:
        r = subprocess.run(
            ['netsh', 'advfirewall', 'firewall', 'show', 'rule',
             'name=' + rule],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=timeout)
        if r.returncode != 0:
            r = subprocess.run(
                ['netsh', 'advfirewall', 'firewall', 'add', 'rule',
                 'name=' + rule, 'dir=in', 'action=allow',
                 'protocol=udp', 'localport=%d' % port, 'profile=any'],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                timeout=timeout)
            if r.returncode != 0:
                print('  [!] 未能自动添加 Windows 防火墙放行规则（入站 UDP %d）；'
                      '若长时间没有「收到 Solicit」，请允许 python.exe 通过防火墙'
                      '或手动添加该规则' % port, flush=True)
                return False
            print('  [NET] 已在 Windows 防火墙放行入站 UDP %d（PS5 的 Solicit）' % port,
                  flush=True)
    except Exception as e:
        print('  [!] 配置 Windows 防火墙规则失败：%s' % e, flush=True)
        return False
    os.environ['PS5JAIL_FW_OK'] = '1'
    return True


def vprint(*args, **kwargs):
    if VERBOSE:
        print(*args, **kwargs)


def dhcp6_option(opt_type, data):
    return struct.pack('>HH', opt_type, len(data)) + data


def dhcp6_msg(msg_type, txid, options):
    return bytes([msg_type]) + txid[:3] + options


def server_duid():
    return (b'\x00\x01\x00\x01'
            b'\x18\x00\x05\x00'
            b'\xDE\xAD\xBE\xEF\xCA\xFE')


def extract_iaid(ia_na):
    return ia_na[:4] if ia_na and len(ia_na) >= 4 else b'\x00\x00\x00\x01'


def parse_dhcp6(data):
    if len(data) < 4:
        return None, None, {}
    opts = {}
    off = 4
    while off + 4 <= len(data):
        ot, ol = struct.unpack('>HH', data[off:off + 4])
        off += 4
        if off + ol > len(data):
            break
        opts[ot] = data[off:off + ol]
        off += ol
    return data[0], data[1:4], opts


def _run(cmd, timeout=5):
    try:
        return subprocess.run(cmd, capture_output=True, text=True,
                              timeout=timeout).stdout
    except Exception:
        return ''


def _norm_mac(s):
    if not s:
        return None
    s = s.strip().lower().replace('-', ':').replace(' ', '')
    parts = s.split(':')
    # macOS 的 arp/ndp 省略前导零（如 0:5c:c2:e6:55:d3）
    if len(parts) == 6 and all(1 <= len(p) <= 2 and
                               all(c in '0123456789abcdef' for c in p)
                               for p in parts):
        return ':'.join(p.zfill(2) for p in parts)
    return None


def _mac_from_eui64(ipv6):
    """Derive an EUI-64 MAC from an IPv6 interface identifier, if possible."""
    try:
        raw = socket.inet_pton(socket.AF_INET6, ipv6.split('%')[0])
    except Exception:
        return None
    iid = raw[8:16]
    if iid[3:5] != b'\xff\xfe':
        return None
    mac = bytearray(iid[0:3] + iid[5:8])
    mac[0] ^= 0x02
    return ':'.join(f'{b:02x}' for b in mac)


def _netmask_to_prefix(mask):
    try:
        return ipaddress.IPv4Network(f'0.0.0.0/{mask}').prefixlen
    except Exception:
        return 24


def _prefix_from_ipv6(cidr):
    try:
        net = ipaddress.IPv6Network(cidr, strict=False)
        if net.prefixlen == 128:
            return None
        return f'{net.network_address}/{net.prefixlen}'
    except Exception:
        return None


# ─── 网卡发现 ─────────────────────────────────────────

def list_interfaces(include_down=False):
    """返回描述本机网卡的字典列表；include_down=True 时包含未连接/禁用的网卡。"""
    out = []
    try:
        idx_by_name = {name: idx for idx, name in socket.if_nameindex()}
    except Exception:
        idx_by_name = {}

    if IS_MACOS:
        text = _run(['ifconfig', '-a'])
        cur = None
        for line in text.splitlines():
            m = re.match(r'^([A-Za-z0-9_.]+):\s+flags=([^<]*)<([^>]*)>', line)
            if m:
                name = m.group(1)
                active = ('UP' in m.group(3) and name != 'lo0')
                cur = {'name': name, 'index': idx_by_name.get(name),
                       'ipv4': None, 'prefixlen': None, 'mac': None,
                       'link_local': None, 'ipv6_prefixes': [],
                       'active': active}
                if active:
                    out.append(cur)
                continue
            if cur is None:
                continue
            if line.strip().startswith('status:') and 'active' not in line:
                cur['active'] = False
                if cur in out:
                    out.remove(cur)
                continue
            if not cur['active']:
                continue
            m = re.search(r'\bether\s+([0-9a-fA-F:]+)', line)
            if m:
                cur['mac'] = _norm_mac(m.group(1))
            m = re.search(r'\binet\s+(\d+\.\d+\.\d+\.\d+)\s+netmask\s+(0x[0-9a-fA-F]+)', line)
            if m:
                cur['ipv4'] = m.group(1)
                cur['prefixlen'] = _netmask_to_prefix(int(m.group(2), 16))
            m = re.search(r'\binet6\s+([0-9a-fA-F:]+)(?:%[^\s]+)?\s+prefixlen\s+(\d+)', line)
            if m:
                addr, plen = m.group(1), int(m.group(2))
                if addr.lower().startswith('fe80'):
                    cur['link_local'] = addr
                else:
                    p = _prefix_from_ipv6(f'{addr}/{plen}')
                    if p and p not in cur['ipv6_prefixes']:
                        cur['ipv6_prefixes'].append(p)
    elif IS_LINUX:
        for name, idx in idx_by_name.items():
            if name == 'lo':
                continue
            try:
                with open(f'/sys/class/net/{name}/operstate') as f:
                    active = f.read().strip() == 'up'
            except OSError:
                active = False
            if not active:
                continue
            info = {'name': name, 'index': idx, 'ipv4': None,
                    'prefixlen': None, 'mac': None, 'link_local': None,
                    'ipv6_prefixes': [], 'active': True}
            try:
                with open(f'/sys/class/net/{name}/address') as f:
                    info['mac'] = _norm_mac(f.read())
            except OSError:
                pass
            text = _run(['ip', '-o', 'addr', 'show', 'dev', name])
            for line in text.splitlines():
                parts = line.split()
                for i, tok in enumerate(parts):
                    if tok in ('inet', 'inet6') and i + 1 < len(parts):
                        cidr = parts[i + 1]
                        if tok == 'inet':
                            ip, _, plen = cidr.partition('/')
                            info['ipv4'] = ip
                            info['prefixlen'] = int(plen) if plen else 24
                        else:
                            ip, _, plen = cidr.partition('/')
                            if ip.lower().startswith('fe80'):
                                info['link_local'] = ip.split('%')[0]
                            else:
                                p = _prefix_from_ipv6(cidr.split('%')[0])
                                if p and p not in info['ipv6_prefixes']:
                                    info['ipv6_prefixes'].append(p)
            out.append(info)
    elif IS_WINDOWS:
        status_filter = '' if include_down else ' | Where-Object Status -eq Up'
        ps = (
            'Get-NetAdapter' + status_filter + ' | ForEach-Object { '
            '$a=$_; $ipv4=(Get-NetIPAddress -InterfaceIndex $a.InterfaceIndex '
            '-AddressFamily IPv4 -ErrorAction SilentlyContinue | '
            'Select-Object -First 1); '
            '$ipv6=(Get-NetIPAddress -InterfaceIndex $a.InterfaceIndex '
            '-AddressFamily IPv6 -ErrorAction SilentlyContinue); '
            '[PSCustomObject]@{Name=$a.Name;Index=$a.InterfaceIndex;'
            'Mac=$a.MacAddress;IPv4=$ipv4.IPAddress;'
            'Prefix=$ipv4.PrefixLength;IPv6=@($ipv6.IPAddress);'
            'Status=$a.Status;Media=$a.MediaConnectionState} } '
            '| ConvertTo-Json -Compress'
        )
        text = _run(['powershell', '-Command', ps], timeout=10)
        try:
            import json
            data = json.loads(text) if text.strip() else []
            if isinstance(data, dict):
                data = [data]
            for d in data:
                ll = None
                prefixes = []
                for addr in d.get('IPv6') or []:
                    if addr.lower().startswith('fe80'):
                        ll = addr.split('%')[0]
                    else:
                        p = _prefix_from_ipv6(f'{addr}/64')
                        if p and p not in prefixes:
                            prefixes.append(p)
                status = d.get('Status') or ''
                media = d.get('Media') or ''
                out.append({
                    'name': d.get('Name'), 'index': d.get('Index'),
                    'ipv4': d.get('IPv4'), 'prefixlen': d.get('Prefix'),
                    'mac': _norm_mac(d.get('Mac')), 'link_local': ll,
                    'ipv6_prefixes': prefixes,
                    'active': status.lower() == 'up',
                    'status': status, 'media': media,
                })
        except Exception:
            pass
    return out


def get_default_gateway():
    """返回默认路由的（网卡名, IPv4 网关）。"""
    global _gateway
    if IS_MACOS:
        text = _run(['route', '-n', 'get', 'default'])
        iface = gw = None
        for line in text.splitlines():
            m = re.match(r'\s*gateway:\s*(\S+)', line)
            if m:
                gw = m.group(1)
            m = re.match(r'\s*interface:\s*(\S+)', line)
            if m:
                iface = m.group(1)
        if iface and gw:
            _gateway = (iface, gw)
            return _gateway
    elif IS_LINUX:
        text = _run(['ip', 'route', 'show', 'default'])
        m = re.search(r'default via (\S+) dev (\S+)', text)
        if m:
            _gateway = (m.group(2), m.group(1))
            return _gateway
    elif IS_WINDOWS:
        ps = ('$r=Get-NetRoute -DestinationPrefix "0.0.0.0/0" | '
              'Sort-Object RouteMetric | Select-Object -First 1; '
              '"$($r.InterfaceIndex) $($r.NextHop)"')
        parts = _run(['powershell', '-Command', ps]).strip().split()
        if len(parts) >= 2:
            try:
                idx = int(parts[0])
                name = _run(['powershell', '-Command',
                             f'(Get-NetAdapter -InterfaceIndex {idx}).Name']).strip()
                _gateway = (name, parts[1])
                return _gateway
            except ValueError:
                pass
    return (None, None)


_WIRELESS_KEYS = ('wi-fi', 'wifi', 'wlan', 'wireless', '无线')
_VIRTUAL_KEYS = ('vethernet', 'virtual', 'vmware', 'vmnet', 'virtualbox',
                 'hyper-v', 'loopback', 'bluetooth', 'zerotier', 'tailscale',
                 'wsl', 'docker', 'npcap')


def _is_wireless_iface(info):
    nm = (info.get('name') or '').lower()
    return any(k in nm for k in _WIRELESS_KEYS)


def _is_virtual_iface(info):
    nm = (info.get('name') or '').lower()
    return any(k in nm for k in _VIRTUAL_KEYS)


def auto_select_interface(target_ip=None):
    """选择能够到达 target_ip 的网卡，否则选择默认路由网卡。"""
    ifaces = [i for i in list_interfaces() if i.get('active', True)]
    if not ifaces:
        return None
    if target_ip:
        try:
            tip = ipaddress.IPv4Address(target_ip)
            matches = []
            for i in ifaces:
                if i['ipv4'] and i['prefixlen']:
                    try:
                        if tip in ipaddress.IPv4Network(
                                f"{i['ipv4']}/{i['prefixlen']}", strict=False):
                            matches.append(i)
                    except ValueError:
                        pass
            if matches:
                gw_iface, _ = get_default_gateway()
                # 多个网卡处于同一网段时（例如直连线和 Wi-Fi 都是 192.168.0.x），
                # 优先选有线物理网卡（避开 Wi-Fi），其次非默认路由网卡。
                gw_iface, _ = get_default_gateway()
                ordered = []
                for i in matches:
                    if not _is_wireless_iface(i) and i['name'] != gw_iface:
                        ordered.append(i)
                for i in matches:
                    if not _is_wireless_iface(i) and i not in ordered:
                        ordered.append(i)
                for i in matches:
                    if i['name'] != gw_iface and i not in ordered:
                        ordered.append(i)
                for i in matches:
                    if i not in ordered:
                        ordered.append(i)
                return ordered[0]
        except ValueError:
            pass
    # 还不知道 PS5 IP 时：直连场景优先有 IPv4 的有线物理网卡
    # （非默认路由优先，避开 Wi-Fi 与虚拟网卡）。
    gw_iface, _ = get_default_gateway()
    wired = [i for i in ifaces
             if i.get('ipv4') and not _is_wireless_iface(i)
             and not _is_virtual_iface(i)]
    non_gw = [i for i in wired if not gw_iface or i['name'] != gw_iface]
    if non_gw:
        return non_gw[0]
    for i in ifaces:
        if gw_iface and i['name'] == gw_iface and i['ipv4']:
            return i
    if wired:
        return wired[0]
    for i in ifaces:
        if i['ipv4'] and not i['name'].startswith(('utun', 'awdl', 'llw', 'bridge')):
            return i
    return ifaces[0]


def show_interface_brief(target_ip):
    """启动时常驻程序调用：列出活动网卡并显示按目标 IP 自动选中的网卡。"""
    try:
        ifaces = [i for i in list_interfaces() if i.get('active', True)]
        if not ifaces:
            print('  [NET] 未发现活动网卡（请检查网线/IPv6 是否启用）', flush=True)
            return
        print('  [NET] 活动网卡：', flush=True)
        for i in ifaces:
            print('    - %-14s idx=%-4s IPv4=%s/%s LL6=%s' % (
                i.get('name'), i.get('index'), i.get('ipv4') or '-',
                i.get('prefixlen') or '-', i.get('link_local') or '-'), flush=True)
        chosen = auto_select_interface(target_ip)
        if chosen:
            print('  [NET]  auto 将使用：%s（idx=%s，IPv4=%s/%s）' % (
                chosen.get('name'), chosen.get('index'),
                chosen.get('ipv4') or '-', chosen.get('prefixlen') or '-'),
                flush=True)
        else:
            print('  [NET] auto 未选中任何网卡，请用 --iface/--ifindex 指定',
                  flush=True)
    except Exception as e:
        print('  [NET] 网卡自检失败：%s' % e, flush=True)


def resolve_interface(iface='auto', ifindex=None):
    """启动时解析一次网卡名称/索引。

    `iface='auto'` (the 默认) picks the 默认-route interface with an
    IPv4 address, so the tool works on any machine without knowing eth0/en0.
    """
    global _ifindex, _ifname, _scopeid
    global _mac, _ipv4, _prefixlen, _ipv6_ll, _ipv6_prefixes

    if iface in (None, '', 'auto'):
        selected = auto_select_interface(_target_ip)
        if selected:
            iface = selected['name']
            _ifindex = selected['index']
            _ifname = selected['name']
            _mac = (bytes.fromhex(selected['mac'].replace(':', ''))
                    if selected['mac'] else None)
            _ipv4 = selected['ipv4']
            _prefixlen = selected['prefixlen']
            _ipv6_ll = selected['link_local']
            _ipv6_prefixes = list(selected['ipv6_prefixes'])
        else:
            gw_iface, _ = get_default_gateway()
            iface = gw_iface or ('Ethernet' if IS_WINDOWS else 'eth0')
    else:
        selected = None

    if IS_WINDOWS:
        if ifindex is not None:
            _ifindex = ifindex
            try:
                name = _run(['powershell', '-Command',
                             f'(Get-NetAdapter | Where-Object InterfaceIndex '
                             f'-eq {ifindex}).Name']).strip()
                _ifname = name or iface
            except Exception:
                _ifname = iface
        elif selected is None:
            _ifname = iface
            try:
                idx = _run(['powershell', '-Command',
                            f'(Get-NetAdapter -Name "{iface}").InterfaceIndex']).strip()
                _ifindex = int(idx) if idx else None
            except ValueError:
                _ifindex = None
            if _ifindex is None:
                try:
                    _ifindex = socket.if_nametoindex(iface)
                except OSError:
                    try:
                        _ifindex = int(iface)
                    except ValueError:
                        print(f'[-] 无法解析网卡 "{iface}".')
                        print('    请使用 --iface auto 或 --ifindex N（来自 Get-NetAdapter）。')
                        sys.exit(1)
        _scopeid = _resolve_scopeid_windows()
    else:
        _ifname = iface
        if selected is None or _ifindex is None:
            try:
                _ifindex = socket.if_nametoindex(iface)
            except OSError:
                try:
                    _ifindex = int(iface)
                    _ifname = socket.if_indextoname(_ifindex)
                except (OSError, ValueError):
                    print(f'[-] 无法解析网卡 "{iface}".')
                    print('    请使用 --iface auto（或 --list-ifaces 查看可用网卡）。')
                    sys.exit(1)
        _scopeid = _ifindex

    if selected is None:
        _mac = get_mac_address()
        _ipv6_ll = get_interface_ipv6()
        info = get_interface_ipv4_info()
        _ipv4, _prefixlen = info
        _ipv6_prefixes = get_interface_ipv6_prefixes()

    if IS_WINDOWS:
        print(f'  [*] 网卡：{_ifname}（索引={_ifindex}，scopeid={_scopeid}）')
        if _scopeid != _ifindex:
            print(f'  [*] 注意：IPv6 scope ID（{_scopeid}）与适配器索引（{_ifindex}）不同'
                  f' —— 套接字将使用 scope ID')
    else:
        print(f'  [*] 网卡：{_ifname}（索引={_ifindex}）')
    if _ipv4:
        print(f'  [*] 本机 IPv4：{_ipv4}/{_prefixlen}')
    if _ipv6_ll:
        vprint(f'  [NET] 链路本地 IPv6：{_ipv6_ll}')
    else:
        vprint(f'  [NET] 在以下网卡上未找到链路本地 IPv6：{_ifname}')
    if _ipv6_prefixes:
        vprint(f'  [NET] IPv6 前缀：{", ".join(_ipv6_prefixes)}')
    return _ifindex


def _resolve_scopeid_windows():
    global _scopeid
    for query in [
        f'Get-NetIPAddress -InterfaceIndex {_ifindex} -AddressFamily IPv6 '
        f'| Where-Object {{ $_.PrefixOrigin -eq "WellKnown" }}',
        f'Get-NetIPAddress -InterfaceAlias "{_ifname}" -AddressFamily IPv6 '
        f'| Where-Object {{ $_.PrefixOrigin -eq "WellKnown" }}'
    ]:
        addr = _run(['powershell', '-Command', f'({query}).IPAddress']).strip().split('\n')[0].strip()
        if addr and '%' in addr:
            try:
                _scopeid = int(addr.split('%')[1])
                return _scopeid
            except ValueError:
                pass
    val = _run(['powershell', '-Command',
                f'(Get-NetIPInterface -InterfaceIndex {_ifindex} '
                f'-AddressFamily IPv6).ifIndex']).strip()
    if val.isdigit():
        _scopeid = int(val)
        return _scopeid
    try:
        infos = socket.getaddrinfo(f'fe80::1%{_ifname}', None, socket.AF_INET6)
        if infos:
            _scopeid = infos[0][4][3]
            return _scopeid
    except Exception:
        pass
    _scopeid = _ifindex
    return _scopeid


def get_interface_ipv6():
    """所选网卡的链路本地 IPv6 地址（不含 %zone）。"""
    global _ipv6_ll
    if _ipv6_ll:
        return _ipv6_ll
    if IS_WINDOWS:
        for query in [
            f'Get-NetIPAddress -InterfaceIndex {_ifindex} -AddressFamily IPv6 '
            f'| Where-Object {{ $_.PrefixOrigin -eq "WellKnown" }}',
            f'Get-NetIPAddress -InterfaceAlias "{_ifname}" -AddressFamily IPv6 '
            f'| Where-Object {{ $_.PrefixOrigin -eq "WellKnown" }}'
        ]:
            addr = _run(['powershell', '-Command', f'({query}).IPAddress']).strip().split('\n')[0].strip()
            if addr.lower().startswith('fe80'):
                _ipv6_ll = addr.split('%')[0]
                return _ipv6_ll
    elif IS_MACOS:
        text = _run(['ifconfig', _ifname])
        m = re.search(r'\binet6\s+(fe80:[0-9a-fA-F:]+)', text)
        if m:
            _ipv6_ll = m.group(1)
            return _ipv6_ll
    elif IS_LINUX:
        text = _run(['ip', '-6', 'addr', 'show', 'dev', _ifname, 'scope', 'link'])
        m = re.search(r'\binet6\s+(fe80:[0-9a-fA-F:]+)', text)
        if m:
            _ipv6_ll = m.group(1)
            return _ipv6_ll
    return None


def get_interface_ipv4_info():
    """返回所选网卡的（IPv4, 前缀长度）。"""
    global _ipv4, _prefixlen
    if _ipv4:
        return _ipv4, _prefixlen
    if IS_MACOS:
        text = _run(['ifconfig', _ifname])
        m = re.search(r'\binet\s+(\d+\.\d+\.\d+\.\d+)\s+netmask\s+(0x[0-9a-fA-F]+)', text)
        if m:
            _ipv4 = m.group(1)
            _prefixlen = _netmask_to_prefix(int(m.group(2), 16))
    elif IS_LINUX:
        text = _run(['ip', '-4', '-o', 'addr', 'show', 'dev', _ifname])
        m = re.search(r'\binet\s+(\d+\.\d+\.\d+\.\d+)/(\d+)', text)
        if m:
            _ipv4, _prefixlen = m.group(1), int(m.group(2))
    elif IS_WINDOWS:
        ps = (f'(Get-NetIPAddress -InterfaceIndex {_ifindex} '
              f'-AddressFamily IPv4 | Select-Object -First 1); '
              f'"$($_.IPAddress) $($_.PrefixLength)"')
        parts = _run(['powershell', '-Command', ps]).strip().split()
        if len(parts) >= 2:
            _ipv4, _prefixlen = parts[0], int(parts[1])
    return _ipv4, _prefixlen


def get_interface_ipv4():
    return get_interface_ipv4_info()[0]


def get_interface_ipv6_prefixes():
    global _ipv6_prefixes
    if _ipv6_prefixes:
        return _ipv6_prefixes
    res = []
    if IS_MACOS:
        text = _run(['ifconfig', _ifname])
        for m in re.finditer(r'\binet6\s+([0-9a-fA-F:]+)(?:%[^\s]+)?\s+prefixlen\s+(\d+)', text):
            p = _prefix_from_ipv6(f'{m.group(1)}/{m.group(2)}')
            if p and p not in res:
                res.append(p)
    elif IS_LINUX:
        text = _run(['ip', '-6', '-o', 'addr', 'show', 'dev', _ifname])
        for m in re.finditer(r'\binet6\s+([0-9a-fA-F:]+)/(\d+)', text):
            p = _prefix_from_ipv6(f'{m.group(1)}/{m.group(2)}')
            if p and p not in res:
                res.append(p)
    elif IS_WINDOWS:
        ps = (f'(Get-NetIPAddress -InterfaceIndex {_ifindex} '
              f'-AddressFamily IPv6).IPAddress')
        for addr in _run(['powershell', '-Command', ps]).strip().splitlines():
            addr = addr.strip().split('%')[0]
            p = _prefix_from_ipv6(f'{addr}/64')
            if p and p not in res:
                res.append(p)
    _ipv6_prefixes = res
    return res


def get_mac_address():
    """所选网卡的 MAC 地址。"""
    global _mac
    if _mac:
        return _mac
    if IS_WINDOWS:
        for query in [
            f'(Get-NetAdapter | Where-Object InterfaceIndex -eq {_ifindex}).MacAddress',
            f'(Get-NetAdapter -Name "{_ifname}").MacAddress',
        ]:
            mac = _norm_mac(_run(['powershell', '-Command', query]))
            if mac:
                _mac = bytes.fromhex(mac.replace(':', ''))
                return _mac
        import uuid
        _mac = uuid.getnode().to_bytes(6, 'big')
        return _mac
    elif IS_MACOS:
        text = _run(['ifconfig', _ifname])
        m = re.search(r'\bether\s+([0-9a-fA-F:]+)', text)
        if m:
            _mac = bytes.fromhex(m.group(1).replace(':', ''))
            return _mac
    else:
        try:
            with open(f'/sys/class/net/{_ifname}/address') as f:
                _mac = bytes.fromhex(f.read().strip().replace(':', ''))
                return _mac
        except OSError:
            pass
    import uuid
    _mac = uuid.getnode().to_bytes(6, 'big')
    return _mac


# ─── 邻居发现 / PS5 目标 IP ─────────────────────────

def get_neighbors():
    """以 (ip, mac, iface) 列表返回（ARP 表, NDP 表）。"""
    arp, ndp = [], []
    if IS_MACOS:
        for line in _run(['arp', '-an']).splitlines():
            m = re.search(r'\(\s*(\d+\.\d+\.\d+\.\d+)\s*\)\s+at\s+([0-9a-fA-F:]+)\s+on\s+(\S+)', line)
            if m:
                mac = _norm_mac(m.group(2))
                if mac:
                    arp.append((m.group(1), mac, m.group(3)))
        for line in _run(['ndp', '-an']).splitlines():
            parts = line.split()
            if len(parts) >= 3 and ':' in parts[0]:
                mac = _norm_mac(parts[1])
                if mac:
                    ndp.append((parts[0].split('%')[0], mac, parts[2]))
    elif IS_LINUX:
        for fam, dest in [('-4', arp), ('-6', ndp)]:
            text = _run(['ip', fam, 'neigh', 'show', 'dev', _ifname])
            for line in text.splitlines():
                m = re.match(r'(\S+)\s+dev\s+\S+\s+lladdr\s+([0-9a-fA-F:]+)', line)
                if m:
                    mac = _norm_mac(m.group(2))
                    if mac:
                        dest.append((m.group(1).split('%')[0], mac, _ifname))
    elif IS_WINDOWS:
        for line in _run(['arp', '-a']).splitlines():
            m = re.match(r'\s+(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F-]+)\s+', line)
            if m:
                mac = _norm_mac(m.group(2))
                if mac:
                    arp.append((m.group(1), mac, None))
        for line in _run(['netsh', 'interface', 'ipv6', 'show', 'neighbors']).splitlines():
            parts = line.split()
            if len(parts) >= 3 and ':' in parts[0]:
                mac = _norm_mac(parts[1])
                if mac:
                    ndp.append((parts[0].split('%')[0], mac, parts[2]))
    return arp, ndp


def ping_host(ip, timeout=1, count=1):
    """Ping 一个 IPv4 或 IPv6 地址，正确处理 macOS 上 -W 的毫秒单位。"""
    try:
        v6 = ':' in ip
        if IS_WINDOWS:
            cmd = ['ping', '-n', str(count), '-w', str(int(timeout * 1000)), ip]
        elif IS_MACOS:
            # macOS 的 ping 不支持 -4/-6：IPv4 用 ping（可 -b 绑定网卡），IPv6 用 ping6
            # -W 的单位是毫秒
            if v6:
                cmd = ['ping6', '-c', str(count), '-W',
                       str(int(timeout * 1000)), ip]
            else:
                cmd = ['ping', '-c', str(count), '-W',
                       str(int(timeout * 1000))]
                if _ifname:
                    cmd += ['-b', _ifname]
                cmd += [ip]
        else:
            cmd = ['ping', '-c', str(count), '-W', str(max(1, int(timeout))),
                   ('-6' if v6 else '-4'), ip]
        return subprocess.run(cmd, capture_output=True,
                              timeout=timeout * count + 2).returncode == 0
    except Exception:
        return False


def arp_sweep_subnet(timeout=0.3, max_workers=48):
    """通过并行 Ping 本地区域网段来尽量填充 ARP 表。"""
    ip, plen = get_interface_ipv4_info()
    if not ip or not plen:
        return
    try:
        net = ipaddress.IPv4Network(f'{ip}/{plen}', strict=False)
    except ValueError:
        return
    hosts = [str(h) for h in net.hosts() if str(h) != ip]
    if len(hosts) > 1024:
        return
    print(f'  [*] ARP 扫描范围：{net} ({len(hosts)} 台主机）...')
    sem = threading.Semaphore(max_workers)

    def _probe(host):
        with sem:
            ping_host(host, timeout=timeout, count=1)

    threads = [threading.Thread(target=_probe, args=(h,), daemon=True)
               for h in hosts]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    time.sleep(0.3)


def discover_target_ip(client_ipv6=None, client_mac=None, do_arp_scan=False):
    """解析当前网段中 PS5 的 IPv4 地址。

    Order:
      1. 显式 --target-ip
      2. 客户端链路层地址（来自 DHCPv6 中继选项 9）
      3. 由客户端 IPv6 地址推导的 EUI-64 MAC
      4. 客户端 IPv6 对应的 NDP 邻居项
      5. 可选的本机网段 ARP 扫描
    """
    global _target_ip
    if _target_ip:
        return _target_ip

    mac_candidates = set()
    if client_mac:
        m = ':'.join(f'{b:02x}' for b in client_mac) if isinstance(client_mac, bytes) else _norm_mac(client_mac)
        if m:
            mac_candidates.add(m)
    if client_ipv6:
        eui = _mac_from_eui64(client_ipv6)
        if eui:
            mac_candidates.add(eui)

    arp, ndp = get_neighbors()
    for rip, rmac, rif in ndp:
        if client_ipv6 and rip.lower() == client_ipv6.split('%')[0].lower():
            mac_candidates.add(rmac)

    if _ifname:
        arp = [e for e in arp if not e[2] or e[2] == _ifname] + \
              [e for e in arp if e[2] and e[2] != _ifname]

    local_ip = get_interface_ipv4()
    for rip, rmac, _ in arp:
        if rip == local_ip:
            continue
        if rmac in mac_candidates:
            _target_ip = rip
            vprint(f'  [NET] 通过邻居表发现 PS5 IPv4：{rip} ({rmac})')
            return _target_ip

    if do_arp_scan and not _relay_ctx:
        arp_sweep_subnet()
        arp, _ = get_neighbors()
        for rip, rmac, _ in arp:
            if rip != local_ip and rmac in mac_candidates:
                _target_ip = rip
                print(f'  [*] 通过 ARP 扫描发现 PS5 IPv4：{rip} ({rmac})')
                return _target_ip
    return None


def set_target_ip(ip, explicit=False):
    global _target_ip, _target_ip_explicit
    if ip:
        _target_ip = ip
        _target_ip_explicit = explicit


def get_target_ip():
    return _target_ip


def get_ra_prefix():
    """返回 RA 中通告的 /64 前缀（避免硬编码单一网段）。"""
    global _ra_prefix
    if _ra_prefix:
        return _ra_prefix
    prefixes = get_interface_ipv6_prefixes()
    for p in prefixes:
        try:
            net = ipaddress.IPv6Network(p, strict=False)
            if net.prefixlen <= 64 and not net.network_address.is_link_local:
                _ra_prefix = str(ipaddress.IPv6Network(
                    f'{net.network_address}/64', strict=False).network_address)
                return _ra_prefix
        except ValueError:
            continue
    _ra_prefix = '2001:0db8::'
    return _ra_prefix


# ─── 套接字 / RA / 数据包辅助函数 ────────────────────────────────

def _bind_socket_to_iface(s):
    """将 IPv6 套接字绑定到所选网卡（平台相关）。"""
    if IS_MACOS:
        # macOS 上 IPV6_BOUND_IF = 36（int 类型 ifindex）
        try:
            s.setsockopt(socket.IPPROTO_IPV6, 36, _ifindex)
            return
        except OSError as e:
            vprint(f'  [NET] IPV6_BOUND_IF 失败：{e}')
    elif IS_LINUX:
        opt = getattr(socket, 'SO_BINDTODEVICE', 25)
        try:
            s.setsockopt(socket.SOL_SOCKET, opt, _ifname.encode() + b'\x00')
            return
        except OSError as e:
            vprint(f'  [NET] SO_BINDTODEVICE 失败：{e}')


def create_socket():
    """创建绑定到所选网卡的 DHCPv6 服务端套接字。"""
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    _bind_socket_to_iface(s)

    if IS_WINDOWS:
        ll_addr = None if _relay_mode else get_interface_ipv6()
        bound = False
        if ll_addr:
            bare_addr = ll_addr.split('%')[0]
            try:
                s.bind((bare_addr, DHCP6_SERVER_PORT, 0, _scopeid))
                bound = True
                vprint(f'  [SOCK] 绑定到 [{bare_addr}]:{DHCP6_SERVER_PORT} scopeid={_scopeid}')
            except OSError as e:
                print(f'  [NET] 绑定 [{bare_addr}%{_scopeid}]:{DHCP6_SERVER_PORT} 失败：{e}；'
                      f'回退到通配绑定 [::]:{DHCP6_SERVER_PORT}', flush=True)
        if not bound:
            try:
                s.bind(('::', DHCP6_SERVER_PORT))
            except OSError as e:
                raise OSError(
                    f'绑定 UDP {DHCP6_SERVER_PORT} 失败（端口被占用或权限不足）：{e}') from e
            vprint(f'  [SOCK] 绑定到 [::]:{DHCP6_SERVER_PORT}')
    else:
        # 将套接字绑定到 [::]:547 且限定在所选网卡：
        # 同时接收链路本地组播（ff02::1:2）与单播
        # 到达该网卡的 DHCPv6 Relay-Forward 报文。
        s.bind(('::', DHCP6_SERVER_PORT))
        vprint(f'  [SOCK] 绑定到 [::]:{DHCP6_SERVER_PORT} on {_ifname}')
        try:
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_RECVPKTINFO, 1)
        except (OSError, AttributeError):
            pass

    mreq = socket.inet_pton(socket.AF_INET6, 'ff02::1:2')
    mreq += struct.pack('@I', _scopeid)
    try:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, mreq)
        vprint(f'  [SOCK] 已加入组播 ff02::1:2，scopeid={_scopeid}')
    except OSError as e:
        print(f'  [!] 警告：加入组播失败：{e}')

    return s, _scopeid


def _icmpv6_checksum(src, dst, payload):
    """计算 ICMPv6 校验和（含 IPv6 伪首部）；payload 的校验和字段须为 0。"""
    pseudo = (socket.inet_pton(socket.AF_INET6, src)
              + socket.inet_pton(socket.AF_INET6, dst)
              + struct.pack('>I', len(payload)) + b'\x00\x00\x00' + bytes([58]))
    data = pseudo + payload
    if len(data) % 2:
        data += b'\x00'
    total = sum(struct.unpack(f'>{len(data) // 2}H', data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _send_ra_windows(ra):
    """Windows：用原始 ICMPv6 套接字发送 RA，不依赖 Npcap / Scapy。

    Windows 的 IPPROTO_ICMPV6 原始套接字不会替调用者补算校验和（与 Unix 不同），
    因此绑定本网卡链路本地地址作为源地址，并自行填好 ICMPv6 校验和。
    """
    src = get_interface_ipv6()
    if not src:
        raise OSError(
            f'网卡 {_ifname} 没有链路本地 IPv6 地址，请在该网卡属性中启用 IPv6')
    scope = _scopeid if _scopeid is not None else (_ifindex or 0)
    proto = getattr(socket, 'IPPROTO_ICMPV6', 58)
    s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, proto)
    try:
        for opt in (getattr(socket, 'IPV6_MULTICAST_HOPS', 10),
                    getattr(socket, 'IPV6_UNICAST_HOPS', 4)):
            try:
                s.setsockopt(socket.IPPROTO_IPV6, opt, 255)
            except OSError:
                pass
        if _ifindex is not None:
            try:
                s.setsockopt(socket.IPPROTO_IPV6,
                             socket.IPV6_MULTICAST_IF, _ifindex)
            except OSError:
                pass
        # 绑定源地址（scope ID 指定出接口），保证伪首部与内核实际源地址一致。
        # Windows 原始 ICMPv6 套接字常返回 WinError 10049，此时系统仍会用
        # 本网卡链路本地地址作为源地址发包，静默回退即可。
        try:
            s.bind((src, 0, 0, _scopeid or 0))
        except OSError:
            pass
        pkt = bytearray(ra)
        pkt[2:4] = b'\x00\x00'
        csum = _icmpv6_checksum(src, 'ff02::1', bytes(pkt))
        pkt[2:4] = struct.pack('>H', csum)
        s.sendto(bytes(pkt), ('ff02::1', 0, 0, scope))
    finally:
        s.close()


def send_ra():
    """在所选网卡上发送 IPv6 Router Advertisement（M=1 O=1）。"""
    global _ra_count
    _ra_count += 1
    mac = get_mac_address()
    prefix = get_ra_prefix()
    prefix_raw = socket.inet_pton(socket.AF_INET6, prefix)
    lifetime = _router_lifetime

    ra = struct.pack('>BBH', 134, 0, 0) + struct.pack('>BBH', 64, 0xC0, lifetime)
    ra += struct.pack('>II', 0, 0)
    ra += struct.pack('BB', 3, 4) + struct.pack('BB', 64, 0xC0)
    ra += struct.pack('>II', 7200, 3600) + struct.pack('>I', 0)
    ra += prefix_raw
    ra += struct.pack('BB', 1, 1) + mac

    if IS_WINDOWS:
        try:
            _send_ra_windows(ra)
            vprint(f'  [RA#{_ra_count}] 已通过原始 ICMPv6 套接字发送 {len(ra)}B RA to '
                   f'ff02::1%{_ifname} (M=1 O=1 prefix={prefix}/64 '
                   f'router_lifetime={lifetime})')
        except PermissionError:
            print('[!] 原始套接字被拒绝，请以管理员身份运行。')
            return False
        except OSError as e:
            print(f'[!] 在 {_ifname} 上发送 RA 失败：{e}')
            return False
    else:
        s = None
        try:
            s = socket.socket(socket.AF_INET6, socket.SOCK_RAW,
                              socket.IPPROTO_ICMPV6)
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, 255)
            _bind_socket_to_iface(s)
            try:
                s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF,
                             _ifindex)
            except OSError:
                pass
            dest = socket.getaddrinfo('ff02::1', None, socket.AF_INET6,
                                      socket.SOCK_RAW, 0, 0)[0][4]
            s.sendto(ra, (dest[0], dest[1], dest[2], _scopeid))
            vprint(f'  [RA#{_ra_count}] 已发送 {len(ra)}B ICMPv6 RA to '
                   f'ff02::1%{_ifname} (M=1 O=1 prefix={prefix}/64 '
                   f'router_lifetime={lifetime})')
        except PermissionError:
            print('[!] 原始套接字被拒绝，请使用 sudo / 管理员权限运行。')
            sys.exit(1)
        except OSError as e:
            # 网卡链路本地地址/路由尚未就绪时会出现瞬时 EADDRNOTAVAIL，
            # 调用方会自动重试，静默即可（越狱本身不受影响）。
            if e.errno == errno.EADDRNOTAVAIL:
                return False
            print(f'[!] 在 {_ifname} 上发送 RA 失败：{e}')
            return False
        finally:
            if s is not None:
                s.close()
    return True


def _wrap_relay_reply(inner):
    ctx = _relay_ctx
    return (bytes([DHCP6_RELAY_REPL, ctx['hop']]) +
            ctx['link'] + ctx['peer'] +
            dhcp6_option(OPT_RELAY_MSG, inner))


def send_pkt(sock, pkt, dst, ifidx):
    """向客户端发送 DHCPv6 报文；若为中继模式则封装为 Relay-Reply。"""
    if _relay_ctx:
        out = _wrap_relay_reply(pkt)
        target = (_relay_ctx['src'], _relay_ctx['src_port'] or DHCP6_SERVER_PORT,
                  0, ifidx)
        try:
            sock.sendto(out, target)
            vprint(f'  [SEND] Relay-Reply ({len(out)}B, inner {len(pkt)}B) '
                   f'→ [{target[0]}]:{target[1]}')
            return
        except OSError as e:
            print(f'[!] Relay-Reply 发送失败：{e}')
            return
    try:
        sock.sendto(pkt, (dst, DHCP6_CLIENT_PORT, 0, ifidx))
        vprint(f'  [SEND] {len(pkt)}B → [{dst}]:{DHCP6_CLIENT_PORT}%{ifidx}')
    except OSError:
        try:
            sock.sendto(pkt, ('ff02::1:2', DHCP6_CLIENT_PORT, 0, ifidx))
            vprint(f'  [SEND] {len(pkt)}B → [ff02::1:2]:{DHCP6_CLIENT_PORT}%{ifidx} (兜底)')
        except OSError as e:
            print(f'[!] 发送失败：{e}')


def wait_msg(sock, types, timeout=30, ra_interval=0, do_arp_scan=False):
    """等待 DHCPv6 报文，若为 Relay-Forward 则自动解封装。

    Returns (msg_type, txid, options, client_src_ipv6).  For relayed 消息s,
    client_src_ipv6 is the relay's peer-address and outgoing responses are
    automatically encapsulated in Relay-Reply.
    """
    global _relay_ctx
    deadline = time.time() + timeout
    next_ra = (time.time() + ra_interval) if ra_interval > 0 else None
    type_names = ', '.join(MSG_NAMES.get(t, str(t)) for t in types)
    vprint(f'  [WAIT] 监听 {type_names} (timeout={timeout}s'
           f'{f", RA every {ra_interval}s" if ra_interval else ""})')
    while time.time() < deadline:
        if next_ra and time.time() >= next_ra:
            vprint('  [WAIT] No message yet — re-sending RA')
            send_ra()
            next_ra = time.time() + ra_interval

        rem = deadline - time.time()
        if IS_WINDOWS:
            sock.settimeout(max(0.05, min(rem, 1.0)))
            try:
                data, addr = sock.recvfrom(9000)
            except (socket.timeout, OSError):
                continue
        else:
            ready, _, _ = select.select([sock], [], [], min(rem, 1.0))
            if not ready:
                continue
            try:
                data, addr = sock.recvfrom(9000)
            except OSError:
                continue

        src = addr[0] if isinstance(addr, tuple) else addr
        src_port = addr[1] if isinstance(addr, tuple) and len(addr) > 1 else DHCP6_SERVER_PORT
        mt, txid, opts = parse_dhcp6(data)

        if mt == DHCP6_RELAY_FORW and len(data) >= 34:
            ropts = {}
            off = 34
            while off + 4 <= len(data):
                ot, ol = struct.unpack('>HH', data[off:off + 4])
                off += 4
                if off + ol > len(data):
                    break
                ropts[ot] = data[off:off + ol]
                off += ol
            inner = ropts.get(OPT_RELAY_MSG)
            if not inner:
                continue
            _relay_ctx = {
                'hop': data[1],
                'link': data[2:18],
                'peer': data[18:34],
                'src': src,
                'src_port': src_port,
                'client_mac': ropts.get(OPT_CLIENT_LINKLAYER_ADDR),
            }
            peer = socket.inet_ntop(socket.AF_INET6, data[18:34])
            mt, txid, opts = parse_dhcp6(inner)
            src = peer
            vprint(f'  [RELAY] 收到 Relay-Forward，来自 {addr[0]}:{src_port} '
                   f'(hop={data[1]}, link={socket.inet_ntop(socket.AF_INET6, data[2:18])}, '
                   f'peer={peer}, client_ll={ropts.get(OPT_CLIENT_LINKLAYER_ADDR, b"").hex()})')
        else:
            _relay_ctx = None

        if mt == DHCP6_SOLICIT:
            mac = _relay_ctx['client_mac'] if _relay_ctx else None
            if not discover_target_ip(src, mac, do_arp_scan=do_arp_scan):
                vprint('  [NET] PS5 IPv4 not in neighbour tables — '
                       'use --target-ip if ping/TCP pivot checks are needed')

        name = MSG_NAMES.get(mt, f'type={mt}')
        txid_hex = txid.hex() if txid else '???'
        if mt in types:
            vprint(f'  [RECV] {name} from {src} txid={txid_hex} '
                   f'({len(data)}B, {len(opts)} opts)')
            return mt, txid, opts, src
        vprint(f'  [RECV] {name} from {src} txid={txid_hex} '
               f'（已忽略，期望 {type_names})')
    vprint(f'  [WAIT] 等待超时：{type_names}')
    return None, None, None, None


def ping_alive(ip, timeout=2):
    """检查主机是否响应 Ping（默认使用已发现的 PS5 目标 IP）。"""
    if not ip:
        ip = _target_ip
    if not ip:
        return False
    return ping_host(ip, timeout=timeout, count=1)


# ─── 命令行入口 ────────────────────────────────────────────────────

def add_common_args(parser):
    """为工具的参数解析器添加通用网络选项。"""
    import argparse
    for action in parser._actions:
        if isinstance(action, argparse._HelpAction):
            action.help = '显示此帮助信息并退出'
    parser.add_argument('--iface', default='auto',
                        help='网卡名称（默认 auto = 默认路由网卡；例如 en0、eth0、"Ethernet 7"）')
    parser.add_argument('--ifindex', type=int, default=None,
                        help='网卡索引（Windows：来自 Get-NetAdapter，跳过名称解析）')
    parser.add_argument('--target-ip', default=None,
                        help='PS5 的 IPv4 地址（默认从 NDP/ARP 邻居表自动发现；'
                             '仅在自动发现失败或 PS5 位于不同路由子网时需要）')
    parser.add_argument('--ra-prefix', default=None,
                        help='RA 中通告的 IPv6 /64 前缀（默认取网卡自身 IPv6 前缀，'
                             '否则回退到 2001:db8::）')
    parser.add_argument('--router-lifetime', type=int, default=1800,
                        help='RA 路由器生存时间（秒，默认 1800；设为 0 可避免被当作默认路由器）')
    parser.add_argument('--arp-scan', action='store_true',
                        help='若邻居表缺少记录，则 Ping 扫描本地 IPv4 网段以发现 PS5 的 MAC/IP 映射')
    parser.add_argument('--relay', action='store_true',
                        help='接受来自 DHCPv6 中继路由器的 Relay-Forward（UDP/547 单播）')
    parser.add_argument('--list-ifaces', action='store_true',
                        help='列出检测到的网卡并退出')
    return parser


def init_from_args(args, verbose=False):
    """应用解析后的网络参数；返回 True 表示调用方应退出。"""
    global VERBOSE, _ra_prefix, _router_lifetime, _target_ip_explicit, _relay_mode
    VERBOSE = verbose
    _relay_mode = args.relay
    _router_lifetime = args.router_lifetime
    if args.ra_prefix:
        try:
            net = ipaddress.IPv6Network(args.ra_prefix, strict=False)
            _ra_prefix = str(net.network_address)
        except ValueError:
            print(f'[-] 无效的 --ra-prefix：{args.ra_prefix}')
            return True
    if args.target_ip:
        try:
            ipaddress.IPv4Address(args.target_ip)
        except ValueError:
            print(f'[-] 无效的 --target-ip：{args.target_ip}')
            return True
        set_target_ip(args.target_ip, explicit=True)

    if args.list_ifaces:
        print('\n检测到的活动网卡：')
        for i in list_interfaces():
            if not i.get('active', True):
                continue
            print(f'  {i["name"]:<16} idx={str(i["index"]):<4} '
                  f'IPv4={str(i["ipv4"]):<16} '
                  f'mac={i["mac"] or "-":<18} '
                  f'LL6={i["link_local"] or "-"}')
        gw_name, gw_ip = get_default_gateway()
        print(f'  默认路由：{gw_name or "-"} 经 {gw_ip or "-"}\n')
        return True

    resolve_interface(args.iface, args.ifindex)
    if _target_ip:
        print(f'  [*] 目标 IPv4：{_target_ip}')
    else:
        print('  [*] 目标 IPv4：自动（将从 DHCPv6 Solicit + 邻居表学习）')
    print(f'  [*] RA 前缀：{get_ra_prefix()}/64 '
          f'(路由器生存时间={_router_lifetime}s)')
    return False
