#!/usr/bin/env python3
"""PS5 auto jailbreak tool for Windows exe (also runs from source).

Author: 品技论坛-songwufan  QQ 396989406
"""

import argparse
import ctypes
import ipaddress
import os
import queue
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_FW = '11.60'
VERSION = '2.0.0'
AUTHOR = '品技论坛-songwufan  QQ 396989406'


def resource_path(rel):
    base = getattr(sys, '_MEIPASS', None) or HERE
    p = os.path.join(base, rel)
    if os.path.exists(p):
        return p
    return os.path.join(HERE, rel)


def fw_state_path():
    return os.path.join(os.path.expanduser('~'), '.rejail_firmware')


def target_state_path():
    return os.path.join(os.path.expanduser('~'), '.rejail_target')


def _valid_ipv4(s):
    try:
        ipaddress.IPv4Address(s or '')
        return True
    except ValueError:
        return False


def load_saved_target():
    try:
        with open(target_state_path(), 'r', encoding='utf-8') as f:
            s = f.read().strip()
        if _valid_ipv4(s):
            return s
    except OSError:
        pass
    return ''


def save_target(ip):
    try:
        with open(target_state_path(), 'w', encoding='utf-8') as f:
            f.write(ip)
    except OSError:
        pass


def iface_state_path():
    return os.path.join(os.path.expanduser('~'), '.rejail_iface')


def load_saved_iface():
    try:
        with open(iface_state_path(), 'r', encoding='utf-8') as f:
            s = f.read().strip()
        return int(s) if s else None
    except (OSError, ValueError):
        return None


def save_iface(idx):
    try:
        with open(iface_state_path(), 'w', encoding='utf-8') as f:
            f.write(str(idx) if idx is not None else '')
    except OSError:
        pass


def choose_interface(iface_arg, ifindex_arg, target_ip, no_prompt=False,
                     force_prompt=False):
    """选择直连网卡：--ifindex > --iface > 上次选择 > 交互选择 > auto。

    统一返回 (iface, ifindex)，优先用适配器索引避免中文网卡名编码问题。
    """
    import netenv
    ifaces = []
    try:
        ifaces = netenv.list_interfaces(include_down=True) or []
    except Exception as e:
        print('  ! 网卡枚举失败：%s' % e)

    if ifindex_arg is not None:
        save_iface(ifindex_arg)
        name = ''
        for i in ifaces:
            if str(i.get('index')) == str(ifindex_arg):
                name = i.get('name') or ''
                break
        print('  网卡：%sidx=%s（来自 --ifindex）' % (
            (name + '，') if name else '', ifindex_arg))
        return 'auto', ifindex_arg

    if iface_arg and iface_arg != 'auto':
        for i in ifaces:
            if i.get('name') == iface_arg:
                save_iface(i['index'])
                print('  网卡：%s（idx=%s，来自 --iface）' % (
                    iface_arg, i['index']))
                return 'auto', i['index']
        print('  ! 活动网卡中未找到“%s”，将把名称直接交给底层解析' % iface_arg)
        return iface_arg, None

    auto_choice = None
    try:
        auto_choice = netenv.auto_select_interface(target_ip)
    except Exception:
        pass
    auto_idx = auto_choice.get('index') if auto_choice else None

    match = False
    if target_ip and auto_choice is not None:
        try:
            tip = ipaddress.IPv4Address(target_ip)
            if auto_choice.get('ipv4') and auto_choice.get('prefixlen'):
                match = tip in ipaddress.IPv4Network(
                    '%s/%s' % (auto_choice['ipv4'],
                               auto_choice['prefixlen']), strict=False)
        except ValueError:
            match = False

    if not force_prompt:
        if target_ip and match:
            save_iface(auto_idx)
            print('  网卡：%s（idx=%s，已按 PS5 IP %s 自动匹配网段）' % (
                auto_choice.get('name') or 'auto', auto_idx, target_ip))
            return 'auto', auto_idx
        if not target_ip and auto_choice is not None and auto_idx is not None:
            print('  网卡：%s（idx=%s，自动选择）' % (
                auto_choice.get('name') or 'auto', auto_idx))
            return 'auto', auto_idx

    saved = load_saved_iface()
    if target_ip and match and auto_idx is not None:
        saved = None
    default_idx = None
    if saved is not None:
        for i in ifaces:
            if str(i.get('index')) == str(saved):
                default_idx = i['index']
                break
    if default_idx is None:
        default_idx = auto_idx
    out = default_idx if default_idx is not None else auto_idx

    if ifaces:
        print('\n  检测到的网卡（含未连接/已拔出）：')
        for n, i in enumerate(ifaces, 1):
            mark = ''
            if out is not None and str(i.get('index')) == str(out):
                if default_idx is not None and saved is not None and \
                        str(default_idx) == str(saved):
                    mark = '   <-- 默认（上次选择）'
                else:
                    mark = '   <-- 默认（auto）'
            state = ''
            if i.get('active') is False:
                state = ' [%s]' % (i.get('media') or i.get('status') or '未连接')
            print('    %d) %-14s idx=%-4s IPv4=%-16s LL6=%s%s%s' % (
                n, i.get('name'), i.get('index'),
                i.get('ipv4') or '-', i.get('link_local') or '-', state, mark))

    try:
        interactive = sys.stdin is not None and sys.stdin.isatty()
    except Exception:
        interactive = False

    out_name = 'auto'
    if out is not None:
        for i in ifaces:
            if str(i.get('index')) == str(out):
                out_name = i.get('name') or 'auto'
                break
    default_label = str(out) if out is not None else 'auto'

    if no_prompt or not interactive or not ifaces:
        print('  将使用网卡：%s（idx=%s，%s）' % (
            out_name, out if out is not None else '-',
            '已记住' if saved is not None and str(saved) == str(out) else
            ('auto' if out is not None else '自动')))
        return 'auto', out

    print('  如果选错网卡（比如选到 WLAN），会收不到 PS5 的 DHCPv6 报文')
    while True:
        try:
            raw = input('  请选择直连 PS5 的网卡编号 [回车默认 %s，输入 a=自动]: '
                        % default_label)
        except (EOFError, KeyboardInterrupt):
            print()
            raw = ''
        s = raw.strip().lower()
        if not s:
            if out is not None and default_idx is not None:
                save_iface(out)
            return 'auto', out
        if s in ('a', 'auto'):
            save_iface(None)
            print('  已选择：自动选择网卡')
            return 'auto', None
        if s.isdigit():
            k = int(s)
            if 1 <= k <= len(ifaces):
                chosen = ifaces[k - 1]
                save_iface(chosen['index'])
                print('  已选择网卡：%s（idx=%s，已记住）' % (
                    chosen.get('name'), chosen.get('index')))
                if chosen.get('active') is False:
                    print('  ! 该网卡当前未连接/网线被拔出，请插好连接 PS5 的网线；程序会自动等待网卡就绪')
                return 'auto', chosen['index']
        print('  无效选择：%s（请输入 1-%d，或 a=自动）' % (raw, len(ifaces)))


# Sony Interactive Entertainment (PS4/PS5) registered MAC OUIs
SONY_OUIS = frozenset((
    '00:04:1F', '00:13:15', '00:15:C1', '00:19:C5', '00:1D:0D', '00:1F:A7',
    '00:24:8D', '00:D9:D1', '00:E4:21', '04:F7:78', '0C:70:43', '0C:FE:45',
    '28:0D:FC', '28:40:DD', '2C:9E:00', '2C:CC:44', '50:B0:3B', '54:E6:FD',
    '5C:84:3C', '5C:96:66', '68:28:6C', '70:66:2A', '70:9E:29', '78:C8:81',
    '78:E0:4D', '84:E6:57', '90:47:48', '98:FA:2E', '9C:37:CB', 'A8:E3:EE',
    'B4:0A:D8', 'B4:1F:4D', 'BC:33:29', 'BC:60:A7', 'C0:15:1B', 'C8:4A:A0',
    'C8:63:F1', 'D4:F7:D5', 'E8:6E:3A', 'EC:74:8C', 'F4:64:12', 'F8:46:1C',
    'F8:D0:AC', 'FC:0F:E6', 'FC:CA:40',
))


def _send_arp(ip, src_ip=None):
    """Windows: SendARP resolves MAC on the local L2 segment; None on failure."""
    try:
        iphlpapi = ctypes.windll.iphlpapi
        fn = iphlpapi.SendARP
        fn.argtypes = [ctypes.c_uint32, ctypes.c_uint32,
                       ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
        fn.restype = ctypes.c_uint32
        dest = struct.unpack('<I', socket.inet_aton(ip))[0]
        src = struct.unpack('<I', socket.inet_aton(src_ip))[0] if src_ip else 0
        mac = (ctypes.c_ubyte * 6)()
        maclen = ctypes.c_uint32(6)
        ret = fn(dest, src, mac, ctypes.byref(maclen))
        if ret == 0 and maclen.value >= 6:
            return ':'.join('%02x' % mac[i] for i in range(6))
    except Exception:
        pass
    return None


def _port_probe(ip, port, timeout=0.4):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            return s.connect_ex((ip, port)) == 0
        finally:
            s.close()
    except OSError:
        return False


def _iface_subnet(iface_info):
    ip = (iface_info or {}).get('ipv4')
    plen = (iface_info or {}).get('prefixlen') or 24
    if not ip:
        return None
    try:
        net = ipaddress.IPv4Network('%s/%s' % (ip, plen), strict=False)
        if net.prefixlen < 24:
            net = ipaddress.IPv4Network('%s/24' % ip, strict=False)
        return net
    except ValueError:
        return None


def get_iface_info(ifindex=None, iface=None):
    try:
        import netenv
        ifaces = netenv.list_interfaces(include_down=True) or []
    except Exception:
        return None
    if ifindex is not None:
        for i in ifaces:
            if str(i.get('index')) == str(ifindex):
                return i
    if iface and iface != 'auto':
        for i in ifaces:
            if i.get('name') == iface:
                return i
    return None


def scan_alive_hosts(iface_info):
    """Scan the L2 segment of the adapter; return [{'ip','mac'}]."""
    net = _iface_subnet(iface_info)
    if net is None:
        return []
    own_ip = iface_info.get('ipv4')
    hosts = [str(h) for h in net.hosts() if str(h) != own_ip]
    if len(hosts) > 1022:
        return []
    alive = []
    if sys.platform == 'win32':
        def probe(h):
            return h, _send_arp(h, own_ip)
        with ThreadPoolExecutor(max_workers=128) as ex:
            for h, mac in ex.map(probe, hosts):
                if mac:
                    alive.append({'ip': h, 'mac': mac})
        return alive
    try:
        import netenv
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        for h in hosts:
            try:
                s.sendto(b'\x00', (h, 9))
            except OSError:
                pass
        s.close()
        time.sleep(0.6)
        own_mac = (iface_info.get('mac') or '').lower()
        arp, _ndp = netenv.get_neighbors()
        seen = set()
        for rip, rmac, _rif in arp:
            if rip in seen or rip == own_ip:
                continue
            try:
                if ipaddress.IPv4Address(rip) not in net:
                    continue
            except ValueError:
                continue
            if own_mac and rmac == own_mac:
                continue
            seen.add(rip)
            alive.append({'ip': rip, 'mac': rmac})
    except Exception:
        pass
    return alive


def detect_ps5_candidates(iface_info, probe_ports=True):
    """Return candidate PS5 hosts on the adapter subnet, most likely first."""
    alive = scan_alive_hosts(iface_info)
    if not alive:
        return []
    import netenv
    own_mac = (iface_info.get('mac') or '').lower()
    own_ip = iface_info.get('ipv4')
    try:
        _gw_name, gw_ip = netenv.get_default_gateway()
    except Exception:
        gw_ip = None
    mac_count = Counter(h['mac'] for h in alive)
    cands = []
    for h in alive:
        ip, mac = h['ip'], h['mac']
        if ip == own_ip or (gw_ip and ip == gw_ip):
            continue
        if own_mac and mac == own_mac:
            continue
        if mac_count[mac] > 2:
            # Routed addresses all resolve to the router MAC.
            continue
        cands.append({'ip': ip, 'mac': mac,
                      'sony': mac[:8].upper() in SONY_OUIS,
                      'port9021': False})
    if probe_ports and cands:
        with ThreadPoolExecutor(max_workers=min(32, len(cands))) as ex:
            flags = list(ex.map(lambda c: _port_probe(c['ip'], 9021), cands))
        for c, f in zip(cands, flags):
            c['port9021'] = f
    cands.sort(key=lambda c: (not c['port9021'], not c['sony'], c['ip']))
    return cands


def pick_ps5_candidate(cands):
    if not cands:
        return None
    strong = [c for c in cands if c['sony'] or c['port9021']]
    if not strong and len(cands) == 1:
        strong = cands
    if not strong:
        return None
    if len(strong) == 1:
        return strong[0]
    opened = [c for c in strong if c['port9021']]
    if len(opened) == 1:
        return opened[0]
    sony = [c for c in strong if c['sony']]
    if len(sony) == 1:
        return sony[0]
    return None


def _describe_candidate(c):
    tags = []
    if c['sony']:
        tags.append('Sony MAC')
    if c['port9021']:
        tags.append('9021 open')
    return '%s (MAC %s%s)' % (
        c['ip'], c['mac'], (', ' + ', '.join(tags)) if tags else '')


def choose_target(arg, iface_info=None, no_prompt=False):
    """Resolve PS5 IPv4: --target-ip > subnet auto-scan > saved > prompt.

    Returns an IP string; '' means not found yet (keep scanning in daemon);
    None means an invalid argument.
    """
    if arg:
        ip = arg.strip()
        if not _valid_ipv4(ip):
            print('  ! 无效的 --target-ip：%s' % ip)
            return None
        save_target(ip)
        print('  PS5 目标 IP：%s（来自 --target-ip）' % ip)
        return ip

    try:
        interactive = sys.stdin is not None and sys.stdin.isatty()
    except Exception:
        interactive = False

    saved = load_saved_target()
    if interactive and not no_prompt:
        if saved:
            tip = '  请输入 PS5 的 IPv4 地址 [回车默认 %s]: ' % saved
        else:
            tip = '  请输入 PS5 的 IPv4 地址（回车=自动扫描网段）: '
        print('\n  PS5 的 IPv4 可在 PS5「设置 → 网络 → 连接状态」查看')
        while True:
            try:
                raw = input(tip)
            except (EOFError, KeyboardInterrupt):
                print()
                return saved or ''
            ip = raw.strip()
            if not ip:
                if saved:
                    print('  PS5 目标 IP：%s（已记住）' % saved)
                    return saved
                break
            if _valid_ipv4(ip):
                save_target(ip)
                print('  PS5 目标 IP：%s（已记住，下次回车即可）' % ip)
                return ip
            print('  无效的 IPv4 地址：%s（示例：192.168.0.108）' % ip)

    cands = []
    net = _iface_subnet(iface_info)
    if net is not None:
        print('  正在扫描网段 %s 查找 PS5 ...' % net, flush=True)
        cands = detect_ps5_candidates(iface_info)
        pick = pick_ps5_candidate(cands)
        if pick:
            save_target(pick['ip'])
            print('  PS5 目标 IP：%s（自动检测）' % _describe_candidate(pick))
            return pick['ip']

    if len(cands) > 1 and interactive and not no_prompt:
        print('\n  网段内发现多台设备，请选择 PS5：')
        for n, c in enumerate(cands, 1):
            print('    %d) %s' % (n, _describe_candidate(c)))
        while True:
            try:
                raw = input('  请输入编号（直接回车=启动后自动扫描等待）: ')
            except (EOFError, KeyboardInterrupt):
                print()
                raw = ''
            s = raw.strip()
            if not s:
                return ''
            if s.isdigit() and 1 <= int(s) <= len(cands):
                ip = cands[int(s) - 1]['ip']
                save_target(ip)
                print('  PS5 目标 IP：%s（已记住）' % ip)
                return ip
            print('  无效选择：%s' % raw)

    if len(cands) > 1:
        print('  ! 网段内发现多台设备，无法唯一确定 PS5：')
        for c in cands:
            print('    - %s' % _describe_candidate(c))

    if saved:
        print('  PS5 目标 IP：%s（自动检测未发现，沿用上次记住的；可用 --target-ip 修改）' % saved)
        return saved

    if interactive and not no_prompt:
        print('  将启动自动扫描，等待 PS5 上线后自动越狱')
        return ''

    print('  暂未检测到 PS5，将启动后自动扫描等待（每 5 秒重试；也可用 --target-ip 手动指定）')
    return ''


def supported_firmwares():
    try:
        from chains.relapse_offsets import RELAPSE_OFFSETS
        return sorted(RELAPSE_OFFSETS, key=lambda v: tuple(int(x) for x in v.split('.')))
    except Exception:
        return ['2.00', '2.20', '2.25', '2.26', '2.30', '2.50', '3.00', '3.10',
                '3.20', '3.21', '4.00', '4.02', '4.03', '4.50', '4.51', '5.00',
                '5.02', '5.10', '5.50', '6.00', '6.02', '6.50', '7.00', '7.01',
                '7.20', '7.40', '7.60', '7.61', '8.00', '8.20', '8.40', '8.60',
                '9.00', '9.20', '9.40', '9.60', '10.00', '10.01', '10.20',
                '10.40', '10.60', '11.00', '11.20', '11.40', '11.60', '12.00',
                '12.02', '12.20', '12.40', '12.60', '12.70', '13.00', '13.20',
                '13.40', '13.42', '13.60']


def choose_firmware(fw_arg=None, no_prompt=False):
    versions = supported_firmwares()
    if fw_arg:
        fw = fw_arg.strip()
        if fw not in versions:
            print('  ! 固件 %s 不在已收录列表内：%s' % (fw, ' '.join(versions)))
        print('  固件版本：%s（来自 --firmware）' % fw)
        return fw
    saved = ''
    try:
        with open(fw_state_path(), 'r', encoding='utf-8', errors='ignore') as f:
            saved = f.read().strip()
    except OSError:
        pass
    default = saved if saved in versions else DEFAULT_FW
    try:
        interactive = sys.stdin is not None and sys.stdin.isatty()
    except Exception:
        interactive = False
    if no_prompt or not interactive:
        print('  固件版本：%s（非交互，使用上次/默认；可用 --firmware 指定）' % default)
        return default
    print('\n  本工具支持完整越狱的固件版本：')
    print('  ' + ' '.join(versions))
    print('  （13.40/13.42 暂缺 SPRX 转储，可能不可用；版本须与 PS5 系统软件信息一致）')
    while True:
        try:
            raw = input('  请输入 PS5 固件版本 [回车默认 %s]: ' % default)
        except (EOFError, KeyboardInterrupt):
            print()
            raw = ''
        fw = raw.strip()
        if not fw:
            fw = default
        if fw in versions:
            break
        print('  未收录的固件版本：%s（请从上面的列表中选择）' % fw)
    try:
        with open(fw_state_path(), 'w', encoding='utf-8') as f:
            f.write(fw)
    except OSError:
        pass
    print('  已选择固件版本：%s（已记住，下次回车即可）' % fw)
    return fw


def port_open(host, port, timeout=1.5):
    try:
        s = socket.create_connection((host, int(port)), timeout=timeout)
        s.close()
        return True
    except OSError:
        return False


def ps5_online(ip):
    if sys.platform == 'win32':
        cmd = ['ping', '-n', '1', '-w', '1000', ip]
    elif sys.platform == 'darwin':
        cmd = ['ping', '-c', '1', '-W', '1000', ip]
    else:
        cmd = ['ping', '-c', '1', '-W', '1', ip]
    try:
        r = subprocess.run(cmd, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=3)
        return r.returncode == 0
    except Exception:
        return False


def log(msg):
    print('[%s] %s' % (time.strftime('%m-%d %H:%M:%S'), msg), flush=True)


KEY_RE = ('[LEAK] VALID', 'WRITABLE', 'kbase=', 'kexp rv=', 'repair status=',
          'RELAPSE: DONE', '利用耗时', 'Traceback', '[*] 网卡', '本机 IPv4',
          '目标 IPv4', '链路本地', '无法解析', '未发现链路', '发送初始 RA',
          '收到 Solicit', '[-]', '[NET]', '[!]', '[SOCK]')


def exploit_cmd(args):
    common = ['--firmware', args.firmware, '--payload', 'relapse',
              '--target-ip', args.target_ip,
              '--router-lifetime', '0', '-v']
    if getattr(args, 'ifindex', None) is not None:
        common += ['--ifindex', str(args.ifindex)]
    else:
        common += ['--iface', args.iface]
    if getattr(args, 'no_update', False):
        common.append('--no-update')
    if getattr(sys, 'frozen', False):
        return [sys.executable, '--internal-exploit'] + common
    return [sys.executable, os.path.join(HERE, 'exploit.py')] + common


def monitor_exploit(proc, logf, args):
    """返回 (rc, log_path): rc 0=done 2=traceback 3=exit 4=offline 5=timeout"""
    q = queue.Queue()

    def reader():
        try:
            for line in proc.stdout:
                q.put(line)
        finally:
            q.put(None)

    threading.Thread(target=reader, daemon=True).start()
    t0 = time.time()
    last_ping = 0.0
    off = 0
    done = False
    tb = False
    in_tb = False
    while True:
        try:
            line = q.get(timeout=0.5)
        except queue.Empty:
            line = ''
        if line is None:
            break
        if line:
            logf.write(line)
            logf.flush()
            if in_tb:
                print('    ' + line.rstrip(), flush=True)
                s = line.rstrip()
                if s and not line[0].isspace() and not s.startswith(
                        ('During handling', 'The above exception')):
                    in_tb = False
            elif any(k in line for k in KEY_RE):
                print('    ' + line.rstrip(), flush=True)
            if 'RELAPSE: DONE' in line:
                done = True
            if 'Traceback' in line:
                tb = True
                in_tb = True
        if proc.poll() is not None:
            # drain remaining queue briefly then exit
            try:
                while True:
                    rest = q.get(timeout=0.2)
                    if rest is None:
                        break
                    if rest:
                        logf.write(rest)
                        if any(k in rest for k in KEY_RE):
                            print('    ' + rest.rstrip(), flush=True)
                        if 'RELAPSE: DONE' in rest:
                            done = True
            except queue.Empty:
                pass
            break
        now = time.time()
        if now - last_ping >= 1.0:
            last_ping = now
            if ps5_online(args.target_ip):
                off = 0
            else:
                off += 1
            if off >= 15:
                return 4
        if now - t0 >= args.timeout:
            return 5
    if done:
        return 0
    if tb:
        return 2
    return 3


def autoload_payloads(args, no_wait_home=False):
    import auto_load
    argv = ['auto_load.py', '--host', args.target_ip,
            '--pm', resource_path('payloads/pldmgr_v0.6.6.elf'),
            '--bootstrap', resource_path('payloads/ftpsrv.elf'),
            '--settle', str(args.settle)]
    if args.no_pm:
        argv.append('--no-pm')
    if no_wait_home or args.no_wait_home:
        argv.append('--no-wait-home')
    elif args.home_wait is not None:
        argv += ['--home-wait', str(args.home_wait)]
    old = sys.argv
    sys.argv = argv
    try:
        rc = auto_load.main()
        return 0 if rc is None else int(rc)
    except SystemExit as e:
        return 0 if e.code in (None, 0) else 1
    except Exception as e:
        print('  ! 自动加载异常：%s' % e)
        return 1
    finally:
        sys.argv = old


def verify(args):
    ok = True
    if port_open(args.target_ip, 9021):
        print('  OK  9021 开放 -> elfldr 就绪，越狱生效')
    else:
        print('  XX  9021 未开放 -> 越狱未生效')
        ok = False
    if port_open(args.target_ip, 9020):
        print('  !!  9020 仍开放（跳板线程稍后会自行关闭）')
    else:
        print('  OK  9020 已关闭')
    return 0 if ok else 1


def terminate(proc):
    if proc is None or proc.poll() is not None:
        return
    try:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
    except Exception:
        pass


_ACTIVE_PROC = {'proc': None}


def _hot_check_bg():
    """离线等待时顺带做后台热更新检查（6 小时节流，不阻塞主循环）。"""
    try:
        import hotupdate
        hotupdate.refresh_async(
            can_swap=lambda: (_ACTIVE_PROC.get('proc') is None
                              or _ACTIVE_PROC['proc'].poll() is not None))
    except Exception:
        pass


def run_once(args):
    """Launch one exploit and wait for result. Returns monitor rc."""
    log_path = os.path.join(tempfile.gettempdir(),
                            time.strftime('ps5_auto_%Y%m%d_%H%M%S.log'))
    logf = open(log_path, 'w', encoding='utf-8', errors='replace')
    env = dict(os.environ)
    env['PYTHONUNBUFFERED'] = '1'
    env['PYTHONIOENCODING'] = 'utf-8'
    proc = None
    try:
        cmd = exploit_cmd(args)
        log('PS5 在线，已启动监听（日志 %s）' % log_path)
        print('      等待 PS5 开机后自动触发（登录界面即可，无需手动操作）', flush=True)
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, encoding='utf-8', errors='replace',
                                bufsize=1, env=env)
        _ACTIVE_PROC['proc'] = proc
        rc = monitor_exploit(proc, logf, args)
        if rc in (4, 5):
            terminate(proc)
        return rc, log_path
    finally:
        terminate(proc)
        _ACTIVE_PROC['proc'] = None
        try:
            logf.close()
        except Exception:
            pass


def daemon_loop(args):
    print('=' * 64, flush=True)
    print('  ps5-blu-point-cn v%s  by %s' % (VERSION, AUTHOR), flush=True)
    print('  PS5 auto jail  firmware=%s  %s -> %s' %
          (args.firmware, args.iface, args.target_ip or 'auto-detect'), flush=True)
    print('  Keep this window open. Ctrl-C to quit.', flush=True)
    print('=' * 64, flush=True)
    state = 'wait'
    pm_pushed = False
    first_check = True
    last_scan = 0.0
    explicit_target = getattr(args, 'explicit_target', False)
    while True:
        if not args.target_ip:
            now = time.time()
            if now - last_scan >= 5.0:
                last_scan = now
                _info = get_iface_info(getattr(args, 'ifindex', None),
                                       getattr(args, 'iface', None))
                if _info:
                    args.iface_info = _info
                pick = pick_ps5_candidate(
                    detect_ps5_candidates(getattr(args, 'iface_info', None)))
                if pick:
                    args.target_ip = pick['ip']
                    save_target(pick['ip'])
                    log('自动检测到 PS5：%s' % _describe_candidate(pick))
                    state = 'offline'
            if not args.target_ip:
                if state != 'offline':
                    log('等待 PS5 开机并自动扫描网段 ...')
                    state = 'offline'
                _hot_check_bg()
                time.sleep(2)
                continue
        if not ps5_online(args.target_ip):
            if state != 'offline':
                log('PS5 offline (target %s), waiting for boot... 若 PS5 IP 变了请用 --target-ip 指定' % args.target_ip)
                state = 'offline'
            if not explicit_target:
                now = time.time()
                if now - last_scan >= 5.0:
                    last_scan = now
                    _info = get_iface_info(getattr(args, 'ifindex', None),
                                           getattr(args, 'iface', None))
                    if _info:
                        args.iface_info = _info
                    pick = pick_ps5_candidate(
                        detect_ps5_candidates(getattr(args, 'iface_info', None)))
                    if pick and pick['ip'] != args.target_ip:
                        log('PS5 IP 已变化：%s -> %s' % (args.target_ip, pick['ip']))
                        args.target_ip = pick['ip']
                        save_target(pick['ip'])
                        state = 'offline'
            _hot_check_bg()
            time.sleep(2)
            continue
        if state == 'offline':
            log('PS5 online, starting exploit listener')
        if port_open(args.target_ip, 9021):
            if state != 'jailed':
                if first_check:
                    log('9021 open: already jailed, skip re-jail and autoload')
                    pm_pushed = True
                    first_check = False
                    if args.once:
                        return 0
                else:
                    log('9021 open: jailed, standing by')
                state = 'jailed'
            if not pm_pushed:
                if autoload_payloads(args) == 0:
                    pm_pushed = True
                else:
                    log('autoload failed, retry in 10s')
            time.sleep(10)
            continue

        if state == 'jailed':
            log('9021 closed while PS5 still online (rebooted, or jail state lost) - '
                'settle 20s before re-listening')
            time.sleep(20)
            state = 'retry'
            continue
        first_check = False
        pm_pushed = False
        rc, log_path = run_once(args)
        if rc == 0:
            ok9021 = False
            for _ in range(5):
                if port_open(args.target_ip, 9021):
                    ok9021 = True
                    break
                time.sleep(1)
            if ok9021:
                log('jailbreak OK: 9021 open; log %s' % log_path)
                log('提示：越狱后请勿进入待机模式（Rest Mode），待机/休眠可能导致 PS5 死机，'
                    '用完请选择「关闭电源」彻底关机；重启后需重新越狱')
                state = 'jailed'
                pm_pushed = autoload_payloads(args) == 0
                if not pm_pushed:
                    log('autoload failed, retry in 10s')
                if args.once:
                    return 0
            else:
                log('DONE but 9021 closed, retry; log %s' % log_path)
                state = 'retry'
            time.sleep(3)
        elif rc == 2:
            log('exploit traceback, retry')
            state = 'retry'
            time.sleep(5)
        elif rc == 4:
            log('PS5 offline, wait for reboot...')
            state = 'offline'
        elif rc == 5:
            log('timeout waiting %ss, restart listener' % args.timeout)
            state = 'retry'
            time.sleep(3)
        else:
            log('exploit exited early, retry')
            state = 'retry'
            time.sleep(5)


def main():
    skip_elev = any(a in ('-h', '--help', '--version', '--list-ifaces',
                          '--verify', '--autoload', '--update') for a in sys.argv[1:])
    try:
        import netenv
        st = netenv.ensure_admin(skip_elevation=skip_elev)
    except Exception:
        st = True
    if st is None:
        return 0
    if st is False:
        print('  ! 需要管理员或 ROOT 权限才能发送原始 ICMPv6 报文：'
              'Windows 请右键「以管理员身份运行」（UAC 弹窗点「是」），'
              'Linux/macOS 请用 sudo / ROOT 身份运行。')
        return 1
    hot_note = ''
    try:
        import hotupdate
        if hotupdate.hot_ready():
            hot_note = '  [热更新] 已启用热补丁 %s' % hotupdate.describe()
    except Exception:
        pass
    ver_line = 'ps5-blu-point-cn v%s  by %s' % (VERSION, AUTHOR)
    if '--version' not in sys.argv[1:]:
        print(ver_line, flush=True)
        if hot_note:
            print('  [热更新] 已启用热补丁 %s' % hotupdate.describe(), flush=True)
    if '--version' in sys.argv[1:]:
        print(ver_line, flush=True)
        if hot_note:
            print('  [热更新] 已启用热补丁 %s' % hotupdate.describe(), flush=True)
        return 0
    ap = argparse.ArgumentParser(
        description='PS5 auto jailbreak tool v%s by %s' % (VERSION, AUTHOR))
    ap.add_argument('--version', action='version', version=ver_line,
                    help='show version and exit')
    ap.add_argument('--update', action='store_true',
                    help='立即检查并从上游热更新（偏移量/利用链/载荷），完成后退出')
    ap.add_argument('--no-update', action='store_true',
                    help='本次启动不联网检查热更新（仍加载已下载的热补丁）')
    ap.add_argument('--firmware', default=None, help='PS5 firmware, e.g. 11.60')
    ap.add_argument('--no-prompt', action='store_true', help='do not ask firmware')
    ap.add_argument('--iface', default=None,
                    help='网卡名称（如 "以太网"、WLAN）或 auto；不填则启动时列出网卡供选择')
    ap.add_argument('--ifindex', type=int, default=None,
                    help='Windows 网卡索引 InterfaceIndex（等价于 --list-ifaces 里的 idx）')
    ap.add_argument('--target-ip', default=None,
                    help='手动指定 PS5 IPv4（可选；默认自动扫描网段识别）')
    ap.add_argument('--timeout', type=int, default=None)
    ap.add_argument('--once', action='store_true')
    ap.add_argument('--verify', action='store_true')
    ap.add_argument('--autoload', action='store_true')
    ap.add_argument('--list-ifaces', action='store_true',
                    help='list active network adapters and exit')
    ap.add_argument('--no-pm', action='store_true')
    ap.add_argument('--no-wait-home', action='store_true')
    ap.add_argument('--home-wait', type=float, default=None)
    ap.add_argument('--settle', type=float, default=5.0)
    args = ap.parse_args()
    if args.timeout is None:
        args.timeout = 180 if args.once else 1800
    try:
        import hotupdate
        if args.update:
            r = hotupdate.refresh(force=True, verbose=True)
            print('[hotupdate] 当前热补丁：%s' % hotupdate.describe())
            return 0 if r in ('updated', 'current') else 1
        if args.no_update:
            hotupdate.activate()
        else:
            hotupdate.refresh(auto=True)
    except Exception:
        pass
    explicit_target = bool(args.target_ip)
    args.explicit_target = explicit_target
    args.iface_info = None
    if args.list_ifaces:
        if getattr(sys, 'frozen', False):
            cmd = [sys.executable, '--internal-exploit', '--list-ifaces']
        else:
            cmd = [sys.executable, os.path.join(HERE, 'exploit.py'),
                   '--list-ifaces']
        return subprocess.call(cmd)
    iface_chosen = False
    if explicit_target:
        args.target_ip = choose_target(args.target_ip)
        if not args.target_ip:
            return 2
    else:
        scan_info = None
        if args.iface or args.ifindex is not None:
            scan_info = get_iface_info(args.ifindex, args.iface)
        else:
            try:
                import netenv
                scan_info = netenv.auto_select_interface(None)
            except Exception:
                scan_info = None
        args.target_ip = choose_target(None, scan_info, args.no_prompt)
        if args.target_ip is None:
            return 2
        if not args.target_ip and (args.verify or args.autoload):
            print('  ! 暂未检测到 PS5')
            return 2
    if args.verify:
        return verify(args)
    if args.autoload:
        return autoload_payloads(args, no_wait_home=True)
    if not iface_chosen:
        try:
            _interactive = sys.stdin is not None and sys.stdin.isatty()
        except Exception:
            _interactive = False
        _force = bool(_interactive and not args.no_prompt
                      and not args.iface and args.ifindex is None)
        args.iface, args.ifindex = choose_interface(
            args.iface, args.ifindex, args.target_ip, args.no_prompt,
            force_prompt=_force)
        args.iface_info = get_iface_info(args.ifindex, args.iface)
    print('  本次使用网卡：idx=%s（%s）' % (
        args.ifindex if args.ifindex is not None else '-', args.iface))
    args.firmware = choose_firmware(args.firmware, args.no_prompt)
    try:
        return daemon_loop(args)
    except KeyboardInterrupt:
        print('\nInterrupted.')
        return 130


def fix_stdio():
    for s in (sys.stdout, sys.stderr):
        try:
            s.reconfigure(encoding='utf-8', errors='replace')
        except Exception:
            pass


if __name__ == '__main__':
    fix_stdio()
    try:
        import hotupdate
        hotupdate.activate()
    except Exception:
        pass
    if len(sys.argv) > 1 and sys.argv[1] == '--internal-exploit':
        sys.argv = ['exploit.py'] + sys.argv[2:]
        import exploit
        sys.exit(exploit.main())
    sys.exit(main() or 0)




