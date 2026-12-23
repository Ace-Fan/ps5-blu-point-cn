#!/usr/bin/env python3
"""PS5 越狱后自动加载器（PC 端，规则参考 itsPLK/ps5-webkit-autoloader）。

越狱成功（9021 开放）后：
1. 通过 PS5 上的 FTP（ftpsrv，默认 2121，匿名登录）读取 PS5 文件系统；
   若 FTP 尚未运行，先把 payloads/ftpsrv.elf 推到 9021 引导，等 2121 就绪。
2. 按优先级在 PS5 上查找 ps5_autoloader/autoload.txt：
     a. U 盘根目录：/mnt/usb0 .. /mnt/usb7（最高优先级）
     b. 内部驱动器：/data/ps5_autoloader
3. 找到 autoload.txt -> 按清单顺序逐个下载并推送到 9021：
     - 空行和 # 注释忽略；!毫秒 表示等待（如 !3000 = 等 3 秒）
     - 文件名区分大小写；文件缺失报错并继续
     - 此时不会额外自动启动 Payload Manager（与参考项目一致）
4. 找不到 autoload.txt（或清单里没有有效文件条目）-> 自动启动本地的
   Payload Manager（把 payloads/pldmgr_v0.6.6.elf 推到 9021；8084 已开则跳过）。

加载前会等用户登录并进入 PS5 主屏：读取 vshlog 最近一次 Boot up 时间，并比较
本次开机后的修改时间。唯一登录判据是
/system_data/priv/messages/<用户>/messages.db（用户登录进入主屏时立即更新，
开机时不更新）。注意：/user/temp/_temp.dat（开机+75s 定时创建）与
notification2.db（推送 payload 本身即写入）都与登录无关，会造成登录界面误判，
已明确排除（2026-12-24 实测：在登录界面停留 >75s 即被误判为已登录）。
仅当 messages.db 完全不可读时，才回退为 SceNKUIProcess 进程存在判定。
默认不设时间上限（--home-wait N 可设上限；--no-wait-home 跳过等待）。

用法：
    python3 auto_load.py [--host 10.77.0.2] [--port 9021] [--ftp-port 2121]
                         [--pm path] [--no-pm] [--bootstrap path] [--dry-run]
"""
import argparse
import ftplib
import io
import os
import re
import socket
import sys
import tempfile
import time
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_PM = os.path.join(HERE, 'payloads', 'pldmgr_v0.6.6.elf')
DEFAULT_BOOTSTRAP = os.path.join(HERE, 'payloads', 'ftpsrv.elf')
PM_WEB_PORT = 8084
USB_ROOTS = ['/mnt/usb%d' % i for i in range(8)]
INTERNAL_DIR = '/data/ps5_autoloader'
SUBDIR = 'ps5_autoloader'


def port_open(host, port, timeout=1.5):
    try:
        s = socket.create_connection((host, port), timeout=timeout)
        s.close()
        return True
    except OSError:
        return False


def push_elf(host, port, data, label):
    """把 ELF 字节推给 elfldr。成功返回 True。"""
    try:
        s = socket.create_connection((host, port), timeout=5)
    except OSError as e:
        print('  x 加载失败 %s: 连接 %s:%d 失败: %s' % (label, host, port, e))
        return False
    s.settimeout(1.0)
    t0 = time.time()
    resp = b''
    try:
        s.sendall(data)
        try:
            s.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        deadline = time.time() + 20
        while time.time() < deadline:
            try:
                chunk = s.recv(4096)
            except socket.timeout:
                break
            if not chunk:
                break
            resp += chunk
            if len(resp) > 65536:
                break
    except OSError as e:
        print('  x 加载中断 %s: %s' % (label, e))
        return False
    finally:
        try:
            s.close()
        except OSError:
            pass
    dt = time.time() - t0
    print('  + 已加载 %s: 发送 %d 字节到 %s:%d（%.1fs），回包 %d 字节'
          % (label, len(data), host, port, dt, len(resp)))
    if resp:
        text = ' '.join(resp[:400].decode('utf-8', 'replace').split())
        if text:
            print('    回包: %s' % text[:200])
    return True


def ftp_connect(host, port, timeout=4):
    try:
        f = ftplib.FTP()
        f.connect(host, port, timeout=timeout)
        f.login()
        return f
    except Exception:
        return None


def wait_ftp(host, port, timeout=15):
    end = time.time() + timeout
    while time.time() < end:
        f = ftp_connect(host, port, timeout=2)
        if f is not None:
            return f
        time.sleep(0.7)
    return None


def ftp_size(ftp, path):
    try:
        return ftp.size(path)
    except Exception:
        return None


def find_autoload(ftp):
    """按优先级查找 PS5 上的 ps5_autoloader/autoload.txt，返回所在目录或 None。"""
    candidates = [r + '/' + SUBDIR for r in USB_ROOTS] + [INTERNAL_DIR]
    for d in candidates:
        if ftp_size(ftp, d + '/autoload.txt') is not None:
            return d
    return None


def parse_entries(text):
    """解析清单，返回 [('sleep', ms) | ('file', name)]。"""
    entries = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        if line.startswith('!'):
            num = line[1:].strip()
            if num.isdigit():
                entries.append(('sleep', int(num)))
            else:
                print('  ! 忽略无效延迟指令: %s' % line)
            continue
        entries.append(('file', line))
    return entries


def has_payload_entries(entries):
    return any(kind == 'file' for kind, _ in entries)


def download(ftp, remote, local):
    with open(local, 'wb') as fp:
        ftp.retrbinary('RETR ' + remote, fp.write)
    return os.path.getsize(local)


def ensure_ftp(args):
    """返回已登录的 FTP 连接；必要时先推 ftpsrv 引导；失败返回 None。"""
    ftp = ftp_connect(args.host, args.ftp_port)
    if ftp is not None:
        return ftp
    if args.dry_run:
        print('  ! FTP %d 未开放（dry-run 不推送引导）' % args.ftp_port)
        return None
    if not (args.bootstrap and os.path.isfile(args.bootstrap)):
        print('  ! FTP %d 未开放，且没有 ftpsrv 引导文件 %s' % (args.ftp_port, args.bootstrap))
        return None
    print('[*] PS5 FTP(%d) 未开放，先推送 ftpsrv 引导...' % args.ftp_port)
    try:
        data = open(args.bootstrap, 'rb').read()
    except OSError as e:
        print('  ! 读取引导文件失败: %s' % e)
        return None
    if not push_elf(args.host, args.port, data, 'ftpsrv（引导）'):
        return None
    ftp = wait_ftp(args.host, args.ftp_port, timeout=args.ftp_wait)
    if ftp is not None:
        print('  + PS5 FTP(%d) 已就绪' % args.ftp_port)
    else:
        print('  ! 引导 ftpsrv 后仍无法连接 FTP(%d)' % args.ftp_port)
    return ftp


VSHLOG_PATH = '/system_data/priv/vshlog/vshlog.0.txt'
NOTIF_DB_PATH = '/system_data/priv/mms/notification2.db'
USER_TEMP_DATA = '/user/temp/_temp.dat'


def _ftp_mtime_epoch(ftp, path):
    """用 MDTM 取文件修改时间（UTC epoch）；失败返回 None。"""
    try:
        resp = ftp.sendcmd('MDTM ' + path)
        ts = resp.split()[1]
        dt = datetime.strptime(ts, '%Y%m%d%H%M%S').replace(tzinfo=timezone.utc)
        return int(dt.timestamp())
    except Exception:
        return None


def _last_boot_epoch(ftp):
    """从 vshlog 取最近一次 Boot up 时间（epoch）；失败返回 None。"""
    try:
        buf = io.BytesIO()
        ftp.retrbinary('RETR ' + VSHLOG_PATH, buf.write)
        text = buf.getvalue().decode('utf-8', 'replace')
        best = None
        for line in text.splitlines():
            if 'Boot up' not in line:
                continue
            m = re.match(r'^(\w{3}, \d{1,2} \w{3} \d{4} \d{2}:\d{2}:\d{2} [+-]\d{4})', line)
            if not m:
                continue
            try:
                dt = datetime.strptime(m.group(1), '%a, %d %b %Y %H:%M:%S %z')
                ep = int(dt.timestamp())
                if best is None or ep > best:
                    best = ep
            except Exception:
                pass
        return best
    except Exception:
        return None


# 登录进入主屏后会被写入的“哨兵”文件：
#   /system_data/priv/messages/<用户>/messages.db：实测用户登录进主屏时更新
#       （2026-12-23 05:15:23 进主屏 -> messages.db mtime 05:15:23；开机时不更新），
#       唯一可靠的登录主判据。
# 注意：以下两个文件虽然开机后会出现/更新，但与登录无关，已明确排除：
#   notification2.db —— 推送 payload 本身（elfldr/bootstrap）就会触发通知写入，
#       mtime 必然 >= 开机时间，会把登录界面误判为已登录；
#   /user/temp/_temp.dat —— 开机 +75s 由系统定时创建，在登录界面停留超过 75s
#       也会被误判为已登录（2026-12-24 实测踩坑）。
MESSAGES_DIR = '/system_data/priv/messages'
MESSAGES_DB_NAME = 'messages.db'
LOGIN_SENTINELS = []


def _login_sentinels(ftp):
    """哨兵文件列表 = 固定哨兵 + 各用户的 messages.db。"""
    paths = list(LOGIN_SENTINELS)
    try:
        for name, facts in ftp.mlsd(MESSAGES_DIR):
            if name in ('.', '..') or facts.get('type') != 'dir':
                continue
            p = '%s/%s/%s' % (MESSAGES_DIR, name, MESSAGES_DB_NAME)
            if p not in paths:
                paths.append(p)
    except Exception:
        pass
    return paths


def home_logged_in(ftp, boot_epoch=None, sentinels=None):
    """判断是否已登录进入主屏。

    若本次开机（最近 Boot up）之后，任一哨兵文件被写入（mtime >= boot）即视为
    已登录进主屏；全部可读但都未更新则 False；全部不可读返回 None（调用方退回
    旧的主页标志判定）。
    """
    if boot_epoch is None:
        boot_epoch = _last_boot_epoch(ftp)
    if boot_epoch is None:
        return None
    if sentinels is None:
        sentinels = _login_sentinels(ftp)
    readable = 0
    for path in sentinels:
        mt = _ftp_mtime_epoch(ftp, path)
        if mt is None:
            continue
        readable += 1
        if mt >= boot_epoch:
            return True
    return False if readable else None


def wait_until_home(ftp, timeout=None, settle=5.0):
    """等待用户登录进入 PS5 主屏。

    主判据：home_logged_in()（哨兵文件修改时间 >= 本次开机时间，主判据为
    messages.db）。若无法读取该信号，回退为旧的 SceNKUIProcess 进程判定。
    检测到登录信号后额外等 settle 秒（默认 5.0）让主屏稳定再开始加载。
    timeout 为 None 无限等待；timeout<=0 只检查一次；超时返回 (False, elapsed)。
    """
    t0 = time.time()
    last_msg = -999.0
    boot_epoch = _last_boot_epoch(ftp)
    sentinels = _login_sentinels(ftp)
    while True:
        logged = home_logged_in(ftp, boot_epoch, sentinels)
        if logged is True:
            if timeout is not None and timeout <= 0:
                return True, time.time() - t0
            if settle and settle > 0:
                time.sleep(settle)
            return True, time.time() - t0
        if logged is None:
            # messages.db 不可读（罕见）：退回旧判定（进程出现即算就绪）。
            # 注意 SceNKUIProcess 在登录界面同样存在，此回退可能提前判定；
            # 主路径依赖 messages.db，正常环境下不会走到这里。
            print('  ! messages.db 哨兵不可读，退回 SceNKUIProcess 进程判定（可能提前触发）')
            try:
                items = []
                ftp.retrlines('NLST /proc', items.append)
                if any('SceNKUIProcess' in name for name in items):
                    if timeout is not None and timeout <= 0:
                        return True, time.time() - t0
                    if settle and settle > 0:
                        time.sleep(settle)
                    return True, time.time() - t0
            except Exception:
                pass
        elapsed = time.time() - t0
        if timeout is not None and (timeout <= 0 or elapsed >= timeout):
            return False, elapsed
        if elapsed - last_msg >= 10.0:
            last_msg = elapsed
            print('  ... 等待用户登录进入 PS5 主屏（已等 %ds）' % int(elapsed))
        time.sleep(0.6)


def fallback_payload_manager(args):
    """未找到 autoload.txt 时自动启动 Payload Manager。"""
    if args.no_pm:
        print('  ! --no-pm：跳过自动启动 Payload Manager')
        return 0
    if port_open(args.host, PM_WEB_PORT):
        print('  + Payload Manager 已在运行（http://%s:%d），跳过重复加载'
              % (args.host, PM_WEB_PORT))
        return 0
    if not os.path.isfile(args.pm):
        print('  ! 未找到 Payload Manager: %s' % args.pm)
        return 1
    try:
        data = open(args.pm, 'rb').read()
    except OSError as e:
        print('  ! 读取 Payload Manager 失败: %s' % e)
        return 1
    return 0 if push_elf(args.host, args.port, data, 'Payload Manager') else 1


def load_from_txt(args, ftp, dirpath):
    """按 PS5 上的 autoload.txt 顺序下载并推送。返回退出码。"""
    cfg_path = dirpath + '/autoload.txt'
    buf = []
    ftp.retrlines('RETR ' + cfg_path, buf.append)
    entries = parse_entries('\n'.join(buf))
    if not has_payload_entries(entries):
        print('  ! %s 无有效文件条目（只有注释/延迟指令），按未配置处理' % cfg_path)
        return None
    print('  + 找到 autoload.txt（%s），按清单加载（不自动启动 Payload Manager）' % cfg_path)
    sent = 0
    failed = 0
    tmpdir = tempfile.mkdtemp(prefix='ps5_autoload_')
    try:
        for kind, val in entries:
            if kind == 'sleep':
                print('  ... 等待 %d ms' % val)
                time.sleep(val / 1000.0)
                continue
            name = val
            if args.no_pm and 'pldmgr' in name.lower():
                print('  ! --no-pm：跳过清单中的 Payload Manager 条目 %s' % name)
                continue
            if 'pldmgr' in name.lower() and port_open(args.host, PM_WEB_PORT):
                print('  + Payload Manager 已在运行（http://%s:%d），跳过条目 %s'
                      % (args.host, PM_WEB_PORT, name))
                continue
            remote = dirpath + '/' + name
            if ftp_size(ftp, remote) is None:
                print('  x 清单文件不存在: %s（目录 %s）' % (name, dirpath))
                failed += 1
                continue
            local = os.path.join(tmpdir, os.path.basename(name))
            try:
                size = download(ftp, remote, local)
            except Exception as e:
                print('  x 下载 %s 失败: %s' % (name, e))
                failed += 1
                continue
            if args.dry_run:
                print('  [dry-run] 将加载 %s（%d 字节）' % (name, size))
                sent += 1
                continue
            try:
                data = open(local, 'rb').read()
            except OSError as e:
                print('  x 读取 %s 失败: %s' % (name, e))
                failed += 1
                continue
            if push_elf(args.host, args.port, data, name):
                sent += 1
            else:
                failed += 1
    finally:
        try:
            for f in os.listdir(tmpdir):
                os.remove(os.path.join(tmpdir, f))
            os.rmdir(tmpdir)
        except OSError:
            pass
    print('  -> autoload.txt 完成: 成功 %d 个，失败 %d 个' % (sent, failed))
    return 0 if failed == 0 else 1


def main():
    ap = argparse.ArgumentParser(description='PS5 越狱后自动加载器')
    ap.add_argument('--host', default='10.77.0.2')
    ap.add_argument('--port', type=int, default=9021)
    ap.add_argument('--ftp-port', type=int, default=2121)
    ap.add_argument('--ftp-wait', type=float, default=15.0)
    ap.add_argument('--pm', default=DEFAULT_PM)
    ap.add_argument('--no-pm', action='store_true', help='不自动加载 Payload Manager（回退与清单中的 pldmgr 条目都跳过）')
    ap.add_argument('--bootstrap', default=DEFAULT_BOOTSTRAP)
    ap.add_argument('--dry-run', action='store_true', help='只检查并打印计划，不推送任何 payload')
    ap.add_argument('--home-wait', type=float, default=None, help='等待用户登录进入主屏的最长秒数（默认不限，一直等到登录进入主屏）')
    ap.add_argument('--always-wait', action='store_true', help='兼容参数：等同不设 --home-wait（无限等待）')
    ap.add_argument('--no-wait-home', action='store_true', help='不等待登录/主页，立即加载')
    ap.add_argument('--settle', type=float, default=5.0, help='检测到登录后额外等待的秒数（默认 5.0，让主屏稳定再加载）')
    args = ap.parse_args()

    ftp = ensure_ftp(args)
    if ftp is not None:
        if not args.no_wait_home:
            if args.dry_run:
                timeout = 0
            elif args.always_wait:
                timeout = None
            else:
                timeout = args.home_wait
            ready, waited = wait_until_home(ftp, timeout, settle=args.settle)
            if ready:
                print('  + 用户已登录进入主屏（等待 %.1fs）' % waited)
            elif timeout is not None and timeout <= 0:
                print('  ! dry-run：尚未检测到已登录进入主屏')
            else:
                print('  ! 等待登录进入主屏超时（%ds），继续自动加载' % int(waited))
        try:
            dirpath = find_autoload(ftp)
            if dirpath:
                rc = load_from_txt(args, ftp, dirpath)
                if rc is not None:
                    return rc
            else:
                print('[*] PS5 上未找到 ps5_autoloader/autoload.txt（U 盘根目录与 /data 均无）')
        finally:
            try:
                ftp.quit()
            except Exception:
                try:
                    ftp.close()
                except Exception:
                    pass
    else:
        print('  ! 无法读取 PS5 文件系统（FTP 不可用），按未配置处理')

    print('[*] 自动启动 Payload Manager（%s）' % args.pm)
    return fallback_payload_manager(args)


if __name__ == '__main__':
    sys.exit(main())
