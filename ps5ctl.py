#!/usr/bin/env python3
"""ps5ctl —— 与 rootd 守护进程通信的免密客户端。

用法：
  python3 ps5ctl.py ping
  python3 ps5ctl.py status
  python3 ps5ctl.py run exploit.py --log /tmp/ps5_exploit.log -- --firmware 11.60 --payload relapse --iface en5 --target-ip 10.77.0.2 --router-lifetime 0 -v
  python3 ps5ctl.py stop
"""

import json
import socket
import sys

SOCK_PATH = '/tmp/ps5rootd.sock'


def call(req, timeout=10):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    s.connect(SOCK_PATH)
    s.sendall((json.dumps(req, ensure_ascii=False) + '\n').encode())
    data = b''
    while not data.endswith(b'\n'):
        chunk = s.recv(4096)
        if not chunk:
            break
        data += chunk
    s.close()
    return json.loads(data.decode('utf-8', 'replace'))


def main():
    args = sys.argv[1:]
    if not args:
        print(__doc__)
        return 1
    action = args[0]
    if action == 'run':
        if len(args) < 2:
            print('用法：ps5ctl.py run <脚本> [--log <路径>] [-- <参数...>]')
            return 1
        script = args[1]
        rest = args[2:]
        log = None
        if '--' in rest:
            idx = rest.index('--')
            meta, argv = rest[:idx], rest[idx + 1:]
        else:
            meta, argv = rest, []
        if '--log' in meta:
            i = meta.index('--log')
            if i + 1 < len(meta):
                log = meta[i + 1]
        req = {'action': 'run', 'script': script, 'argv': argv}
        if log:
            req['log'] = log
    elif action == 'stop':
        pid = int(args[1]) if len(args) > 1 else None
        req = {'action': 'stop', 'pid': pid}
    else:
        req = {'action': action}
    try:
        resp = call(req)
    except FileNotFoundError:
        print('[-] 根助手守护进程未运行（/tmp/ps5rootd.sock 不存在）')
        return 2
    except ConnectionRefusedError:
        print('[-] 无法连接根助手守护进程')
        return 2
    print(json.dumps(resp, ensure_ascii=False))
    return 0 if resp.get('ok') else 1


if __name__ == '__main__':
    sys.exit(main())
