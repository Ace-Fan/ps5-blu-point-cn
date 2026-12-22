#!/usr/bin/env python3
"""PS5 利用根权限守护进程 (root helper daemon).

只提供白名单内的操作：
  - run   以 root 启动 ps5-blu-point 下的指定脚本，输出重定向到日志文件
  - stop  结束由本守护进程启动的进程（或白名单内的残留监听进程）
  - status 查看当前由本守护进程管理的进程
  - ping  存活探测

通过 Unix Socket /tmp/ps5rootd.sock 与普通用户进程通信，避免每次
采用 osascript 弹窗输入管理员密码。
"""

import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time

SOCK_PATH = '/tmp/ps5rootd.sock'
PROJECT_DIR = '/Users/songwufan/ps5-blu-point'
ALLOWED_SCRIPTS = {'exploit.py', 'poc.py', 'vuln_test.py'}
LOG_DIR = '/tmp'

_children = {}
_lock = threading.Lock()


def _resolve_python():
    """尽量使用带完整依赖的 python3 解释器。"""
    for p in (
        '/Users/songwufan/.workbuddy/binaries/python/versions/3.13.12/bin/python3',
        '/usr/local/bin/python3',
        '/opt/homebrew/bin/python3',
        '/usr/bin/python3',
    ):
        if os.path.exists(p):
            return p
    return sys.executable


def _do_run(req):
    script = req.get('script', '')
    if script not in ALLOWED_SCRIPTS:
        return {'ok': False, 'error': f'script not allowed: {script}'}
    argv = req.get('argv', [])
    if not isinstance(argv, list) or any(not isinstance(a, str) for a in argv):
        return {'ok': False, 'error': 'invalid argv'}
    log = req.get('log') or f'{LOG_DIR}/ps5_{script}.log'
    if not isinstance(log, str) or not log.startswith(LOG_DIR + '/'):
        return {'ok': False, 'error': 'log path must be under /tmp'}
    logf = open(log, 'ab', buffering=0)
    proc = subprocess.Popen(
        [_resolve_python(), '-u', os.path.join(PROJECT_DIR, script)] + argv,
        cwd=PROJECT_DIR, stdout=logf, stderr=subprocess.STDOUT,
        stdin=subprocess.DEVNULL, start_new_session=True,
    )
    with _lock:
        _children[proc.pid] = (proc, script, log)
    return {'ok': True, 'pid': proc.pid, 'log': log}


def _do_stop(req):
    pid = req.get('pid')
    killed = []
    with _lock:
        entries = dict(_children)
    targets = []
    if isinstance(pid, int):
        targets = [pid]
    else:
        # 未指定则停止所有由本进程启动、且仍在运行的实例
        targets = [p for p, (proc, _, _) in entries.items() if proc.poll() is None]
    for p in targets:
        try:
            os.killpg(os.getpgid(p), signal.SIGKILL)
            killed.append(p)
        except ProcessLookupError:
            pass
        except Exception:
            try:
                os.kill(p, signal.SIGKILL)
                killed.append(p)
            except Exception:
                pass
    return {'ok': True, 'killed': killed}


def _do_status(_req):
    with _lock:
        items = []
        for p, (proc, script, log) in list(_children.items()):
            if proc.poll() is None:
                items.append({'pid': p, 'script': script, 'log': log})
            else:
                _children.pop(p, None)
    return {'ok': True, 'running': items}


def _handle(conn):
    try:
        data = b''
        while not data.endswith(b'\n'):
            chunk = conn.recv(4096)
            if not chunk:
                break
            data += chunk
        req = json.loads(data.decode('utf-8', 'replace') or '{}')
        action = req.get('action')
        if action == 'ping':
            resp = {'ok': True, 'ts': time.time()}
        elif action == 'run':
            resp = _do_run(req)
        elif action == 'stop':
            resp = _do_stop(req)
        elif action == 'status':
            resp = _do_status(req)
        else:
            resp = {'ok': False, 'error': f'unknown action: {action}'}
    except Exception as e:
        resp = {'ok': False, 'error': str(e)}
    try:
        conn.sendall((json.dumps(resp, ensure_ascii=False) + '\n').encode())
    except Exception:
        pass
    finally:
        conn.close()


def main():
    try:
        os.unlink(SOCK_PATH)
    except FileNotFoundError:
        pass
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(SOCK_PATH)
    os.chmod(SOCK_PATH, 0o666)
    srv.listen(16)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=_handle, args=(conn,), daemon=True).start()


if __name__ == '__main__':
    main()
