#!/usr/bin/env python3
"""向 PS5 的 elfldr（默认 9021 端口）发送 ELF payload 并等待加载结果。

用法：
    python3 push_payload.py <elf 路径> [host] [port]
"""
import os
import socket
import sys
import time


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    path = sys.argv[1]
    host = sys.argv[2] if len(sys.argv) > 2 else '10.77.0.2'
    port = int(sys.argv[3]) if len(sys.argv) > 3 else 9021

    if not os.path.isfile(path):
        print(f'[-] 文件不存在：{path}')
        return 2
    data = open(path, 'rb').read()
    if data[:4] != b'\x7fELF':
        if path.lower().endswith('.bin'):
            print(f'[!] {os.path.basename(path)} 非标准 ELF 头，按 .bin 原样发送')
        else:
            print(f'[-] 不是 ELF 文件：{path}')
            return 2

    try:
        s = socket.create_connection((host, port), timeout=5)
    except OSError as e:
        print(f'[-] 连接 {host}:{port} 失败：{e}')
        return 1

    s.settimeout(1.0)
    t0 = time.time()
    sent = 0
    resp = b''
    try:
        s.sendall(data)
        sent = len(data)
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
        print(f'[-] 发送中断：{e}（已发 {sent}/{len(data)} 字节）')
        return 1
    finally:
        try:
            s.close()
        except OSError:
            pass

    dt = time.time() - t0
    print(f'[+] 已发送 {sent} 字节到 {host}:{port}（{dt:.1f}s），回包 {len(resp)} 字节')
    if resp:
        text = resp[:200].decode('utf-8', 'replace').replace('\n', ' ')
        print(f'    回包：{text}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
