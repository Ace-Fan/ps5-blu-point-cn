#!/usr/bin/env python3
"""热更新：启动时从上游仓库拉取最新版本，尽可能与上游保持同步。

同步范围：上游 commit 中的 **所有文件** 都会进入本地热更体系：
  - 可直接热替换的文件（offsets.py / kaslr_leak.py / chains/relapse_offsets.py /
    external/* / tools/* / 上游未来新增的模块）写入 hot/，由 import 查找器
    优先加载；
  - 深度本地化或含本地修复、不能覆盖内置版的文件（exploit.py / poc.py /
    vuln_test.py / rop.py / chains/relapse*.py 等），全部镜像保存在
    hot/upstream_mirror/ 下，并对照构建时生成的 SHA-256 清单
    （hot_builtins.py）做 **核心变更告警**：上游核心文件有改动时明确提示
    「内置版未跟随，建议关注新版本」，不再静默忽略。
安全防线：所有可直接热替换的 .py 先经 compile() 校验；标准库名永不从热补丁
加载；单文件 32MB / 单次更新 256MB 体积上限；临时目录解压 + 原子替换。

环境变量：
  PS5JAIL_NO_HOT=1            禁用热更（不检查也不加载 hot/）
  PS5JAIL_UPDATE_REPO=o/r     更换更新源（默认 Gl0ttis/ps5-blu-point）
"""

import importlib.util
import io
import json
import os
import re
import shutil
import sys
import tarfile
import threading
import time
import urllib.request

UPDATE_REPO = (os.environ.get('PS5JAIL_UPDATE_REPO') or '').strip() or 'Gl0ttis/ps5-blu-point'
ROOT_DIR = os.path.join(os.path.expanduser('~'), '.ps5-blu-point-cn')
HOT_DIR = os.path.join(ROOT_DIR, 'hot')
META_FILE = os.path.join(HOT_DIR, 'manifest.json')
STATE_FILE = os.path.join(ROOT_DIR, 'state.json')
CHECK_INTERVAL = 6 * 3600      # 自动检查间隔：6 小时
RETRY_INTERVAL = 1800          # 检查/下载失败后的重试间隔：30 分钟
TIMEOUT = 8                    # 单次网络请求超时（秒）

HOT_TOP = ('offsets', 'rop', 'kaslr_leak', 'chains')
# 镜像名单：这些文件不覆盖内置版本（深度本地化 / 含本地修复），但会镜像到
# hot/upstream_mirror/ 下，并参与核心变更告警（对照 hot_builtins.py 清单）。
MIRROR_FILES = (
    'exploit.py', 'poc.py', 'vuln_test.py', 'README.md', '.gitignore',
    'rop.py', 'chains/__init__.py', 'chains/relapse.py',
    'chains/relapse_stages.py',
)
# 参与变更告警的核心代码文件（README / .gitignore 等非代码文件不告警）
CORE_FILES = (
    'exploit.py', 'poc.py', 'vuln_test.py', 'rop.py',
    'chains/__init__.py', 'chains/relapse.py', 'chains/relapse_stages.py',
)
MIRROR_SUBDIR = 'upstream_mirror'
# import 查找器强制走内置版本的模块（含镜像目录名，双保险）
DENY_FILES = (
    'exploit.py', 'poc.py', 'vuln_test.py',
    'ps5jail.py', 'auto_load.py', 'hotupdate.py', 'netenv.py',
    MIRROR_SUBDIR,
)
REQUIRED = ('offsets.py', 'chains/relapse_offsets.py')
# 含本仓库修复的利用链核心：import 时强制走内置版本；镜像变更时告警。
PINNED = ('rop.py', 'chains/__init__.py', 'chains/relapse.py',
          'chains/relapse_stages.py')
MAX_FILE_SIZE = 32 * 1024 * 1024      # 单文件上限 32MB
MAX_TOTAL_SIZE = 256 * 1024 * 1024    # 单次更新总体积上限 256MB

# 常见标准库顶层名（sys.stdlib_module_names 在 3.10+ 才有，旧版本用这份兜底，
# 防止上游文件与标准库同名时在 meta_path 最前面遮蔽 stdlib）。
_STDLIB_FALLBACK = frozenset((
    'abc', 'argparse', 'array', 'ast', 'asynchat', 'asyncio', 'asyncore',
    'atexit', 'base64', 'bdb', 'binascii', 'binhex', 'bisect', 'builtins',
    'bz2', 'calendar', 'cgi', 'cgitb', 'chunk', 'cmath', 'cmd', 'code',
    'codecs', 'codeop', 'collections', 'colorsys', 'compileall', 'concurrent',
    'configparser', 'contextlib', 'contextvars', 'copy', 'copyreg', 'cProfile',
    'crypt', 'csv', 'ctypes', 'curses', 'dataclasses', 'datetime', 'dbm',
    'decimal', 'difflib', 'dis', 'distutils', 'doctest', 'email', 'encodings',
    'ensurepip', 'enum', 'errno', 'faulthandler', 'fcntl', 'filecmp',
    'fileinput', 'fnmatch', 'fractions', 'ftplib', 'functools', 'gc', 'getopt',
    'getpass', 'gettext', 'glob', 'graphlib', 'gzip', 'hashlib', 'heapq',
    'hmac', 'html', 'http', 'imaplib', 'importlib', 'inspect', 'io', 'ipaddress',
    'itertools', 'json', 'keyword', 'linecache', 'locale', 'logging', 'lzma',
    'mailbox', 'mailcap', 'marshal', 'math', 'mimetypes', 'mmap',
    'modulefinder', 'multiprocessing', 'netrc', 'nis', 'nntplib', 'numbers',
    'operator', 'optparse', 'os', 'pathlib', 'pdb', 'pickle', 'pickletools',
    'pipes', 'pkgutil', 'platform', 'plistlib', 'poplib', 'posixpath', 'pprint',
    'profile', 'pstats', 'pty', 'pwd', 'py_compile', 'pyclbr', 'pydoc',
    'queue', 'quopri', 'random', 're', 'readline', 'reprlib', 'resource',
    'rlcompleter', 'runpy', 'sched', 'secrets', 'select', 'selectors', 'shelve',
    'shlex', 'shutil', 'signal', 'site', 'smtpd', 'smtplib', 'sndhdr',
    'socket', 'socketserver', 'sqlite3', 'ssl', 'stat', 'statistics', 'string',
    'stringprep', 'struct', 'subprocess', 'sunau', 'symtable', 'sys',
    'sysconfig', 'syslog', 'tabnanny', 'tarfile', 'telnetlib', 'tempfile',
    'termios', 'textwrap', 'threading', 'time', 'timeit', 'tkinter', 'token',
    'tokenize', 'trace', 'traceback', 'tracemalloc', 'tty', 'turtle', 'types',
    'typing', 'unicodedata', 'unittest', 'urllib', 'uuid', 'venv', 'warnings',
    'wave', 'weakref', 'webbrowser', 'wsgiref', 'xml', 'xmlrpc', 'zipapp',
    'zipfile', 'zipimport', 'zlib', 'zoneinfo',
))

_FINDER = None
_ASYNC_LOCK = threading.Lock()
_ASYNC_THREAD = None


def _env_off():
    return os.environ.get('PS5JAIL_NO_HOT', '').strip().lower() not in ('', '0', 'false', 'off', 'no')


def _load_json(path):
    try:
        with open(path, 'r', encoding='utf-8') as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save_json(path, data):
    try:
        d = os.path.dirname(path)
        if d:
            os.makedirs(d, exist_ok=True)
        tmp = path + '.tmp'
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        os.replace(tmp, path)
    except Exception:
        pass


def _http_get(url, timeout):
    req = urllib.request.Request(url, headers={
        'User-Agent': 'ps5-blu-point-cn-hotupdate',
        'Accept': 'application/json, */*',
    })
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def latest_commit(repo=None, timeout=TIMEOUT):
    """返回上游 main 分支最新 (commit sha, 提交说明首行)。"""
    repo = repo or UPDATE_REPO
    try:
        raw = _http_get('https://api.github.com/repos/%s/commits/main' % repo, timeout)
        j = json.loads(raw.decode('utf-8'))
        sha = j.get('sha')
        if sha and re.fullmatch(r'[0-9a-f]{40}', sha):
            msg = ((j.get('commit') or {}).get('message') or '').strip().splitlines()
            return sha, (msg[0] if msg else '')
    except Exception:
        pass
    txt = _http_get('https://github.com/%s/commits/main.atom' % repo, timeout).decode('utf-8', 'replace')
    m = re.search(r'Grit::Commit/([0-9a-f]{40})', txt)
    if m:
        return m.group(1), ''
    raise RuntimeError('无法获取上游最新提交')


def latest_sha(repo=None, timeout=TIMEOUT):
    """返回上游 main 分支最新 commit sha（兼容旧接口）。"""
    return latest_commit(repo, timeout)[0]


def _norm_member(name):
    """归一化上游压缩包成员路径；除路径穿越外全部放行（镜像名单在 apply 时分流）。"""
    parts = [p for p in name.replace('\\', '/').split('/') if p not in ('', '.')]
    if '..' in parts:
        return None
    if len(parts) < 2:
        return None
    return '/'.join(parts[1:])  # 去掉压缩包顶层的 ps5-blu-point-<sha>/ 目录


def _fetch_tree(repo, sha, timeout=30):
    raw = _http_get('https://codeload.github.com/%s/tar.gz/%s' % (repo, sha), timeout)
    files = {}
    total = 0
    with tarfile.open(fileobj=io.BytesIO(raw), mode='r:gz') as tf:
        for m in tf.getmembers():
            if not m.isfile():
                continue
            rel = _norm_member(m.name)
            if not rel:
                continue
            f = tf.extractfile(m)
            if f is None:
                continue
            data = f.read()
            if len(data) > MAX_FILE_SIZE:
                raise RuntimeError('文件过大：%s' % rel)
            total += len(data)
            if total > MAX_TOTAL_SIZE:
                raise RuntimeError('上游更新总体积超过上限（%dMB）' % (MAX_TOTAL_SIZE // (1024 * 1024)))
            files[rel] = data
    return files


def _validate(files):
    for r in REQUIRED:
        if r not in files:
            raise RuntimeError('上游缺少必要文件 %s' % r)
    for rel, data in files.items():
        # 只对可直接热替换的 .py 做语法校验；镜像文件仅供比对，不影响更新
        if rel.endswith('.py') and rel not in MIRROR_FILES:
            compile(data.decode('utf-8'), rel, 'exec')


def _local_hashes():
    """构建时生成的内置核心文件 SHA-256 清单（tools/gen_builtins.py 产出）。"""
    try:
        import hot_builtins
        d = getattr(hot_builtins, 'HASHES', {})
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def _core_changed(mirror):
    """对比镜像内容与内置清单，返回上游有改动的核心文件列表。"""
    import hashlib
    hashes = _local_hashes()
    if not hashes:
        return []
    return sorted(
        rel for rel in CORE_FILES
        if rel in mirror and hashes.get(rel)
        and hashlib.sha256(mirror[rel]).hexdigest() != hashes[rel])


def apply_files(files, sha, repo=None):
    hot_files = {k: v for k, v in files.items() if k not in MIRROR_FILES}
    mirror = {k: v for k, v in files.items() if k in MIRROR_FILES}
    core_changed = _core_changed(mirror)
    os.makedirs(ROOT_DIR, exist_ok=True)
    stage = HOT_DIR + '.new'
    old = HOT_DIR + '.old'
    shutil.rmtree(stage, ignore_errors=True)
    os.makedirs(os.path.join(stage, 'chains'), exist_ok=True)
    for rel, data in sorted(hot_files.items()):
        dst = os.path.join(stage, *rel.split('/'))
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        with open(dst, 'wb') as f:
            f.write(data)
    for rel, data in sorted(mirror.items()):
        dst = os.path.join(stage, MIRROR_SUBDIR, *rel.split('/'))
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        with open(dst, 'wb') as f:
            f.write(data)
    _save_json(os.path.join(stage, 'manifest.json'), {
        'sha': sha,
        'source': repo or UPDATE_REPO,
        'updated_at': int(time.time()),
        'files': sorted(hot_files),
        'mirrored': sorted(mirror),
        'core_changed': core_changed,
    })
    shutil.rmtree(old, ignore_errors=True)
    if os.path.isdir(HOT_DIR):
        os.replace(HOT_DIR, old)
    try:
        os.replace(stage, HOT_DIR)
    except Exception:
        if os.path.isdir(old) and not os.path.isdir(HOT_DIR):
            os.replace(old, HOT_DIR)
        raise
    shutil.rmtree(old, ignore_errors=True)
    return _load_json(META_FILE)


class _HotFinder:
    """从 hot/ 目录优先加载模块的 import 查找器。

    凡 hot/ 中实际存在的模块（无论顶层还是子包）都会命中，因此上游新增的
    模块/目录无需改代码即可被加载；PINNED / DENY_FILES 强制走内置版本。
    """

    def __init__(self, root):
        self.root = root

    def find_spec(self, fullname, path=None, target=None):
        parts = fullname.split('.')
        if not parts or any(not p for p in parts):
            return None
        # 标准库名永不从热补丁加载（查找器位于 meta_path 最前，防止遮蔽 stdlib）
        if parts[0] in getattr(sys, 'stdlib_module_names', _STDLIB_FALLBACK):
            return None
        rel = '/'.join(parts)
        # 包目录（如 chains/relapse）与模块文件（如 poc.py）两种形态都要排除；
        # DENY 中的目录名（如 upstream_mirror）也要拦下其全部子模块
        if (parts[0] in DENY_FILES
                or rel in PINNED or rel in DENY_FILES
                or rel + '.py' in PINNED or rel + '.py' in DENY_FILES):
            return None
        base = os.path.join(self.root, *parts)
        pkg = os.path.join(base, '__init__.py')
        if os.path.isfile(pkg):
            return importlib.util.spec_from_file_location(
                fullname, pkg, submodule_search_locations=[base])
        mod = base + '.py'
        if os.path.isfile(mod):
            return importlib.util.spec_from_file_location(fullname, mod)
        return None


def _purge_pinned():
    """删除旧版热补丁里遗留的 PINNED 模块，避免覆盖本地修复。"""
    ok = True
    for rel in PINNED:
        p = os.path.join(HOT_DIR, *rel.split('/'))
        if os.path.isfile(p):
            try:
                os.remove(p)
            except Exception:
                ok = False
    return ok


def hot_ready():
    if _env_off():
        return False
    _purge_pinned()  # 尽力清理遗留文件；删不掉也不影响，查找器会跳过 PINNED
    meta = _load_json(META_FILE)
    if not meta.get('sha'):
        return False
    for r in REQUIRED:
        if not os.path.isfile(os.path.join(HOT_DIR, *r.split('/'))):
            return False
    return True


def activate():
    """把 hot/ 目录挂到 import 链最前面（幂等）。已存在有效热补丁时返回 True。"""
    global _FINDER
    if _env_off() or not hot_ready():
        return False
    if _FINDER is None:
        _FINDER = _HotFinder(HOT_DIR)
        sys.meta_path.insert(0, _FINDER)
    return True


def describe():
    meta = _load_json(META_FILE)
    if not hot_ready():
        return '未启用'
    return '%s（%s）' % ((meta.get('sha') or '')[:8], time.strftime(
        '%Y-%m-%d %H:%M', time.localtime(meta.get('updated_at') or 0)))


def _mark_ok():
    state = _load_json(STATE_FILE)
    state['last_check'] = time.time()
    _save_json(STATE_FILE, state)


def _mark_fail():
    """失败后 30 分钟再重试（而不是等满 6 小时）。"""
    state = _load_json(STATE_FILE)
    state['last_check'] = time.time() - CHECK_INTERVAL + RETRY_INTERVAL
    _save_json(STATE_FILE, state)


def refresh(force=False, verbose=False, auto=False, can_swap=None):
    """检查并应用热更新。

    auto=True   ：遵守 6 小时检查间隔，失败静默，仅在真正更新时打印一行提示。
    force=True  ：立即强制检查（--update），打印过程与错误。
    can_swap    ：可选回调；返回 False 表示当前有越狱进程在跑，先不替换 hot/。
    返回 'updated' / 'current' / None（未检查或失败）。
    """
    try:
        if _env_off():
            if verbose:
                print('[hotupdate] 已通过 PS5JAIL_NO_HOT 禁用热更新')
            return None
        state = _load_json(STATE_FILE)
        now = time.time()
        meta = _load_json(META_FILE)
        if auto and not force and now - float(state.get('last_check') or 0) < CHECK_INTERVAL:
            activate()
            return None
        if verbose:
            print('[hotupdate] 更新源：%s' % UPDATE_REPO, flush=True)
        try:
            sha, commit_msg = latest_commit(UPDATE_REPO)
        except Exception as e:
            _mark_fail()
            if verbose:
                print('[hotupdate] 检查失败：%s' % e)
            activate()
            return None
        if (meta.get('sha') == sha and meta.get('source') == UPDATE_REPO
                and meta.get('mirrored') is not None and hot_ready()):
            _mark_ok()
            activate()
            if verbose:
                print('[hotupdate] 已是最新（上游 %s）' % sha[:8])
            return 'current'
        files = _fetch_tree(UPDATE_REPO, sha)
        _validate(files)
        if can_swap is not None and not can_swap():
            _mark_fail()
            if verbose:
                print('[hotupdate] 当前有越狱进程在运行，稍后重试')
            activate()
            return None
        apply_files(files, sha, UPDATE_REPO)
        _mark_ok()
        activate()
        meta = _load_json(META_FILE)
        n_hot = len(meta.get('files') or [])
        n_mirror = len(meta.get('mirrored') or [])
        print('[hotupdate] 已热更新到上游 %s（%d 个文件可热替换，%d 个核心文件已镜像），保存在 %s'
              % (sha[:8], n_hot, n_mirror, HOT_DIR))
        if commit_msg:
            print('[hotupdate] 上游提交：%s' % commit_msg[:80])
        changed = meta.get('core_changed') or []
        if changed:
            print('[hotupdate] [!] 上游核心文件有改动（内置版未跟随）：%s' % ', '.join(changed))
            print('[hotupdate] [!] 这些文件含本仓库修复，不会被覆盖；建议关注上游新版本并评估合并。')
        return 'updated'
    except Exception as e:
        try:
            _mark_fail()
        except Exception:
            pass
        if verbose:
            print('[hotupdate] 更新失败：%s' % e)
        try:
            activate()
        except Exception:
            pass
        return None


def _async_worker(can_swap):
    try:
        refresh(auto=True, can_swap=can_swap)
    except Exception:
        pass


def refresh_async(can_swap=None):
    """后台线程做一次自动检查（不阻塞调用方）。

    6 小时内已检查过、已有检查在跑、或已禁用热更新时直接返回 False。
    """
    global _ASYNC_THREAD
    if _env_off():
        return False
    try:
        state = _load_json(STATE_FILE)
        if time.time() - float(state.get('last_check') or 0) < CHECK_INTERVAL:
            return False
        with _ASYNC_LOCK:
            if _ASYNC_THREAD is not None and _ASYNC_THREAD.is_alive():
                return False
            t = threading.Thread(target=_async_worker, args=(can_swap,),
                                 daemon=True, name='hotupdate')
            _ASYNC_THREAD = t
            t.start()
        return True
    except Exception:
        return False
