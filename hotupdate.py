#!/usr/bin/env python3
"""热更新：启动时从上游仓库拉取最新的偏移量 / 利用链模块 / external 载荷。

覆盖范围（白名单，仅这些文件会被上游覆盖）：
  offsets.py  kaslr_leak.py  chains/relapse_offsets.py  external/*
不会覆盖（本地固定，需随 exe 重新发版）：
  exploit.py / poc.py / vuln_test.py / netenv.py / ps5jail.py / auto_load.py
  （Windows / 交互适配），以及 rop.py / chains/relapse.py /
  chains/relapse_stages.py（含本仓库的 11.60 停机修复与新 gadget 用法）。

工作原理：
  - 下载到 ~/.ps5-blu-point-cn/hot/（与 exe 同目录无关，无需管理员权限）；
  - activate() 在 sys.meta_path 最前面注册一个查找器，import offsets / rop /
    kaslr_leak / chains 时优先从 hot/ 加载（PyInstaller 冻结包里同样生效）；
  - 校验：必需文件齐全、所有 .py 可通过 compile()，先解压到临时目录再原子替换；
  - 失败（断网、限流、文件损坏）静默回退到内置版本，不影响越狱。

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
PY_FILES = (
    'offsets.py',
    'kaslr_leak.py',
    'chains/relapse_offsets.py',
)
DATA_DIRS = ('external',)
REQUIRED = ('offsets.py', 'chains/relapse_offsets.py')
# 本仓库自带修复的模块：永远用 exe 内置版本，热补丁不得覆盖。
PINNED = ('rop.py', 'chains/__init__.py', 'chains/relapse.py',
          'chains/relapse_stages.py')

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


def latest_sha(repo=None, timeout=TIMEOUT):
    """返回上游 main 分支最新 commit sha（GitHub API，失败时回退 atom 源）。"""
    repo = repo or UPDATE_REPO
    try:
        raw = _http_get('https://api.github.com/repos/%s/commits/main' % repo, timeout)
        sha = json.loads(raw.decode('utf-8')).get('sha')
        if sha and re.fullmatch(r'[0-9a-f]{40}', sha):
            return sha
    except Exception:
        pass
    txt = _http_get('https://github.com/%s/commits/main.atom' % repo, timeout).decode('utf-8', 'replace')
    m = re.search(r'Grit::Commit/([0-9a-f]{40})', txt)
    if m:
        return m.group(1)
    raise RuntimeError('无法获取上游最新提交')


def _norm_member(name):
    parts = [p for p in name.replace('\\', '/').split('/') if p not in ('', '.')]
    if '..' in parts:
        return None
    if len(parts) < 2:
        return None
    rel = '/'.join(parts[1:])  # 去掉压缩包顶层的 ps5-blu-point-<sha>/ 目录
    if rel in PINNED:
        return None
    if rel in PY_FILES or any(rel.startswith(d + '/') for d in DATA_DIRS):
        return rel
    return None


def _fetch_tree(repo, sha, timeout=30):
    raw = _http_get('https://codeload.github.com/%s/tar.gz/%s' % (repo, sha), timeout)
    files = {}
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
            if len(data) > 32 * 1024 * 1024:
                raise RuntimeError('文件过大：%s' % rel)
            files[rel] = data
    return files


def _validate(files):
    for r in REQUIRED:
        if r not in files:
            raise RuntimeError('上游缺少必要文件 %s' % r)
    for rel, data in files.items():
        if rel.endswith('.py'):
            compile(data.decode('utf-8'), rel, 'exec')


def apply_files(files, sha, repo=None):
    files = {k: v for k, v in files.items() if k not in PINNED}
    os.makedirs(ROOT_DIR, exist_ok=True)
    stage = HOT_DIR + '.new'
    old = HOT_DIR + '.old'
    shutil.rmtree(stage, ignore_errors=True)
    os.makedirs(os.path.join(stage, 'chains'), exist_ok=True)
    for rel, data in files.items():
        if rel in PINNED:
            continue
        dst = os.path.join(stage, *rel.split('/'))
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        with open(dst, 'wb') as f:
            f.write(data)
    _save_json(os.path.join(stage, 'manifest.json'), {
        'sha': sha,
        'source': repo or UPDATE_REPO,
        'updated_at': int(time.time()),
        'files': sorted(files),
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
    """从 hot/ 目录优先加载指定顶层模块的 import 查找器。"""

    def __init__(self, root):
        self.root = root

    def find_spec(self, fullname, path=None, target=None):
        parts = fullname.split('.')
        if not parts or parts[0] not in HOT_TOP:
            return None
        base = os.path.join(self.root, *parts)
        pkg = os.path.join(base, '__init__.py')
        if os.path.isfile(pkg):
            if '/'.join(parts) + '/__init__.py' in PINNED:
                return None
            return importlib.util.spec_from_file_location(
                fullname, pkg, submodule_search_locations=[base])
        mod = base + '.py'
        if os.path.isfile(mod):
            if '/'.join(parts) + '.py' in PINNED:
                return None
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
            sha = latest_sha(UPDATE_REPO)
        except Exception as e:
            _mark_fail()
            if verbose:
                print('[hotupdate] 检查失败：%s' % e)
            activate()
            return None
        if meta.get('sha') == sha and meta.get('source') == UPDATE_REPO and hot_ready():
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
        print('[hotupdate] 已热更新到上游 %s（%d 个文件），保存在 %s' % (sha[:8], len(files), HOT_DIR))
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
