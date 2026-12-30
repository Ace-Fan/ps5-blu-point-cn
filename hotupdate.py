#!/usr/bin/env python3
"""热更新：启动时从上游仓库拉取最新版本，尽可能与上游保持同步。

同步范围：上游 commit 中的 **所有文件** 都会进入本地热更体系：
  - 纯数据 / 无本地修改的文件（offsets.py / kaslr_leak.py /
    chains/relapse_offsets.py / external/* / tools/* / 上游未来新增的模块）
    直接写入 hot/，由 import 查找器优先加载；
  - 含本地个性化修改的核心文件（exploit.py / poc.py / vuln_test.py /
    rop.py / chains/relapse*.py）：用构建时内嵌的「上游基线 + 本地版」
    对上游新文件做 **三方合并（diff3）**，冲突时保留本地版——上游修复
    跟进来，本地个性化（中文交互、诊断、11.60 停机修复等）不丢失。
    合并成功并通过接口校验（本地顶层符号不丢失）+ 语法校验后写入 hot/
    热加载；合并失败则回落内置版并把上游版镜像到 hot/upstream_mirror/
    供参考，同时明确告警。
安全防线：所有热替换 .py 先经 compile() 校验；标准库名永不从热补丁加载；
单文件 32MB / 单次更新 256MB 体积上限；临时目录解压 + 原子替换；
chains/__init__.py 永不热替换（内置包 + 热子模块的混合加载才安全）。

可靠性机制：
  - 本地构建指纹（local_fp）：清单记录构建时本地核心文件指纹，升级本地
    版本后旧热覆盖层自动失效（回落内置版），联网后重新三方合并；
  - 文件级哈希（file_hashes）：每次加载前校验 hot/ 内文件完整匹配清单，
    缺失/损坏/被改动时整体回落内置版，避免混用两个版本；
  - 跨进程锁（refresh.lock）：后台线程与 exploit 子进程不会并发写 hot/；
  - 变更摘要（changes）：记录本次同步新增/更新/删除了哪些文件。

环境变量：
  PS5JAIL_NO_HOT=1            禁用热更（不检查也不加载 hot/）
  PS5JAIL_UPDATE_REPO=o/r     更换更新源（默认 Gl0ttis/ps5-blu-point）
"""

import ast
import difflib
import hashlib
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

# 参与三方合并热更的核心文件：本地有个性化修改、上游存在同名文件，与
# tools/gen_patches.py（直接读取本常量）的清单保持一致（基线/本地版内嵌
# 在 hot_patches.py）。offsets.py 也在其中：本地承载上游尚无的 14.40 偏移，
# 若按「纯数据文件」直接热替换会被上游版覆盖掉，故纳入三方合并保住本地条目。
PATCHED = (
    'exploit.py', 'poc.py', 'vuln_test.py', 'rop.py', 'offsets.py',
    'chains/relapse.py', 'chains/relapse_stages.py',
)
# 永不热替换的文件：chains/__init__.py 必须走内置包，子模块才能在
# 内置包与热补丁之间混合加载（反向混合会导致 ImportError）。
PINNED = ('chains/__init__.py',)
# 需要与内置版做哈希比对、上游有改动时告警的核心文件全集
CORE_FILES = PATCHED + PINNED
# 仅镜像参考、不参与合并的非代码文件
MIRROR_FILES = ('README.md', '.gitignore')
MIRROR_SUBDIR = 'upstream_mirror'
# import 查找器强制走内置版本的模块（本地专属文件与镜像目录名）
DENY_FILES = (
    'ps5jail.py', 'auto_load.py', 'hotupdate.py', 'netenv.py',
    'verify.py', 'relapse.py', 'relapse_offsets.py', 'relapse_stages.py',
    'ps5ctl.py', 'push_payload.py', 'rootd.py',
    'tools/gen_patches.py', 'tools/gen_builtins.py',
    MIRROR_SUBDIR,
)
REQUIRED = ('offsets.py', 'chains/relapse_offsets.py')
MAX_FILE_SIZE = 32 * 1024 * 1024      # 单文件上限 32MB
MAX_TOTAL_SIZE = 256 * 1024 * 1024    # 单次更新总体积上限 256MB
LOCK_STALE = 600                      # 刷新锁最长持有 10 分钟（超时视为陈旧锁）
LOCK_WAIT_VERBOSE = 5.0               # --update 等锁最长秒数（auto 不等，直接跳过）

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
    """下载上游该提交的完整快照（tar.gz），返回 {相对路径: bytes}。

    失败自动重试一次；逐文件分块读取并即时限制体积（防压缩炸弹）。
    """
    raw = None
    last = None
    for attempt in (0, 1):
        try:
            raw = _http_get('https://codeload.github.com/%s/tar.gz/%s' % (repo, sha),
                            timeout)
            break
        except Exception as e:
            last = e
            if attempt == 0:
                time.sleep(1.5)
    if raw is None:
        raise last or RuntimeError('下载上游快照失败')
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
            chunks = []
            size = 0
            while True:
                chunk = f.read(256 * 1024)
                if not chunk:
                    break
                size += len(chunk)
                if size > MAX_FILE_SIZE:
                    raise RuntimeError('文件过大：%s' % rel)
                chunks.append(chunk)
            total += size
            if total > MAX_TOTAL_SIZE:
                raise RuntimeError('上游更新总体积超过上限（%dMB）'
                                   % (MAX_TOTAL_SIZE // (1024 * 1024)))
            files[rel] = b''.join(chunks)
    return files


def _validate(files):
    for r in REQUIRED:
        if r not in files:
            raise RuntimeError('上游缺少必要文件 %s' % r)
    for rel, data in files.items():
        if rel.endswith('.py'):
            compile(data.decode('utf-8'), rel, 'exec')


def _patch_data():
    """构建时内嵌的 (上游基线, 本地版) 文本（tools/gen_patches.py 产出）。"""
    try:
        import hot_patches
        d = getattr(hot_patches, 'FILES', {})
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def _merge3(base, local, upstream):
    """三方合并（块级 diff3 语义）。参数均为行列表（保留换行符）。

    同步锚点只取「基线同一区段同时被本地与上游匹配」的块级重叠，
    而非逐行匹配——避免在整段重写的区域内被偶然相同的行"缝合"，
    静默拼接出两方各取一半的坏代码（曾导致合并结果丢失 N 计算）。
    规则：本地未改 → 跟随上游；上游未改 / 双方一致 → 保留本地；
    双方都改且不同 → 冲突，保留本地版（个性化优先，安全不丢逻辑）。
    返回 (合并后的行列表, 冲突数)。
    """
    sm_l = difflib.SequenceMatcher(None, base, local).get_matching_blocks()
    sm_u = difflib.SequenceMatcher(None, base, upstream).get_matching_blocks()
    anchors = []                       # (b0, b1, l0, u0)：基线区段 → 本地/上游起点
    li = ui = 0
    while li < len(sm_l) and ui < len(sm_u):
        bl, bu = sm_l[li], sm_u[ui]
        lo = max(bl.a, bu.a)
        hi = min(bl.a + bl.size, bu.a + bu.size)
        if hi > lo:                    # 双方在基线同一区段均有匹配 → 同步块
            anchors.append((lo, hi,
                            bl.b + (lo - bl.a),
                            bu.b + (lo - bu.a)))
        if bl.a + bl.size <= bu.a + bu.size:
            li += 1
        if bu.a + bu.size <= bl.a + bl.size:
            ui += 1
    out = []
    conflicts = 0
    pb = pa = pu = 0
    for b0, b1, l0, u0 in anchors + [(len(base), len(base),
                                      len(local), len(upstream))]:
        cb = base[pb:b0]
        ca = local[pa:l0]
        cu = upstream[pu:u0]
        if cb == ca:                     # 本地未改动 → 跟随上游
            out.extend(cu)
        elif cb == cu or ca == cu:       # 上游未改动 / 双方一致 → 保留本地
            out.extend(ca)
        else:                            # 双方都改了 → 冲突，保守保留本地
            out.extend(ca)
            conflicts += 1
        if b0 < len(base):
            out.extend(base[b0:b1])      # 同步块：三方内容一致
            n = b1 - b0
            pb, pa, pu = b1, l0 + n, u0 + n
    return out, conflicts


def _unbound_names(src):
    """粗粒度'未赋值先使用'检查（防合并静默丢代码）。

    返回可疑的 (函数名, 变量名) 列表。规则：
    - 全文件任意 import / 模块作用域赋值 / `global` 声明 / 内建 / __file__
      等视为全局可用；含 star import 的文件无法静态判定 → 跳过；
    - 函数作用域：参数、普通赋值、for/with/except 绑定、推导式目标、
      global/nonlocal 声明、嵌套 def/class 名视为已定义，嵌套函数可引用
      外层闭包名；
    - 仅有增广赋值（如 N -= x）的名字：首次增广赋值必须先于首次使用，
      否则判定可疑（现实案例：merge 丢块后 `N -= adj` 在使用之后）。
    UnboundLocalError 这类语法合法的坏合并由此拦截。
    """
    import builtins as _bi
    try:
        tree = ast.parse(src)
    except Exception:
        return []
    bi = set(dir(_bi)) | {'__file__', '__name__', '__doc__', '__package__'}
    for n in ast.walk(tree):
        if isinstance(n, ast.ImportFrom) and any(
                a.name == '*' for a in n.names):
            return []                    # star import：无法静态判定全局名
    g = set(bi)
    declared_global = set()

    def walk_scope(n, in_func):
        """收集全局可用名：任意位置 import、global 声明、模块作用域赋值。"""
        for c in ast.iter_child_nodes(n):
            if isinstance(c, (ast.Import, ast.ImportFrom)):
                for a in c.names:
                    if a.name != '*':
                        g.add((a.asname or a.name).split('.')[0])
                continue
            if isinstance(c, (ast.Global, ast.Nonlocal)):
                declared_global.update(c.names)
                continue
            if isinstance(c, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if not in_func:
                    g.add(c.name)
                walk_scope(c, True)
                continue
            if isinstance(c, ast.Lambda):
                walk_scope(c, True)
                continue
            if isinstance(c, ast.ClassDef):
                if not in_func:
                    g.add(c.name)
                walk_scope(c, in_func)   # 类体近似视为所在作用域
                continue
            if isinstance(c, ast.Name) and isinstance(c.ctx, ast.Store):
                if not in_func:
                    g.add(c.id)
            walk_scope(c, in_func or isinstance(
                c, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)))

    walk_scope(tree, False)
    g |= declared_global

    bad = []

    def check_fn(fn, closure):
        """分析单个函数作用域；嵌套函数以本作用域定义为闭包递归分析。"""
        hard = set(closure)
        first_aug = {}
        seq = []

        def gather(n):
            for c in ast.iter_child_nodes(n):
                if isinstance(c, (ast.FunctionDef, ast.AsyncFunctionDef,
                                  ast.Lambda)):
                    if hasattr(c, 'name'):
                        hard.add(c.name)
                    continue             # 嵌套函数体另行递归分析
                if isinstance(c, ast.ClassDef):
                    hard.add(c.name)
                    gather(c)
                    continue
                if isinstance(c, (ast.Global, ast.Nonlocal)):
                    hard.update(c.names)
                elif isinstance(c, (ast.Import, ast.ImportFrom)):
                    for a in c.names:
                        if a.name != '*':
                            hard.add((a.asname or a.name).split('.')[0])
                elif isinstance(c, ast.Assign):
                    for t in c.targets:
                        for x in ast.walk(t):
                            if isinstance(x, ast.Name):
                                hard.add(x.id)
                elif isinstance(c, ast.AnnAssign):
                    if isinstance(c.target, ast.Name) and c.value is not None:
                        hard.add(c.target.id)
                elif isinstance(c, ast.AugAssign):
                    if isinstance(c.target, ast.Name):
                        first_aug.setdefault(c.target.id, len(seq))
                elif isinstance(c, (ast.For, ast.AsyncFor)):
                    for x in ast.walk(c.target):
                        if isinstance(x, ast.Name):
                            hard.add(x.id)
                elif isinstance(c, (ast.With, ast.AsyncFor)):
                    for i in c.items:
                        if i.optional_vars is not None:
                            for x in ast.walk(i.optional_vars):
                                if isinstance(x, ast.Name):
                                    hard.add(x.id)
                elif isinstance(c, ast.comprehension):
                    for x in ast.walk(c.target):
                        if isinstance(x, ast.Name):
                            hard.add(x.id)
                elif isinstance(c, ast.ExceptHandler):
                    if c.name:
                        hard.add(c.name)
                seq.append(c)
                gather(c)

        for a in (fn.args.args + fn.args.kwonlyargs):
            hard.add(a.arg)
        for extra in (fn.args.vararg, fn.args.kwarg):
            if extra:
                hard.add(extra.arg)
        gather(fn)
        for idx, c in enumerate(seq):
            if isinstance(c, ast.Name) and isinstance(c.ctx, ast.Load):
                nid = c.id
                if nid in hard or nid in g:
                    continue
                if nid in first_aug and first_aug[nid] < idx:
                    continue             # 增广赋值先于本次使用
                bad.append((fn.name, nid))
        def child_fns(n):
            for c in ast.iter_child_nodes(n):
                if isinstance(c, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    yield c
                elif isinstance(c, ast.ClassDef):
                    yield from child_fns(c)

        for sub in child_fns(fn):
            check_fn(sub, hard)              # 闭包 = 本作用域已定义名

    def top_fns(n):
        for c in ast.iter_child_nodes(n):
            if isinstance(c, (ast.FunctionDef, ast.AsyncFunctionDef)):
                yield c
            elif isinstance(c, ast.ClassDef):
                yield from top_fns(c)

    for fn in top_fns(tree):
        check_fn(fn, set())
    return bad


def _top_names(src):
    """模块源码的顶层符号名（函数 / 类 / 赋值），用于接口回归校验。"""
    try:
        tree = ast.parse(src)
    except Exception:
        return set()
    names = set()
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    names.add(t.id)
                elif isinstance(t, (ast.Tuple, ast.List)):
                    for e in t.elts:
                        if isinstance(e, ast.Name):
                            names.add(e.id)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            names.add(node.target.id)
    return names


def _merge_patched(files):
    """对 PATCHED 核心文件做三方合并，返回 (热替换文件, 合并信息, 失败列表, 镜像)。"""
    data = _patch_data()
    out = dict(files)
    merged_info = {}
    failed = []
    mirror = {}
    # PINNED：包 __init__ 永不热替换（见 PINNED 注释）；上游改动仅镜像告警
    for rel in PINNED:
        if rel in files:
            out.pop(rel, None)
            mirror[rel] = files[rel]
    for rel in PATCHED:
        if rel not in files:
            continue                      # 上游已删除该文件 → 内置版继续用
        up_raw = files[rel]
        entry = data.get(rel)
        if not entry:
            out.pop(rel, None)
            mirror[rel] = up_raw
            failed.append(rel)
            continue
        base, local = entry
        try:
            up = up_raw.decode('utf-8')
        except Exception:
            up = None
        if up is None or up == base:
            # 上游该文件无改动（或不可解码）：内置版即最新 / 不可合并，走内置
            out.pop(rel, None)
            continue
        try:
            mlines, nconf = _merge3(base.splitlines(True), local.splitlines(True),
                                    up.splitlines(True))
            msrc = ''.join(mlines)
            compile(msrc, rel, 'exec')
            # 语义回归校验：未赋值先使用（合并静默丢代码的特征）直接拦截
            bad = _unbound_names(msrc)
            if bad:
                raise RuntimeError('合并结果存在未赋值先使用: %s'
                                   % (bad[:3],))
            # 接口回归校验：本地版顶层符号不能在合并结果中丢失
            if not _top_names(local) <= _top_names(msrc):
                raise RuntimeError('合并结果丢失本地顶层符号')
        except Exception:
            out.pop(rel, None)
            mirror[rel] = up_raw
            failed.append(rel)
            continue
        out[rel] = msrc.encode('utf-8')
        merged_info[rel] = nconf
    return out, merged_info, failed, mirror


def _local_hashes():
    """构建时生成的内置核心文件 SHA-256 清单（tools/gen_builtins.py 产出）。"""
    try:
        import hot_builtins
        d = getattr(hot_builtins, 'HASHES', {})
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def _local_fp():
    """本地构建指纹：内置核心文件哈希清单的摘要（随本地代码更新而变）。

    热补丁清单记录应用时的指纹；升级本地程序后指纹不匹配 → 旧合并产物
    自动失效（回落内置版），联网后重新三方合并。
    """
    hashes = _local_hashes()
    if not hashes:
        return ''
    raw = json.dumps(sorted(hashes.items()), separators=(',', ':'))
    return hashlib.sha256(raw.encode('utf-8')).hexdigest()[:16]


def _core_changed(mirror):
    """对比镜像内容与内置清单，返回上游有改动的核心文件列表。"""
    hashes = _local_hashes()
    if not hashes:
        return []
    return sorted(
        rel for rel in CORE_FILES
        if rel in mirror and hashes.get(rel)
        and hashlib.sha256(mirror[rel]).hexdigest() != hashes[rel])


def _manifest_problem(meta, fp=None):
    """校验热补丁清单与 hot/ 内容一致性；返回 None 表示可用，否则返回原因文本。"""
    if not meta or not meta.get('sha'):
        return '尚无热补丁'
    if not isinstance(meta.get('file_hashes'), dict):
        return '旧格式清单（待重新同步）'
    if fp is None:
        fp = _local_fp()
    if fp and meta.get('local_fp') != fp:
        return '本地版本已更新，热补丁已过期（待重新同步）'
    fh = meta['file_hashes']
    for r in REQUIRED:
        if r not in fh:
            return '清单缺少必要文件 %s' % r
    for rel, digest in fh.items():
        p = os.path.join(HOT_DIR, *rel.split('/'))
        if not os.path.isfile(p):
            return '热文件缺失 %s' % rel
        try:
            with open(p, 'rb') as f:
                data = f.read()
        except Exception:
            return '热文件不可读 %s' % rel
        if hashlib.sha256(data).hexdigest() != digest:
            return '热文件校验失败 %s' % rel
    return None


def apply_files(files, sha, repo=None, merged=None, failed=None, mirror=None):
    hot_files = {k: v for k, v in files.items() if k not in MIRROR_FILES}
    mirror_all = dict(mirror or {})
    for rel in MIRROR_FILES:             # README / .gitignore：仅镜像参考
        if rel in files:
            mirror_all[rel] = files[rel]
            hot_files.pop(rel, None)
    core_changed = _core_changed(mirror_all)
    # 与上一次清单对比，生成本次变更摘要（供用户核对同步了什么）
    old_meta = _load_json(META_FILE)
    old_fh = old_meta.get('file_hashes')
    if not isinstance(old_fh, dict):
        old_fh = {}
    new_fh = {rel: hashlib.sha256(data).hexdigest()
              for rel, data in sorted(hot_files.items())}
    changes = {
        'added': sorted(k for k in new_fh if k not in old_fh),
        'changed': sorted(k for k in new_fh
                          if k in old_fh and old_fh[k] != new_fh[k]),
        'removed': sorted(k for k in old_fh if k not in new_fh),
    }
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
    for rel, data in sorted(mirror_all.items()):
        dst = os.path.join(stage, MIRROR_SUBDIR, *rel.split('/'))
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        with open(dst, 'wb') as f:
            f.write(data)
    _save_json(os.path.join(stage, 'manifest.json'), {
        'sha': sha,
        'source': repo or UPDATE_REPO,
        'updated_at': int(time.time()),
        'local_fp': _local_fp(),
        'files': sorted(hot_files),
        'file_hashes': new_fh,
        'changes': changes,
        'mirrored': sorted(mirror_all),
        'merged': dict(merged or {}),
        'merge_failed': sorted(failed or []),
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
            if '/'.join(parts) + '/__init__.py' in PINNED:
                return None
            if self._invalid(fullname, pkg):
                return None
            return importlib.util.spec_from_file_location(
                fullname, pkg, submodule_search_locations=[base])
        mod = base + '.py'
        if os.path.isfile(mod):
            if self._invalid(fullname, mod):
                return None
            return importlib.util.spec_from_file_location(fullname, mod)
        return None

    _rejected = set()

    @classmethod
    def _invalid(cls, fullname, path):
        """加载前语义校验：热文件若'未赋值先使用'（坏合并特征）则拒绝，
        回落内置版本并告警。防止磁盘上遗留的历史坏合并文件生效。"""
        if fullname in cls._rejected:
            return True
        try:
            src = open(path, encoding='utf-8', errors='replace').read()
            compile(src, path, 'exec')
            bad = _unbound_names(src)
        except Exception:
            bad = ['<compile>']
        if bad:
            if fullname not in cls._rejected:
                cls._rejected.add(fullname)
                try:
                    print('[热更新] ⚠ %s 语义校验未通过 %s，本次回落内置版本'
                          % (fullname, bad[:2]))
                except Exception:
                    pass
            return True
        return False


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
    return _manifest_problem(_load_json(META_FILE)) is None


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
    if hot_ready():
        return '%s（%s）' % ((meta.get('sha') or '')[:8], time.strftime(
            '%Y-%m-%d %H:%M', time.localtime(meta.get('updated_at') or 0)))
    prob = _manifest_problem(meta) if meta else None
    return '未启用（%s）' % prob if prob else '未启用'


def _lock_path():
    return os.path.join(ROOT_DIR, 'refresh.lock')


def _acquire_lock(wait=0.0):
    """跨进程互斥锁（目录原子创建）：防止后台线程与 exploit 子进程并发写 hot/。

    只在等锁时短暂重试；陈旧锁（超时或持锁进程已退出）会被自动清理。
    """
    deadline = time.time() + max(0.0, wait)
    while True:
        try:
            os.makedirs(ROOT_DIR, exist_ok=True)
            os.mkdir(_lock_path())
            try:
                with open(os.path.join(_lock_path(), 'pid'), 'w') as f:
                    f.write(str(os.getpid()))
            except Exception:
                pass
            return True
        except FileExistsError:
            stale = False
            try:
                stale = time.time() - os.path.getmtime(_lock_path()) > LOCK_STALE
            except Exception:
                stale = False
            if not stale:
                try:
                    pid = int(open(os.path.join(_lock_path(), 'pid')).read().strip())
                    os.kill(pid, 0)
                except ProcessLookupError:
                    stale = True          # 持锁进程已不存在
                except Exception:
                    pass                  # 无权限/无 pid 文件：只能按时限判断
            if stale:
                shutil.rmtree(_lock_path(), ignore_errors=True)
                continue
            if time.time() >= deadline:
                return False
            time.sleep(0.25)
        except Exception:
            return False


def _release_lock():
    shutil.rmtree(_lock_path(), ignore_errors=True)


def _mark_ok(fp=None, had_hot=None):
    state = _load_json(STATE_FILE)
    state['last_check'] = time.time()
    if fp is not None:
        state['checked_fp'] = fp
    if had_hot is not None:
        state['had_hot'] = bool(had_hot)
    _save_json(STATE_FILE, state)


def _mark_fail(fp=None, had_hot=None):
    """失败后 30 分钟再重试（而不是等满 6 小时）。"""
    state = _load_json(STATE_FILE)
    state['last_check'] = time.time() - CHECK_INTERVAL + RETRY_INTERVAL
    if fp is not None:
        state['checked_fp'] = fp
    if had_hot is not None:
        state['had_hot'] = bool(had_hot)
    _save_json(STATE_FILE, state)


def _should_skip_auto(state, now, fp, hot_ok):
    """auto 模式是否跳过本次检查。

    6 小时节流之外还要满足：
      - 上次检查时的本地指纹与当前一致（升级本地版本后立即重新合并）；
      - 上次检查时热补丁可用而今不可用（被删/损坏）时立即重检。
    """
    if now - float(state.get('last_check') or 0) >= CHECK_INTERVAL:
        return False
    if state.get('checked_fp') != fp:
        return False
    if state.get('had_hot') and not hot_ok:
        return False
    return True


def _short_list(items, limit=6):
    items = list(items)
    if not items:
        return ''
    s = ', '.join(items[:limit])
    if len(items) > limit:
        s += ' 等共 %d 个' % len(items)
    return s


def _print_changes(changes, verbose=False):
    if not isinstance(changes, dict):
        return
    changed = changes.get('changed') or []
    added = changes.get('added') or []
    removed = changes.get('removed') or []
    if not (changed or added or removed):
        return
    parts = []
    for label, keys in (('更新', changed), ('新增', added), ('移除', removed)):
        if keys:
            detail = '（%s）' % _short_list(keys) if verbose else ''
            parts.append('%s %d%s' % (label, len(keys), detail))
    print('[hotupdate] 本次变更：%s' % '、'.join(parts))


def refresh(force=False, verbose=False, auto=False, can_swap=None):
    """检查并应用热更新。

    auto=True   ：遵守 6 小时检查间隔，失败静默，仅在真正更新时打印一行提示。
    force=True  ：立即强制检查（--update），打印过程与错误。
    can_swap    ：可选回调；返回 False 表示当前有越狱进程在跑，先不替换 hot/。
    返回 'updated' / 'current' / None（未检查或失败）。
    """
    fp, hot_ok = '', False
    try:
        if _env_off():
            if verbose:
                print('[hotupdate] 已通过 PS5JAIL_NO_HOT 禁用热更新')
            return None
        fp = _local_fp()
        state = _load_json(STATE_FILE)
        hot_ok = hot_ready()
        if auto and not force and _should_skip_auto(state, time.time(), fp, hot_ok):
            activate()
            return None
        if not _acquire_lock(LOCK_WAIT_VERBOSE if verbose else 0.0):
            if verbose:
                print('[hotupdate] 另一个进程正在检查热更新，本次跳过')
            activate()
            return None
        try:
            return _refresh_locked(force=force, verbose=verbose,
                                   can_swap=can_swap, fp=fp, hot_ok=hot_ok)
        finally:
            _release_lock()
    except Exception as e:
        try:
            _mark_fail(fp or None, hot_ok)
        except Exception:
            pass
        if verbose:
            print('[hotupdate] 更新失败：%s' % e)
        try:
            activate()
        except Exception:
            pass
        return None


def _refresh_locked(force=False, verbose=False, can_swap=None, fp='', hot_ok=False):
    """持锁状态下的实际检查/应用流程（调用方负责释放 refresh.lock）。"""
    meta = _load_json(META_FILE)
    if verbose:
        print('[hotupdate] 更新源：%s' % UPDATE_REPO, flush=True)
    try:
        sha, commit_msg = latest_commit(UPDATE_REPO)
    except Exception as e:
        _mark_fail(fp, hot_ok)
        if verbose:
            print('[hotupdate] 检查失败：%s' % e)
        activate()
        return None
    if (meta.get('sha') == sha and meta.get('source') == UPDATE_REPO
            and 'merged' in meta and _manifest_problem(meta, fp) is None):
        _mark_ok(fp, True)
        activate()
        if verbose:
            print('[hotupdate] 已是最新（上游 %s）' % sha[:8])
        return 'current'
    files = _fetch_tree(UPDATE_REPO, sha)
    files, merged_info, failed, mirror = _merge_patched(files)
    _validate(files)
    if can_swap is not None and not can_swap():
        _mark_fail(fp, hot_ok)
        if verbose:
            print('[hotupdate] 当前有越狱进程在运行，稍后重试')
        activate()
        return None
    apply_files(files, sha, UPDATE_REPO, merged=merged_info,
                failed=failed, mirror=mirror)
    _mark_ok(fp, True)
    activate()
    meta = _load_json(META_FILE)
    n_hot = len(meta.get('files') or [])
    merged = meta.get('merged') or {}
    conf = {r: c for r, c in merged.items() if c}
    print('[hotupdate] 已热更新到上游 %s（%d 个文件热替换，%d 个核心文件三方合并保留个性化），保存在 %s'
          % (sha[:8], n_hot, len(merged), HOT_DIR))
    if commit_msg:
        print('[hotupdate] 上游提交：%s' % commit_msg[:80])
    _print_changes(meta.get('changes'), verbose)
    if conf:
        print('[hotupdate] [!] 合并冲突（已保留本地个性化）：%s'
              % ', '.join('%s(%d 处)' % (r, c) for r, c in sorted(conf.items())))
    mfailed = meta.get('merge_failed') or []
    if mfailed:
        print('[hotupdate] [!] 合并失败（内置版未跟随上游改动，已镜像供参考）：%s'
              % ', '.join(sorted(mfailed)))
        print('[hotupdate] [!] 建议关注上游新版本并评估手动合并。')
    return 'updated'


def _async_worker(can_swap):
    try:
        refresh(auto=True, can_swap=can_swap)
    except Exception:
        pass


def refresh_async(can_swap=None):
    """后台线程做一次自动检查（不阻塞调用方）。

    本周期已检查过、已有检查在跑、或已禁用热更新时直接返回 False。
    """
    global _ASYNC_THREAD
    if _env_off():
        return False
    try:
        state = _load_json(STATE_FILE)
        if _should_skip_auto(state, time.time(), _local_fp(), hot_ready()):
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


def _status_text():
    """人读状态摘要（python3 hotupdate.py 输出）。"""
    lines = []
    meta = _load_json(META_FILE)
    fp = _local_fp()
    prob = _manifest_problem(meta, fp) if meta else '尚无热补丁'
    if _env_off():
        st = '已禁用（PS5JAIL_NO_HOT）'
    elif prob is None:
        st = '已启用：上游 %s，应用时间 %s' % (
            (meta.get('sha') or '')[:8],
            time.strftime('%Y-%m-%d %H:%M:%S',
                          time.localtime(meta.get('updated_at') or 0)))
    else:
        st = '未启用：%s' % prob
    lines.append('状态：%s' % st)
    lines.append('更新源：%s（每 %d 小时检查一次）' % (UPDATE_REPO,
                                                     CHECK_INTERVAL // 3600))
    lines.append('热目录：%s' % HOT_DIR)
    if meta:
        lines.append('上游提交：%s' % (meta.get('sha') or '-'))
        lines.append('本地指纹：清单 %s / 当前 %s' % (
            meta.get('local_fp') or '-', fp or '-'))
        ch = meta.get('changes') or {}
        lines.append('上次变更：更新 %d、新增 %d、移除 %d' % (
            len(ch.get('changed') or []), len(ch.get('added') or []),
            len(ch.get('removed') or [])))
        merged = meta.get('merged') or {}
        lines.append('三方合并：%s' % (
            ', '.join('%s(%d 冲突)' % (r, c) for r, c in sorted(merged.items()))
            or '无'))
        mf = meta.get('merge_failed') or []
        if mf:
            lines.append('合并失败（回落内置）：%s' % ', '.join(mf))
        cc = meta.get('core_changed') or []
        if cc:
            lines.append('内置版落后于上游的核心文件：%s' % ', '.join(cc))
    state = _load_json(STATE_FILE)
    if state.get('last_check'):
        lines.append('上次检查：%s' % time.strftime(
            '%Y-%m-%d %H:%M:%S', time.localtime(float(state['last_check']))))
    return '\n'.join(lines)


def _main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if '--update' in args:
        r = refresh(force=True, verbose=True)
        print(_status_text())
        return 0 if r in ('updated', 'current') else 1
    print(_status_text())
    return 0


if __name__ == '__main__':
    sys.exit(_main())
