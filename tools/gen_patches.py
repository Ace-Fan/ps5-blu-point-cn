#!/usr/bin/env python3
"""构建时生成 hot_patches.py：内嵌核心文件的「上游基线 + 本地版」文本。

热更新运行时用这两份文本对上游新文件做三方合并（diff3，冲突时保留本地版），
使 exploit.py / poc.py / rop.py / chains/relapse*.py 等含个性化修改的文件
也能跟随上游更新，而本地功能不会丢失。详见 hotupdate.py 的 PATCHED 说明。

用法：python3 tools/gen_patches.py  （在仓库根目录、git 可用、origin/main 已 fetch）
"""
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
from hotupdate import PATCHED  # noqa: E402  单一定义来源（合并候选清单）

HEADER = '"""自动生成：核心文件的上游基线与本地版文本（tools/gen_patches.py）。\n\n不要手工编辑；构建前运行 `python tools/gen_patches.py` 重新生成。\n"""\n\n'


def git(*args):
    return subprocess.run(['git', *args], capture_output=True, check=True).stdout


def main():
    entries = []
    for rel in PATCHED:
        base = git('show', 'origin/main:' + rel)
        with open(os.path.join(ROOT, rel), 'rb') as f:
            local = f.read()
        same = '  # 上游基线与本地一致' if base == local else ''
        entries.append('    %r: (%r, %r),%s' % (rel, base.decode('utf-8'),
                                                local.decode('utf-8'), same))
    body = HEADER + 'FILES = {\n' + '\n'.join(entries) + '\n}\n'
    out = os.path.join(ROOT, 'hot_patches.py')
    with open(out, 'w', encoding='utf-8', newline='\n') as f:
        f.write(body)
    print('生成 %s（%d 个文件）' % (out, len(PATCHED)))
    # 简要校验：可被 import
    import importlib.util
    spec = importlib.util.spec_from_file_location('hot_patches', out)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert set(mod.FILES) == set(PATCHED)
    for rel, (b, l) in mod.FILES.items():
        compile(l, rel, 'exec')
    print('校验通过')


if __name__ == '__main__':
    sys.exit(main())
