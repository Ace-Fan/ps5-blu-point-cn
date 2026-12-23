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

# 参与三方合并热更的文件：这些文件在本地有个性化修改，且上游存在同名文件。
# 与 hotupdate.PATCHED 保持一致。
PATCHED = (
    'exploit.py',
    'poc.py',
    'vuln_test.py',
    'rop.py',
    'chains/__init__.py',
    'chains/relapse.py',
    'chains/relapse_stages.py',
)

HEADER = '"""自动生成：核心文件的上游基线与本地版文本（tools/gen_patches.py）。\n\n不要手工编辑；构建前运行 `python tools/gen_patches.py` 重新生成。\n"""\n\n'


def git(*args):
    return subprocess.run(['git', *args], capture_output=True, check=True).stdout


def main():
    entries = []
    for rel in PATCHED:
        base = git('show', 'origin/main:' + rel)
        with open(rel, 'rb') as f:
            local = f.read()
        same = '  # 上游基线与本地一致' if base == local else ''
        entries.append('    %r: (%r, %r),%s' % (rel, base.decode('utf-8'),
                                                local.decode('utf-8'), same))
    body = HEADER + 'FILES = {\n' + '\n'.join(entries) + '\n}\n'
    out = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                       'hot_patches.py')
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
