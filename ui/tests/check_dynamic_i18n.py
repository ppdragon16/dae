#!/usr/bin/env python3
"""脚本里生成的 markup 带 data-i18n* 时，插入后必须再调一次 I18N.apply(root)。

页面的 I18N.apply(document) 发生在 DOMContentLoaded，早于脚本里 innerHTML=...
建出来的节点；那些节点上的 data-i18n 不补一次就永远是源语言（中文）。
"""
import re, sys, glob, os

os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
problems = 0
for p in sorted(glob.glob('*.html')):
    if p.endswith('.bak.html'):
        continue
    s = open(p).read()
    for m in re.finditer(r'<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>', s, re.S):
        body = m.group(1)
        keys = re.findall(r'data-i18n(?:-placeholder|-title)?="([^"]+)"', body)
        if not keys:
            continue
        # 只要在脚本里对非 document 的 root 调过 apply 就算处理过
        roots = [r.strip() for r in re.findall(r'I18N\.apply\(([^)]*)\)', body)]
        if not any(r and r != 'document' for r in roots):
            problems += 1
            print(f'{p}: 脚本内 data-i18n {sorted(set(keys))} 但没有对插入的节点调用 I18N.apply')
print('问题:', problems)
sys.exit(1 if problems else 0)
