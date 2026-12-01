#!/usr/bin/env python3
"""每个页面必须自己定义它用到的所有 CSS 变量（含 nav.js 注入样式用到的）。

light / dark 两套都要有；只在一个主题里定义也算问题——深色模式下会掉色。
"""
import re, sys, glob, os

os.chdir(os.path.dirname(os.path.abspath(__file__)) + '/../uimigrate') if False else None
os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))

def blocks(s):
    """返回 (light, dark) 两组 token 名。"""
    light, dark = set(), set()
    for m in re.finditer(r':root(?P<dark>\[data-theme="dark"\])?\s*\{(?P<body>[^}]*)\}', s):
        body = m.group('body')
        names = set(re.findall(r'(--[a-z0-9-]+)\s*:', body))
        if m.group('dark'):
            dark |= names
        else:
            light |= names
    return light, dark

# nav.js 注入的样式也吃页面的 token; 注释里提到的变量不算"用到"
nav = open('nav.js').read()
nav = re.sub(r'/\*[\s\S]*?\*/', '', nav)
nav = re.sub(r'(^|[^:])//[^\n]*', r'\1', nav, flags=re.M)
nav_used = set(re.findall(r'var\((--[a-z0-9-]+)\)', nav))

# 由脚本在运行时写到 :root 的变量 (不是页面里静态定义的)
RUNTIME_VARS = {'--nav-h'}

problems = 0
for p in sorted(glob.glob('*.html')):
    s = open(p).read()
    used = set(re.findall(r'var\((--[a-z0-9-]+)\)', s)) | nav_used
    # chart.js 在 JS 里拼 var(--chart-N), 静态扫不到; 加载它就等于用了这套色板
    if 'src="chart.js"' in s:
        used |= {f'--chart-{i}' for i in range(1, 9)}
    light, dark = blocks(s)
    if not light and not dark:
        continue
    # 结构性变量 (字体/圆角) 只在 :root 定义一次即可; 关键是"用了但两套都没定义"
    missing = sorted(used - light - dark - RUNTIME_VARS)
    # 颜色类 token 必须两套都有, 否则深色模式下掉色 (结构性变量只需定义一次)
    colorish = {t for t in used if t.startswith('--chart-') or t in ('--primary-color', '--green', '--red')}
    dark_missing = sorted(colorish - dark)
    if missing or dark_missing:
        problems += 1
        if missing:
            print(f'{p}: 未定义 {", ".join(missing)}')
        if dark_missing:
            print(f'{p}: 深色缺 {", ".join(dark_missing)}')

# 给通用元素 (button/input/...) 限定作用域时必须用 :where(#main):
# 带 ID 的选择器是 (1,0,1), 会盖掉组件自己的类规则 —— conf 的文件列表就这样变成
# 白字白底 (现在用 :where 把特异性降回元素级)。
generic = re.compile(r'#main\s+(button|input|select|textarea|a)\b')
for p in sorted(glob.glob('*.html')):
    for m in generic.finditer(open(p).read()):
        problems += 1
        print(f'{p}: 用 :where(#main) 代替 #main {m.group(1)} (否则会盖掉组件类规则)')

print('问题:', problems)
sys.exit(1 if problems else 0)
