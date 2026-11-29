import os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
import palette

PAGES = ['index.html','dae_conf.html','dae_log.html','dae_log_raw.html','dae_conn.html',
         'dae_traffic.html','dae_dialer.html','dae_buffer.html','dae_pri.html','dae_redir.html']

ALLOWED_LITERALS = {'#fff'}   # 白字压在主色上的两处: .theme-switch button.on / mark.current

def extract_block(s, opener):
    i = s.index(opener)
    j = s.index('\n    }', i)
    return s[i:j]

def tokens(block):
    return dict(re.findall(r'(--[a-z-]+):\s*([^;]+);', block))

problems = 0
for p in PAGES:
    s = open(p).read()
    light = tokens(extract_block(s, ':root {'))
    dark = tokens(extract_block(s, ':root[data-theme="dark"] {'))
    color_light = {k: v for k, v in light.items() if v.startswith('#') or 'rgba' in v or 'rgb' in v}
    color_dark = {k: v for k, v in dark.items() if v.startswith('#') or 'rgba' in v or 'rgb' in v}

    # 1) 两套 token 名字必须一致
    if set(color_light) != set(color_dark):
        print(f'{p}: token 集合不一致 light-only={set(color_light)-set(color_dark)} dark-only={set(color_dark)-set(color_light)}')
        problems += 1

    # 2) token 之外不允许出现颜色字面量
    rest = s.replace(extract_block(s, ':root {'), '').replace(extract_block(s, ':root[data-theme="dark"] {'), '')
    rest = rest.replace('content="#f5f5f7"', '')          # meta theme-color 是给浏览器的
    rest = re.sub(r'[^:]//[^\n]*', '', rest)             # 去掉 // 注释
    rest = re.sub(r'/\*.*?\*/', '', rest, flags=re.S)    # 去掉 /* */ 注释
    for lit in sorted(ALLOWED_LITERALS):
        rest = rest.replace(lit, '')
    leftovers = sorted(set(re.findall(r'#[0-9a-fA-F]{3,8}\b', rest)))
    leftovers += sorted(set(re.findall(r'rgba?\([^)]*\)', rest)))
    if leftovers:
        print(f'{p}: token 外仍有颜色字面量 {leftovers}')
        problems += 1

    # 3) 必须接入 theme.js
    if 'src="theme.js"' not in s:
        print(f'{p}: 缺少 theme.js'); problems += 1

# 4) 对比度: 正文/次要文字 在 card 与 bg 上
def lum(hexcolor):
    h = hexcolor.lstrip('#')
    if len(h) == 3:
        h = ''.join(c*2 for c in h)
    r, g, b = (int(h[i:i+2], 16)/255 for i in (0, 2, 4))
    def f(c): return c/12.92 if c <= 0.03928 else ((c+0.055)/1.055)**2.4
    return 0.2126*f(r) + 0.7152*f(g) + 0.0722*f(b)

def ratio(a, b):
    la, lb = lum(a), lum(b)
    hi, lo = max(la, lb), min(la, lb)
    return (hi + 0.05) / (lo + 0.05)

pairs = [
    ('text-color on card-bg', 'text-color', 'card-bg', 4.5),
    ('text-color on bg-color', 'text-color', 'bg-color', 4.5),
    ('grey on card-bg', 'grey', 'card-bg', 3.0),
    ('muted on card-bg', 'muted', 'card-bg', 3.0),
    ('primary-color on card-bg', 'primary-color', 'card-bg', 3.0),
    ('ok-fg on ok-bg', 'ok-fg', 'ok-bg', 4.5),
    ('err-fg on err-bg', 'err-fg', 'err-bg', 4.5),
    ('warn-fg on warn-bg', 'warn-fg', 'warn-bg', 4.5),
    ('info-fg on info-bg', 'info-fg', 'info-bg', 4.5),
    ('chip-info-fg on chip-info-bg', 'chip-info-fg', 'chip-info-bg', 4.5),
    ('tag-entry-fg on tag-entry-bg', 'tag-entry-fg', 'tag-entry-bg', 4.5),
]
for theme, table in (('light', palette.LIGHT), ('dark', palette.DARK)):
    for label, fg, bg, want in pairs:
        got = ratio(table['--'+fg], table['--'+bg])
        if got < want:
            print(f'对比度不足 [{theme}] {label}: {got:.2f} < {want}')
            problems += 1
print(f'\n问题: {problems}')
sys.exit(1 if problems else 0)
