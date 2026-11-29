# 单一定义: light/dark 两套 token. 生成器与校验脚本共用.
TOKENS = [
    # name,                light,      dark
    ('bg-color',           '#f5f5f7',  '#1c1c1e'),
    ('card-bg',            '#ffffff',  '#2c2c2e'),
    ('elevated-bg',        '#ffffff',  '#3a3a3c'),
    ('text-color',         '#1d1d1f',  '#f2f2f7'),
    ('grey',               '#86868b',  '#98989d'),
    ('muted',              '#8e8e93',  '#9b9ba0'),
    ('divider-color',      '#e5e5ea',  '#38383a'),
    ('primary-color',      '#007AFF',  '#0A84FF'),
    ('green',              '#34c759',  '#30d158'),
    ('red',                '#ff3b30',  '#ff453a'),
    ('orange',             '#ff9500',  '#ff9f0a'),
    ('yellow',             '#ffcc00',  '#ffd60a'),
    ('row-hover',          '#f7f8fa',  '#3a3a3c'),
    ('row-zebra',          '#fafafc',  '#232325'),
    ('mark-bg',            '#ffe58f',  '#7a5b00'),
    ('mark-current',       '#ff9500',  '#ff9f0a'),
    ('mark-fg',            '#1d1d1f',  '#f2f2f7'),
    ('lookup-cell-bg',     '#fff8e1',  '#3a2f10'),
    ('lookup-cell-hover',  '#ffefc2',  '#4a3c14'),
    ('chip-bg',            '#f2f2f7',  '#3a3a3c'),
    ('chip-fg',            '#86868b',  '#98989d'),
    ('chip-info-bg',       '#eef4ff',  '#12314f'),
    ('chip-info-fg',       '#0058b3',  '#64b5ff'),
    ('tag-entry-bg',       '#e8f0fe',  '#12314f'),
    ('tag-entry-fg',       '#0058b3',  '#64b5ff'),
    ('editor-bg',          '#fcfcfd',  '#232325'),
    ('switch-track',       '#d6d6db',  '#48484a'),
    ('grid-line',          '#f0f0f2',  '#38383a'),
    ('ok-bg',              '#eaf9ee',  '#12351f'),
    ('ok-fg',              '#1d7a35',  '#30d158'),
    ('err-bg',             '#ffeceb',  '#3a1513'),
    ('err-fg',             '#b3261e',  '#ff6961'),
    ('warn-bg',            '#fff4e5',  '#3a2a0a'),
    ('warn-fg',            '#9a5b00',  '#ffd60a'),
    ('info-bg',            '#f0f6ff',  '#0d2540'),
    ('info-fg',            '#0058b3',  '#64b5ff'),
    ('shadow',             '0 4px 6px rgba(0,0,0,0.05)', '0 4px 10px rgba(0,0,0,0.45)'),
    ('shadow-lift',        '0 6px 10px rgba(0,0,0,0.08)', '0 6px 14px rgba(0,0,0,0.55)'),
    ('shadow-pop',         '0 8px 24px rgba(0,0,0,0.16)', '0 8px 28px rgba(0,0,0,0.6)'),
]

LIGHT = {('--' + n): v for n, v, _ in TOKENS}
DARK = {('--' + n): d for n, _, d in TOKENS}

# 字面量 -> token, 用于把各页硬编码颜色收敛成 var()
LITERAL_MAP = {
    '#ffffff': '--card-bg', '#fff': '--card-bg',
    '#f5f5f7': '--bg-color',
    '#1d1d1f': '--text-color',
    '#e5e5ea': '--divider-color',
    '#86868b': '--grey',
    '#a1a1a6': '--muted', '#8e8e93': '--muted', '#aeaeb2': '--muted', '#c1c1c6': '--muted',
    '#007AFF': '--primary-color', '#007aff': '--primary-color',
    '#34c759': '--green',
    '#ff3b30': '--red',
    '#ff9500': '--orange',
    '#ffcc00': '--yellow',
    '#f7f8fa': '--row-hover',
    '#fafafc': '--row-zebra',
    '#ffe58f': '--mark-bg',
    '#fff8e1': '--lookup-cell-bg', '#ffefc2': '--lookup-cell-hover',
    '#f2f2f7': '--chip-bg',
    '#eef4ff': '--chip-info-bg',
    '#0058b3': '--chip-info-fg',
    '#e8f0fe': '--tag-entry-bg',
    '#fcfcfd': '--editor-bg',
    '#d6d6db': '--switch-track',
    '#f0f0f2': '--grid-line',
    '#eaf9ee': '--ok-bg', '#1d7a35': '--ok-fg',
    '#ffeceb': '--err-bg', '#b3261e': '--err-fg',
    '#fff4e5': '--warn-bg', '#9a5b00': '--warn-fg',
    '#f0f6ff': '--info-bg',
}

FONT_LINES = [
    '--font-ui: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", Roboto, Helvetica, Arial, sans-serif;',
    '--font-mono: Consolas, "SF Mono", Menlo, "DejaVu Sans Mono", "Liberation Mono", monospace;',
]

def root_block(indent='      '):
    lines = [':root {']
    for f in FONT_LINES:
        lines.append(indent + f)
    lines.append(indent + '--border-radius: 12px;')
    for k, v in LIGHT.items():
        lines.append(indent + '%s: %s;' % (k, v))
    lines.append('    }')
    return '\n'.join(lines)

def dark_block(indent='      '):
    lines = [':root[data-theme="dark"] {']
    lines.append(indent + 'color-scheme: dark;')
    for k, v in DARK.items():
        lines.append(indent + '%s: %s;' % (k, v))
    lines.append('    }')
    return '\n'.join(lines)
