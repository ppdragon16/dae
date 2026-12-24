#!/bin/sh
# 校验 ui/ 下的静态面板。
#
#   sh tests/run.sh         (或 `make check-ui`)
#
# 分三类:
#   1. 词典 / 主题 token / CSS 变量 / 动态 i18n 的一致性审计
#   2. 各页面与共享脚本的行为测试 (用 Node 桩直接跑页面里的 JS)
#   3. 全部通过时退出码为 0
set -e
cd "$(dirname "$0")/.."

echo '== 一致性审计'
node tests/check_i18n.js
node tests/check_keys.js
python3 tests/check_theme.py
python3 tests/check_vars.py
python3 tests/check_dynamic_i18n.py
node tests/check_narrow.js
node tests/check_assets.js
node tests/check_units.js
node tests/check_visible_refresh.js
node tests/check_history.js
node tests/check_pwa.js
node tests/check_title.js

echo
echo '== 行为测试'
for t in tests/smoke_*.js; do
  printf '  %-28s' "$(basename "$t")"
  if node "$t" >/tmp/check-ui.$$.log 2>&1; then
    echo ' ok'
  else
    echo ' FAIL'
    sed 's/^/    /' /tmp/check-ui.$$.log
    rm -f /tmp/check-ui.$$.log
    exit 1
  fi
done
rm -f /tmp/check-ui.$$.log
echo
echo 'ui checks passed'
