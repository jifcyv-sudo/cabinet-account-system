#!/usr/bin/env bash
# 维护状态开关：改代码前打开，改完关闭
# 用法：tools/maintenance.sh on query|submit|both
#       tools/maintenance.sh off query|submit|both
set -e
action="$1"; target="${2:-both}"
case "$action" in on|off) ;; *) echo "用法: $0 on|off [query|submit|both]"; exit 1;; esac
flag=$([ "$action" = "on" ] && echo true || echo false)
python3 - "$flag" "$target" <<'PY'
import json, sys, datetime
flag = sys.argv[1] == 'true'
target = sys.argv[2]
path = 'maintenance.json'
data = json.load(open(path, encoding='utf-8'))
keys = ['query', 'submit'] if target == 'both' else [target]
for k in keys:
    data[k] = flag
data['updated_at'] = datetime.datetime.now().astimezone().strftime('%Y-%m-%dT%H:%M:%S%z')
open(path, 'w', encoding='utf-8').write(json.dumps(data, ensure_ascii=False, indent=2) + '\n')
print(','.join(f'{k}={str(data[k]).lower()}' for k in keys))
PY
git add maintenance.json
git commit -q -m "维护状态：${target} ${action}"
git push -q origin main
echo "已推送：$(date '+%H:%M:%S')"
