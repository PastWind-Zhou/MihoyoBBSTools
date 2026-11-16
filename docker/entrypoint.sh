#!/bin/sh
# 容器入口：初始化挂载目录后拉起调度器
# 所有启动参数都在 /var/app/config/scheduler.ini（含时区、日志、调度窗口）
set -eu

CONFIG_DIR=/var/app/config
DEFAULTS=/opt/defaults

mkdir -p "$CONFIG_DIR" /var/app/logs

# 挂载目录为空（新建的 volume 或空目录）时，用镜像内置配置初始化。
# 只有三份配置：账号、推送渠道、启动参数（日志已并入 scheduler.ini）。
for f in config.yaml push.ini scheduler.ini; do
    if [ ! -f "$CONFIG_DIR/$f" ]; then
        cp "$DEFAULTS/$f" "$CONFIG_DIR/$f"
        echo "[init] 已生成 $CONFIG_DIR/$f"
    fi
done

echo "[init] 启动：$*"

# 依赖自检：缺模块时直接把 traceback 打到 docker logs，避免容器无声重启
if ! python3 -c "import httpx, yaml, pytz, crontab" 2>/dev/null; then
    echo "[init] 依赖自检失败，明细如下："
    python3 -c "import httpx, yaml, pytz, crontab" || true
    exit 1
fi

# 路由器开机时容器可能先于 WAN 就绪启动，这里最多等 60 秒等 443 可连通（失败也继续）
python3 -c "
import socket, sys, time
for i in range(12):
    try:
        socket.create_connection(('api-takumi.mihoyo.com', 443), timeout=5).close()
        sys.exit(0)
    except OSError:
        print('[init] 等待网络就绪 (%d/12)' % (i + 1), flush=True)
        time.sleep(5)
print('[init] 网络仍未就绪，继续启动', flush=True)
"

exec "$@"
