#!/bin/sh
# OpenWrt x86-64 一键部署：导入镜像 + 建目录 + 启动容器
# 用法：
#   sh deploy-openwrt.sh [镜像包路径]      默认 /tmp/mihoyo-bbs-amd64.tar.gz
#   DATA=/data2/MihoyoBBS sh deploy-openwrt.sh
# 调度窗口 / 任务名 / 验证码 webhook 改 config/scheduler.ini，docker restart 生效
set -eu

IMAGE="${IMAGE:-mihoyo-bbs:openwrt-amd64}"
DATA="${DATA:-/data2/MihoyoBBS}"
TAR="${1:-/tmp/mihoyo-bbs-amd64.tar.gz}"

echo ">> Docker 数据目录：$(docker info --format '{{.DockerRootDir}}')"

if [ -f "$TAR" ]; then
    echo ">> 导入镜像 $TAR"
    docker load -i "$TAR"
else
    echo ">> 未找到 $TAR，跳过导入（假定镜像已存在）"
fi

ARCH="$(docker image inspect "$IMAGE" --format '{{.Architecture}}' 2>/dev/null || echo missing)"
echo ">> 镜像架构：$ARCH"
if [ "$ARCH" != "amd64" ]; then
    echo "!! 镜像架构不是 amd64，已中止" >&2
    exit 1
fi

echo ">> 准备持久化目录 $DATA/{config,logs}"
mkdir -p "$DATA/config" "$DATA/logs"

echo ">> 重建容器"
docker rm -f mihoyo-bbs >/dev/null 2>&1 || true

# 所有启动参数（时区、日志、调度窗口、任务名、告警）均在 config/scheduler.ini 中配置
# 改完 docker restart 生效，无需改本脚本
docker run -d --name mihoyo-bbs --restart unless-stopped \
    -v "$DATA/config:/var/app/config" \
    -v "$DATA/logs:/var/app/logs" \
    "$IMAGE" >/dev/null

echo ">> 容器状态：$(docker inspect -f '{{.State.Status}}' mihoyo-bbs)"
echo ">> 最近日志："
docker logs --tail 15 mihoyo-bbs 2>&1 || true
echo ">> 完成。跟踪日志：docker logs -f mihoyo-bbs"
