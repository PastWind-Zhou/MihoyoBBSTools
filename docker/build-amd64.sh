#!/bin/sh
# 构建 linux/amd64 镜像并导出为可拷贝到路由器的 tar.gz
# 用法：sh docker/build-amd64.sh
# 可用环境变量覆盖：IMAGE=xxx OUT=xxx.tar.gz
set -eu

cd "$(dirname "$0")/.."

IMAGE="${IMAGE:-mihoyo-bbs:openwrt-amd64}"
OUT="${OUT:-mihoyo-bbs-amd64.tar.gz}"

if docker buildx version >/dev/null 2>&1; then
    echo ">> 使用 buildx 构建 linux/amd64"
    docker buildx build --platform linux/amd64 -f Dockerfile.openwrt -t "$IMAGE" --load .
else
    echo ">> 未检测到 buildx，使用 docker build --platform"
    docker build --platform linux/amd64 -f Dockerfile.openwrt -t "$IMAGE" .
fi

ARCH="$(docker image inspect "$IMAGE" --format '{{.Architecture}}')"
OS="$(docker image inspect "$IMAGE" --format '{{.Os}}')"
echo ">> 架构自检：${OS}/${ARCH}"
if [ "$ARCH" != "amd64" ]; then
    echo "!! 构建产物不是 amd64，已中止，请检查构建平台" >&2
    exit 1
fi

docker save "$IMAGE" | gzip -9 > "$OUT"
echo ">> 已导出 $OUT ($(du -h "$OUT" | cut -f1))"
echo ">> 路由器上执行：docker load -i /tmp/$(basename "$OUT")"
