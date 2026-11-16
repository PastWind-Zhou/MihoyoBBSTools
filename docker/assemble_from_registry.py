#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""不依赖 Docker，直接从 registry 拉取基础镜像层，并按 docker save v1.1 规范组装镜像 tar。

产出结构（docker load 可直接识别）：
    manifest.json
    <config sha256>.json
    <layer id>/VERSION
    <layer id>/layer.tar

基础层来自国内镜像源（默认 docker.1panel.live），应用层在本地生成，
包含项目源码、三份配置（config.yaml / push.ini / scheduler.ini，日志已并入
scheduler.ini）、以及预先铺好的纯 Python 依赖（/opt/pylibs），
因此容器启动时无需 apk / pip 联网。

用法：
    python docker/assemble_from_registry.py
    python docker/assemble_from_registry.py --tag mihoyo-bbs:openwrt-amd64 --out dist/mihoyo-bbs-amd64.tar
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CACHE_DIR = ROOT / ".cache" / "image"

DEFAULT_MIRROR = "https://docker.1panel.live"
DEFAULT_PYPI = "https://pypi.tuna.tsinghua.edu.cn/simple"

MANIFEST_ACCEPT = ", ".join([
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
])

# 纯 Python 依赖（有 py3-none-any wheel），按依赖关系列全
WHEEL_PACKAGES = [
    "httpx",
    "httpcore",
    "h11",
    "anyio",
    "sniffio",
    "certifi",
    "idna",
    "typing_extensions",
    "pytz",
]

# 只有 sdist 的包：正则从源码包中取出需要的纯 Python 部分
# 1) PyYAML 取 lib/yaml/*.py（不用 C 扩展）  2) crontab 是包目录，整包取出
SDIST_PACKAGES = {
    "PyYAML": re.compile(r"^[^/]+/lib/(yaml/[^/]+\.py)$"),
    "crontab": re.compile(r"^[^/]+/(?:src/)?(crontab/[^/]+\.py)$"),
}

# 运行期必须存在的顶层模块，构建时强校验，避免"装了个空壳"
REQUIRED_MODULES = [
    "httpx", "httpcore", "h11", "anyio", "sniffio", "certifi", "idna",
    "typing_extensions", "pytz", "yaml", "crontab",
]

EXCLUDE_DIRS = {
    ".git", ".github", ".cnb", "__pycache__", "logs", ".workbuddy",
    "dist", "docker_full", "kube", ".pytest_cache", ".idea", ".vscode", ".cache",
}
EXCLUDE_SUFFIX = (".pyc", ".pyo", ".tar", ".tar.gz", ".log")


# --------------------------------------------------------------------------- #
# HTTP
# --------------------------------------------------------------------------- #

def _urlopen(url: str, headers: dict | None = None, timeout: int = 120):
    req = urllib.request.Request(url, headers=headers or {})
    return urllib.request.urlopen(req, timeout=timeout)


def _read_all(url: str, headers: dict | None = None, timeout: int = 120, retries: int = 3) -> bytes:
    """完整读取 URL。优先用 curl（对代理更稳），失败再退回 urllib 并重试。"""
    if shutil.which("curl"):
        try:
            return _curl_fetch(url, headers)
        except Exception as exc:  # noqa: BLE001
            print(f"      curl 失败（{exc}），改用 urllib")

    last_exc: Exception | None = None
    for attempt in range(retries):
        try:
            with _urlopen(url, headers, timeout) as resp:
                return resp.read()
        except urllib.error.HTTPError:
            raise
        except Exception as exc:  # noqa: BLE001  连接中断/超时都重试
            last_exc = exc
            wait = 2 * (attempt + 1)
            print(f"      网络异常（{type(exc).__name__}），{wait}s 后重试 {attempt + 1}/{retries}")
            time.sleep(wait)
    raise RuntimeError(f"下载失败：{url}\n{last_exc}") from last_exc


def _curl_fetch(url: str, headers: dict | None = None) -> bytes:
    if not shutil.which("curl"):
        raise RuntimeError("curl 不可用")
    fd, path = tempfile.mkstemp(prefix="dl-")
    os.close(fd)  # Windows 下必须关闭句柄，否则 curl 无法写入
    tmp = Path(path)
    try:
        cmd = ["curl", "-sSL", "--retry", "3", "--retry-delay", "2",
               "--max-time", "600", "-o", str(tmp)]
        for k, v in (headers or {}).items():
            cmd += ["-H", f"{k}: {v}"]
        cmd.append(url)
        subprocess.run(cmd, check=True, capture_output=True)
        return tmp.read_bytes()
    finally:
        tmp.unlink(missing_ok=True)


def _parse_bearer(challenge: str) -> dict:
    out = {}
    for k, v in re.findall(r'(\w+)="([^"]*)"', challenge):
        out[k] = v
    return out


def registry_get(url: str, accept: str = MANIFEST_ACCEPT, token: str | None = None) -> bytes:
    """带匿名 token 流程的 registry GET（遇到 401 时向 realm 换 token 再重试）。"""
    headers = {"Accept": accept, "User-Agent": "assemble-image/1.0"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        return _read_all(url, headers)
    except urllib.error.HTTPError as e:
        if e.code != 401:
            raise
        challenge = e.headers.get("WWW-Authenticate", "")
        if not challenge.lower().startswith("bearer"):
            raise
        info = _parse_bearer(challenge)
        q = {"service": info.get("service", ""), "scope": info.get("scope", "")}
        token_url = info["realm"] + "?" + urllib.parse.urlencode({k: v for k, v in q.items() if v})
        tok = json.loads(_read_all(token_url).decode("utf-8"))
        new_token = tok.get("token") or tok.get("access_token")
        return registry_get(url, accept, new_token)


# --------------------------------------------------------------------------- #
# 拉取基础镜像
# --------------------------------------------------------------------------- #

def resolve_manifest_digest(mirror: str, repo: str, ref: str) -> tuple[str, str]:
    """返回 (digest, accept)，digest 为 amd64 平台清单摘要。"""
    url = f"{mirror}/v2/{repo}/manifests/{ref}"
    raw = registry_get(url)
    data = json.loads(raw.decode("utf-8"))
    if "manifests" in data:  # manifest list / OCI index
        for m in data["manifests"]:
            p = m.get("platform") or {}
            if p.get("architecture") == "amd64" and p.get("os") == "linux":
                return m["digest"], m["mediaType"]
        raise RuntimeError("清单里没有 linux/amd64 平台")
    return f"sha256:{hashlib.sha256(raw).hexdigest()}", data.get("mediaType", "")


def fetch_manifest(mirror: str, repo: str, digest: str) -> dict:
    raw = registry_get(f"{mirror}/v2/{repo}/manifests/{digest}")
    return json.loads(raw.decode("utf-8"))


def fetch_blob(mirror: str, repo: str, digest: str) -> bytes:
    name = digest.split(":", 1)[1]
    cache = CACHE_DIR / "blobs" / name
    if cache.exists():
        raw = cache.read_bytes()
        if "sha256:" + hashlib.sha256(raw).hexdigest() == digest:
            print(f"      层缓存命中 {name[:16]}…")
            return raw
        cache.unlink()

    raw = registry_get(f"{mirror}/v2/{repo}/blobs/{digest}",
                       accept="application/vnd.docker.image.rootfs.diff.tar.gzip, */*")
    got = "sha256:" + hashlib.sha256(raw).hexdigest()
    if got != digest:
        raise RuntimeError(f"blob 校验失败 {digest} != {got}")
    cache.parent.mkdir(parents=True, exist_ok=True)
    cache.write_bytes(raw)
    return raw


# --------------------------------------------------------------------------- #
# PyPI 依赖
# --------------------------------------------------------------------------- #

def _version_key(v: str) -> str:
    """把版本号里的数字段补零后拼成可比较的字符串。"""
    return re.sub(r"\d+", lambda m: m.group().zfill(9), v)


def _is_prerelease(v: str) -> bool:
    return bool(re.search(r"(dev|rc|alpha|beta|a\d+|b\d+)", v.lower()))


def pypi_pick(index_url: str, name: str, want: str) -> str:
    """在 simple 索引里挑选候选文件，want 为 'wheel' 或 'sdist'；跳过预发布版。"""
    html = _read_all(f"{index_url}/{name}/", timeout=60).decode("utf-8", "replace")
    hrefs = re.findall(r'href="([^"#]+)', html)

    def norm(s: str) -> str:
        return re.sub(r"[-_.]+", "-", s).lower()

    target = norm(name)
    cands = []
    for h in hrefs:
        full = urllib.parse.urljoin(f"{index_url}/{name}/", h)
        fname = full.rsplit("/", 1)[-1]
        low = fname.lower()
        if want == "wheel":
            if not low.endswith(".whl") or "none-any" not in low:
                continue
            pkg, ver = fname.split("-")[0], fname.split("-")[1]
        else:
            if low.endswith(".whl"):
                continue
            if not low.endswith((".tar.gz", ".zip")):
                continue
            pkg = fname.split("-")[0]
            ver = re.sub(r"\.(tar\.gz|zip)$", "", fname[len(pkg) + 1:], flags=re.I)
        if norm(pkg) != target or _is_prerelease(ver):
            continue
        cands.append((_version_key(ver), full))
    if not cands:
        raise RuntimeError(f"在索引里找不到 {name} 的 {want}")
    cands.sort(key=lambda x: x[0])
    return cands[-1][1]


def _download_cached(url: str, subdir: str = "pypi") -> bytes:
    name = url.rsplit("/", 1)[-1].split("?")[0]
    cache = CACHE_DIR / subdir / name
    if cache.exists():
        print(f"      [cache] {name}")
        return cache.read_bytes()
    data = _read_all(url)
    cache.parent.mkdir(parents=True, exist_ok=True)
    cache.write_bytes(data)
    return data


def stage_python_libs(pypi: str, dest: Path) -> list[str]:
    dest.mkdir(parents=True, exist_ok=True)
    installed = []
    for name in WHEEL_PACKAGES:
        url = pypi_pick(pypi, name, "wheel")
        print(f"  [pypi] {url.rsplit('/', 1)[-1]}")
        blob = _download_cached(url)
        with zipfile.ZipFile(io.BytesIO(blob)) as zf:
            zf.extractall(dest)
        installed.append(name)

    for name, pattern in SDIST_PACKAGES.items():
        url = pypi_pick(pypi, name, "sdist")
        print(f"  [pypi] {url.rsplit('/', 1)[-1]} (sdist)")
        blob = _download_cached(url)
        if url.lower().endswith(".zip"):
            zf = zipfile.ZipFile(io.BytesIO(blob))
            names = zf.namelist()
            read = zf.read
        else:
            tf = tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz")
            names = tf.getnames()
            read = lambda n: tf.extractfile(n).read()  # noqa: E731

        hit = 0
        for n in names:
            m = pattern.match(n)
            if not m:
                continue
            rel = m.group(1)
            target = dest / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(read(n))
            hit += 1
        if not hit:
            raise RuntimeError(f"{name} 源码包里没有匹配到任何文件，规则需要更新：{pattern.pattern}")
        installed.append(f"{name}(sdist)")
    return installed


def verify_python_libs(dest: Path) -> None:
    """构建期强校验：模块必须在位，且能用 -S 模式（隔离 site-packages）真实导入。"""
    missing = [
        m for m in REQUIRED_MODULES
        if not (dest / m / "__init__.py").exists() and not (dest / f"{m}.py").exists()
    ]
    if missing:
        raise RuntimeError(f"/opt/pylibs 缺少模块：{', '.join(missing)}")

    code = (
        "import httpx, httpcore, h11, anyio, sniffio, certifi, idna, "
        "typing_extensions, pytz, yaml, crontab;print('ok')"
    )
    env = dict(os.environ)
    env["PYTHONPATH"] = str(dest)
    proc = subprocess.run(
        [sys.executable, "-S", "-c", code],
        env=env, cwd=str(dest.parent), capture_output=True, text=True, timeout=180,
    )
    if proc.returncode != 0:
        raise RuntimeError("依赖自检失败：\n" + (proc.stderr or proc.stdout))
    print(f"      自检通过：{len(REQUIRED_MODULES)} 个模块可导入")


# --------------------------------------------------------------------------- #
# 组装
# --------------------------------------------------------------------------- #

def add_bytes(tf: tarfile.TarFile, name: str, data: bytes, mode: int = 0o644) -> None:
    ti = tarfile.TarInfo(name)
    ti.size = len(data)
    ti.mode = mode
    ti.mtime = 0
    ti.uid = ti.gid = 0
    ti.uname = ti.gname = "root"
    tf.addfile(ti, io.BytesIO(data))


def add_dir(tf: tarfile.TarFile, name: str) -> None:
    ti = tarfile.TarInfo(name.rstrip("/") + "/")
    ti.type = tarfile.DIRTYPE
    ti.mode = 0o755
    ti.mtime = 0
    ti.uid = ti.gid = 0
    ti.uname = ti.gname = "root"
    tf.addfile(ti)


def build_app_layer(pylibs: Path, out_path: Path) -> None:
    # 三份配置：账号、推送渠道、启动参数。日志已并入 scheduler.ini。
    config_files = {
        "config.yaml": (ROOT / "config" / "config.yaml").read_bytes(),
        "push.ini": (ROOT / "config" / "push.ini").read_bytes(),
        "scheduler.ini": (ROOT / "config" / "scheduler.ini").read_bytes(),
    }

    with tarfile.open(out_path, "w", format=tarfile.PAX_FORMAT) as tf:
        add_dir(tf, "var")
        add_dir(tf, "var/app")
        add_dir(tf, "var/app/logs")
        add_dir(tf, "var/app/config")
        add_dir(tf, "opt")
        add_dir(tf, "opt/defaults")

        # 项目源码
        count = 0
        for path in sorted(ROOT.rglob("*")):
            rel = path.relative_to(ROOT)
            parts = rel.parts
            if any(p in EXCLUDE_DIRS for p in parts[:-1]) or parts[0] in EXCLUDE_DIRS:
                continue
            if path.is_dir():
                continue
            if path.name.endswith(EXCLUDE_SUFFIX):
                continue
            if rel.as_posix() in ("config/config.yaml", "config/push.ini", "config/scheduler.ini"):
                continue  # 由下面单独写入容器版本
            if rel.as_posix().startswith("docker/assemble_from_registry.py"):
                continue
            mode = 0o755 if path.suffix == ".sh" else 0o644
            add_bytes(tf, f"var/app/{rel.as_posix()}", path.read_bytes(), mode)
            count += 1

        # 配置：运行时目录 + 首次启动种子
        for fname, data in config_files.items():
            add_bytes(tf, f"var/app/config/{fname}", data)
            add_bytes(tf, f"opt/defaults/{fname}", data)

        # 预置依赖
        add_dir(tf, "opt/pylibs")
        lib_count = 0
        for path in sorted(pylibs.rglob("*")):
            if path.is_dir():
                continue
            rel = path.relative_to(pylibs).as_posix()
            add_bytes(tf, f"opt/pylibs/{rel}", path.read_bytes())
            lib_count += 1

    print(f"  应用层：{count} 个项目文件，{lib_count} 个依赖文件")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mirror", default=DEFAULT_MIRROR)
    ap.add_argument("--base", default="library/python:3.12-alpine")
    ap.add_argument("--pypi", default=DEFAULT_PYPI)
    ap.add_argument("--tag", default="mihoyo-bbs:openwrt-amd64")
    ap.add_argument("--out", default="dist/mihoyo-bbs-amd64.tar")
    ap.add_argument("--keep-work", action="store_true")
    args = ap.parse_args()

    if ":" in args.base:
        repo, ref = args.base.split(":", 1)
    else:
        repo, ref = args.base, "latest"

    work = Path(tempfile.mkdtemp(prefix="assemble-image-"))
    print(f"工作目录：{work}")

    try:
        print(f"[1/5] 解析清单 {args.mirror}/v2/{repo}:{ref}")
        digest, _ = resolve_manifest_digest(args.mirror, repo, ref)
        manifest = fetch_manifest(args.mirror, repo, digest)
        print(f"      清单 {digest[:19]}… 共 {len(manifest['layers'])} 层")

        print("[2/5] 拉取 config 与各层并校验")
        cfg_raw = fetch_blob(args.mirror, repo, manifest["config"]["digest"])
        base_cfg = json.loads(cfg_raw.decode("utf-8"))
        diff_ids = []
        layer_tars = []
        for i, layer in enumerate(manifest["layers"], 1):
            blob = fetch_blob(args.mirror, repo, layer["digest"])
            if layer["mediaType"].endswith("gzip"):
                raw_tar = gzip.decompress(blob)
            else:
                raw_tar = blob
            d = hashlib.sha256(raw_tar).hexdigest()
            diff_ids.append("sha256:" + d)
            layer_tars.append(raw_tar)
            print(f"      层{i} {d[:16]}… {len(raw_tar)/1048576:.1f}MB")

        if base_cfg["rootfs"]["diff_ids"] != diff_ids:
            raise RuntimeError("层 diff_id 与基础镜像 config 不一致，拒绝继续")

        print("[3/5] 下载 Python 依赖到 /opt/pylibs")
        pylibs = work / "pylibs"
        libs = stage_python_libs(args.pypi, pylibs)
        print(f"      {', '.join(libs)}")
        verify_python_libs(pylibs)

        print("[4/5] 生成应用层")
        app_layer = work / "app-layer.tar"
        build_app_layer(pylibs, app_layer)
        app_tar = app_layer.read_bytes()
        app_diff = "sha256:" + hashlib.sha256(app_tar).hexdigest()

        # 组装 config
        config = dict(base_cfg)
        env_map = {}
        for item in base_cfg.get("config", {}).get("Env", []):
            k, _, v = item.partition("=")
            env_map[k] = v
        env_map.update({
            "PYTHONPATH": "/opt/pylibs",
            "PYTHONUNBUFFERED": "1",
            "PYTHONIOENCODING": "utf-8",
            "LANG": "C.UTF-8",
        })
        inner = config.setdefault("config", {})
        inner["Env"] = [f"{k}={v}" for k, v in env_map.items()]
        inner["WorkingDir"] = "/var/app"
        inner["Entrypoint"] = ["/var/app/docker/entrypoint.sh"]
        inner["Cmd"] = ["python3", "./docker/scheduler.py"]
        inner["Volumes"] = {"/var/app/config": {}, "/var/app/logs": {}}
        config["rootfs"]["diff_ids"] = diff_ids + [app_diff]
        config.setdefault("history", []).append({
            "created": "2026-11-15T00:00:00Z",
            "created_by": "assemble_from_registry.py",
            "comment": "app layer: source + vendored python libs",
        })
        if "container" in config:
            config.pop("container")
        if "container_config" in config:
            config.pop("container_config")

        cfg_bytes = json.dumps(config, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        cfg_sha = hashlib.sha256(cfg_bytes).hexdigest()

        print("[5/5] 写出 docker save v1.1 tar")
        out = Path(args.out)
        if not out.is_absolute():
            out = ROOT / out
        out.parent.mkdir(parents=True, exist_ok=True)

        layer_ids = [d.split(":")[1] for d in diff_ids] + [app_diff.split(":")[1]]
        all_tars = layer_tars + [app_tar]

        with tarfile.open(out, "w", format=tarfile.PAX_FORMAT) as tf:
            add_bytes(tf, f"{cfg_sha}.json", cfg_bytes)
            for lid, data in zip(layer_ids, all_tars):
                add_dir(tf, lid)
                add_bytes(tf, f"{lid}/VERSION", b"1.0\n")
                add_bytes(tf, f"{lid}/layer.tar", data)
            manifest_json = [{
                "Config": f"{cfg_sha}.json",
                "RepoTags": [args.tag],
                "Layers": [f"{lid}/layer.tar" for lid in layer_ids],
            }]
            add_bytes(tf, "manifest.json",
                      json.dumps(manifest_json, ensure_ascii=False).encode("utf-8"))

        gz = out.with_suffix(out.suffix + ".gz")
        with open(out, "rb") as src, gzip.open(gz, "wb", compresslevel=9) as dst:
            shutil.copyfileobj(src, dst)

        print("完成：")
        print(f"  {out}  {out.stat().st_size/1048576:.1f}MB")
        print(f"  {gz}  {gz.stat().st_size/1048576:.1f}MB")
        print(f"  config {cfg_sha[:16]}…  层数 {len(layer_ids)}  平台 linux/amd64")
        print(f"  RepoTag {args.tag}")
        return 0
    finally:
        if args.keep_work:
            print(f"保留工作目录：{work}")
        else:
            shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
