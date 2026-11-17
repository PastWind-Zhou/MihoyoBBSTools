import os
import logging
from pathlib import Path

# 统一启动配置：config/scheduler.ini
# 日志段与运行时参数（时区、日志路径）都在这一个文件里。
# 路径相对项目根目录解析，因此同一份配置在 Windows 与容器内都能用。
BASE_DIR = Path(__file__).resolve().parent
SETTINGS_FILE = BASE_DIR / "config" / "scheduler.ini"


def _load_settings() -> dict:
    import configparser

    defaults = {"timezone": "CST-8", "log_file": "logs/mihoyo.log"}
    settings = configparser.ConfigParser()
    try:
        settings.read(SETTINGS_FILE, encoding="utf-8")
        if settings.has_section("runtime"):
            for key in defaults:
                value = settings.get("runtime", key, fallback=defaults[key]).strip()
                if value:
                    defaults[key] = value
    except Exception:  # noqa: BLE001  配置损坏时用默认值，不让日志初始化崩掉
        pass
    return defaults


def _apply_timezone(tz: str) -> None:
    """设置进程时区。POSIX 写法（如 CST-8）不依赖 tzdata；Windows 忽略（用系统时区）。"""
    if not tz:
        return
    os.environ["TZ"] = tz
    import time
    if hasattr(time, "tzset"):
        try:
            time.tzset()
        except (OSError, ValueError):
            pass


def _resolve_log_file(raw: str) -> str:
    path = Path(raw)
    if not path.is_absolute():
        path = BASE_DIR / path
    return str(path.resolve()).replace("\\", "/")


_settings = _load_settings()
_apply_timezone(_settings["timezone"])
_log_file = _resolve_log_file(_settings["log_file"])

# 若日志文件的父目录不存在则创建，避免 FileHandler 直接抛异常
_parent = Path(_log_file).parent
try:
    _parent.mkdir(parents=True, exist_ok=True)
except OSError:
    pass

# fileConfig 用 defaults 把 %(log_file)s 注入到 handler 的 args 里
if SETTINGS_FILE.exists():
    import logging.config

    try:
        logging.config.fileConfig(
            SETTINGS_FILE,
            defaults={"log_file": _log_file},
            disable_existing_loggers=False,
        )
        log = logging.getLogger("AutoMihoyoBBS")
    except Exception:  # noqa: BLE001  配置段缺失/损坏时退回基础日志
        logging.basicConfig(
            level=logging.INFO,
            format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
            datefmt="%Y-%m-%dT%H:%M:%S",
        )
        log = logging
else:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
    )
    log = logging

# 抑制 httpx 的访问日志
httpx_log = logging.getLogger("httpx")
httpx_log.setLevel(logging.CRITICAL)
