#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""每天两次、带随机偏移的签到调度器。

- 每次运行时间在配置的窗口内随机取点（默认 08:30-09:30、20:30-21:30），
  避免固定时刻触发风控；计划与完成状态写入 logs/schedule_state.json，
  容器重启不会重复执行，跨天自动重新排期。
- 运行结束后若检测到验证码（状态码 3 或日志出现“验证码”），
  通过 webhook 推送告警，包含任务名、触发时间、窗口与命中的日志。

- 所有启动配置固化在 config/scheduler.ini（容器内 /var/app/config/scheduler.ini）：
    [scheduler] windows     逗号分隔的签到窗口，默认 08:30-09:30,20:30-21:30
    [scheduler] task_name   推送标题里的任务名
    [captcha]   webhook_url 验证码告警地址，留空则回退到 push.ini 的 [wecomrobot] url
    [captcha]   hint        告警里的处理建议
  改完配置后 docker restart 生效，无需改部署命令或重建镜像。

命令行：
    python3 docker/scheduler.py            常驻调度
    python3 docker/scheduler.py --plan     只打印今日排期
    python3 docker/scheduler.py --run-now  立即执行一次（不写入排期）
    python3 docker/scheduler.py --dry-run  演练：不真正签到，只打印将要做什么
"""

from __future__ import annotations

import argparse
import configparser
import datetime
import json
import logging
import os
import random
import socket
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    # 以 python3 ./docker/scheduler.py 启动时，sys.path[0] 是 docker/，需要补上项目根
    sys.path.insert(0, str(BASE_DIR))

STATE_FILE = BASE_DIR / "logs" / "schedule_state.json"
SETTINGS_FILE = BASE_DIR / "config" / "scheduler.ini"


def load_settings() -> dict:
    """从 config/scheduler.ini 读取启动配置；缺文件时用内置默认值。"""
    defaults = {
        "task_name": "米游社签到",
        "windows": "08:30-09:30,20:30-21:30",
        "webhook_url": "",
        "hint": "打开米游社 App「我的 → 签到」或访问 https://www.miyoushe.com/ 手动完成一次签到，验证通过后任务会自动恢复。",
    }
    cfg = configparser.ConfigParser()
    try:
        cfg.read(SETTINGS_FILE, encoding="utf-8")
        if cfg.has_section("scheduler"):
            defaults["windows"] = cfg.get("scheduler", "windows", fallback=defaults["windows"]).strip() or defaults["windows"]
            defaults["task_name"] = cfg.get("scheduler", "task_name", fallback=defaults["task_name"]).strip() or defaults["task_name"]
        if cfg.has_section("captcha"):
            defaults["webhook_url"] = cfg.get("captcha", "webhook_url", fallback="").strip()
            defaults["hint"] = cfg.get("captcha", "hint", fallback=defaults["hint"]).strip() or defaults["hint"]
    except Exception:  # noqa: BLE001  配置损坏时退回默认值，不让调度器崩掉
        pass
    return defaults


SETTINGS = load_settings()
TASK_NAME = SETTINGS["task_name"]
SCHEDULE_WINDOWS = SETTINGS["windows"]
CAPTCHA_HINT = SETTINGS["hint"]


# --------------------------------------------------------------------------- #
# 窗口与排期
# --------------------------------------------------------------------------- #

def parse_windows(raw: str) -> list[tuple[int, int]]:
    windows = []
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        start, end = part.split("-")
        sh, sm = (int(x) for x in start.split(":"))
        eh, em = (int(x) for x in end.split(":"))
        s, e = sh * 60 + sm, eh * 60 + em
        if e <= s:
            raise ValueError(f"窗口结束时间必须晚于开始时间：{part}")
        windows.append((s, e))
    if not windows:
        raise ValueError("scheduler.ini [scheduler] windows 为空")
    return windows


def _fmt_minute(m: int) -> str:
    return f"{m // 60:02d}:{m % 60:02d}"


def plan_day(day: datetime.date, windows: list[tuple[int, int]]) -> dict:
    rng = random.SystemRandom()
    midnight = datetime.datetime.combine(day, datetime.time())
    runs = []
    for idx, (s, e) in enumerate(windows, 1):
        second = rng.randrange(s * 60, e * 60)  # 窗口内随机到秒
        at = (midnight + datetime.timedelta(seconds=second)).timestamp()
        runs.append({
            "index": idx,
            "window": f"{_fmt_minute(s)}-{_fmt_minute(e)}",
            "at": at,
            "done": False,
        })
    return {
        "date": day.isoformat(),
        "windows_key": windows_key(windows),
        "runs": runs,
    }


def windows_key(windows: list[tuple[int, int]]) -> str:
    return ",".join(f"{_fmt_minute(s)}-{_fmt_minute(e)}" for s, e in windows)


def ensure_state(windows: list[tuple[int, int]]) -> tuple[dict, bool]:
    """返回 (今日排期, 是否重新生成)。跨天或窗口配置变更时重排，保留已完成的记录。"""
    state = load_state()
    today = datetime.date.today().isoformat()
    key = windows_key(windows)
    if state.get("date") == today and state.get("windows_key") == key:
        return state, False

    # 同一天仅因窗口变更重排时，继承已完成条目的 done 状态，避免重复签到
    old_done: dict[int, dict] = {}
    if state.get("date") == today:
        old_done = {
            r["index"]: r for r in state.get("runs", [])
            if r.get("done") or r.get("skipped")
        }
    fresh = plan_day(datetime.date.today(), windows)
    for run in fresh["runs"]:
        old = old_done.get(run["index"])
        if old:
            run["done"] = True
            if old.get("done_at"):
                run["done_at"] = old["done_at"]
            if old.get("skipped"):
                run["skipped"] = True
    save_state(fresh)
    return fresh, True


def load_state() -> dict:
    try:
        return json.loads(STATE_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def save_state(state: dict) -> None:
    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    STATE_FILE.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")


def describe(state: dict) -> str:
    parts = []
    for run in state.get("runs", []):
        mark = "已完成" if run.get("done") else "待执行"
        if run.get("skipped"):
            mark = "已跳过"
        parts.append(f"{datetime.datetime.fromtimestamp(run['at']).strftime('%H:%M:%S')}({mark})")
    return "  ".join(parts)


# --------------------------------------------------------------------------- #
# 验证码采集与告警
# --------------------------------------------------------------------------- #

class CaptchaCollector(logging.Handler):
    """挂到业务 logger 上，收集含“验证码”或 WARNING 以上的日志行。"""

    def __init__(self) -> None:
        super().__init__(level=logging.INFO)
        self.lines: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        try:
            msg = record.getMessage()
        except Exception:  # noqa: BLE001
            return
        if "验证码" in msg or record.levelno >= logging.WARNING:
            if len(self.lines) < 40:
                self.lines.append(f"{record.levelname} {msg}")

    def has_captcha(self) -> bool:
        return any("验证码" in line for line in self.lines)


def _read_wecomrobot_url() -> str:
    cfg = configparser.ConfigParser()
    path = BASE_DIR / "config" / "push.ini"
    if not path.exists():
        return ""
    try:
        cfg.read(path, encoding="utf-8")
        return cfg.get("wecomrobot", "url", fallback="").strip()
    except Exception:  # noqa: BLE001
        return ""


def build_captcha_message(run: dict, started: datetime.datetime, status: int,
                          message: str, lines: list[str]) -> str:
    host = socket.gethostname()
    body = [
        f"【{TASK_NAME}】触发验证码",
        f"任务名称：{TASK_NAME}（今日第 {run['index']} 次）",
        f"触发时间：{started.strftime('%Y-%m-%d %H:%M:%S')}",
        f"计划窗口：{run['window']}",
        f"主机：{host}",
        f"状态码：{status}",
    ]
    if lines:
        body.append("命中日志：")
        body.extend(f"· {line}" for line in lines[-8:])
    if message:
        snippet = message if len(message) <= 400 else message[:400] + "…"
        body.append("签到摘要：" + snippet.replace("\n", " / "))
    body.append("处理：" + CAPTCHA_HINT)
    return "\n".join(body)


def send_webhook(content: str) -> None:
    url = SETTINGS["webhook_url"] or _read_wecomrobot_url()
    if not url:
        logging.getLogger("AutoMihoyoBBS").warning(
            "[scheduler] 未配置验证码 webhook（scheduler.ini [captcha] webhook_url 为空，且 push.ini [wecomrobot] 无 url），跳过告警")
        return

    host = urllib.parse.urlparse(url).netloc.lower()
    if "qyapi.weixin.qq.com" in host or "oapi.dingtalk.com" in host:
        payload = {"msgtype": "text", "text": {"content": content}}
    else:
        payload = {
            "task": TASK_NAME,
            "event": "captcha",
            "message": content,
            "time": datetime.datetime.now().isoformat(timespec="seconds"),
        }

    req = urllib.request.Request(
        url,
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers={"Content-Type": "application/json; charset=utf-8"},
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            body = resp.read().decode("utf-8", "replace")
        logging.getLogger("AutoMihoyoBBS").info("[scheduler] 验证码告警已发送：%s", body[:150])
    except Exception as exc:  # noqa: BLE001
        logging.getLogger("AutoMihoyoBBS").error("[scheduler] 验证码告警发送失败：%s", exc)


# --------------------------------------------------------------------------- #
# 执行
# --------------------------------------------------------------------------- #

def run_once(run: dict, dry_run: bool = False) -> None:
    logger = logging.getLogger("AutoMihoyoBBS")
    started = datetime.datetime.now()
    logger.info("[scheduler] 第 %s 次签到开始（窗口 %s，计划 %s）",
                run["index"], run["window"],
                datetime.datetime.fromtimestamp(run["at"]).strftime("%H:%M:%S"))

    if dry_run:
        logger.info("[scheduler] dry-run：跳过实际签到")
        return

    collector = CaptchaCollector()
    logger.addHandler(collector)

    status, message = 1, ""
    try:
        sys.path.insert(0, str(BASE_DIR))
        import main as app  # noqa: PLC0415  运行期再导入，--plan 无需依赖
        from error import CookieError, StokenError  # noqa: PLC0415

        try:
            status, message = app.main()
        except CookieError:
            status, message = 1, "账号 Cookie 出错，请重新抓取"
        except StokenError:
            status, message = 1, "账号 Stoken 出错，请重新抓取"
    except Exception as exc:  # noqa: BLE001
        status, message = 1, f"调度执行异常：{exc}"
    finally:
        logger.removeHandler(collector)

    try:
        import push  # noqa: PLC0415
        push.push(status, message)
    except Exception as exc:  # noqa: BLE001
        logger.error("[scheduler] 常规推送失败：%s", exc)

    if status == 3 or collector.has_captcha():
        logger.warning("[scheduler] 检测到验证码，准备发送告警")
        send_webhook(build_captcha_message(run, started, status, message, collector.lines))

    logger.info("[scheduler] 第 %s 次签到结束，耗时 %.1f 秒，状态码 %s",
                run["index"], (datetime.datetime.now() - started).total_seconds(), status)


def main_loop(windows: list[tuple[int, int]], dry_run: bool = False) -> None:
    logger = logging.getLogger("AutoMihoyoBBS")
    while True:
        now = datetime.datetime.now()
        state, replanned = ensure_state(windows)
        if replanned:
            logger.info("[scheduler] 今日排期：%s", describe(state))

        pending = [r for r in state["runs"] if not r.get("done")]
        if not pending:
            tomorrow = datetime.datetime.combine(
                now.date() + datetime.timedelta(days=1), datetime.time())
            time.sleep(max(30, min(300, (tomorrow - now).total_seconds())))
            continue

        due = [r for r in pending if r["at"] <= now.timestamp()]
        if due:
            current = due[0]
            # 同一时刻积压的其它窗口直接跳过，避免启动时连续签到两次
            for extra in due[1:]:
                extra["done"] = True
                extra["skipped"] = True
                logger.info("[scheduler] 跳过积压窗口 %s（避免重复执行）", extra["window"])
            run_once(current, dry_run=dry_run)
            current["done"] = True
            current["done_at"] = datetime.datetime.now().isoformat(timespec="seconds")
            save_state(state)
            continue

        nxt = min(r["at"] for r in pending)
        time.sleep(max(5, min(30, nxt - now.timestamp())))


def main() -> int:
    parser = argparse.ArgumentParser(description="米游社签到调度器")
    parser.add_argument("--plan", action="store_true", help="只打印今日排期")
    parser.add_argument("--run-now", action="store_true", help="立即执行一次，不写入排期")
    parser.add_argument("--dry-run", action="store_true", help="演练模式，不真正签到")
    args = parser.parse_args()

    windows = parse_windows(SCHEDULE_WINDOWS)

    if args.plan:
        state, replanned = ensure_state(windows)
        if replanned:
            print("（已生成并保存今日排期，容器启动后会按此执行）")
        print(f"今日排期：{describe(state)}")
        print(f"窗口配置：{', '.join(f'{_fmt_minute(s)}-{_fmt_minute(e)}' for s, e in windows)}")
        return 0

    from loghelper import log  # noqa: PLC0415  常驻模式才需要日志配置

    if args.run_now:
        log.info("[scheduler] 手动执行一次（不写入排期）")
        run_once({"index": 0, "window": "手动", "at": time.time()}, dry_run=args.dry_run)
        return 0

    log.info("[scheduler] 启动，窗口：%s", ", ".join(f"{_fmt_minute(s)}-{_fmt_minute(e)}" for s, e in windows))
    try:
        main_loop(windows, dry_run=args.dry_run)
    except KeyboardInterrupt:
        log.info("[scheduler] 收到中断，退出")
    return 0


if __name__ == "__main__":
    sys.exit(main())
