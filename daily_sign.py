#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""每日首次开机 10 分钟后自动签到（由 Windows 计划任务调用）。

同一天内只执行一次：签到完成后把日期写入 logs/last_sign_date.txt，
之后再开机（或重复触发）会直接跳过，避免一天签好几次。

手动用法：
    python daily_sign.py            按规则执行（当天已执行过则跳过）
    python daily_sign.py --check    只看今天还会不会执行，不签到
    python daily_sign.py --force    忽略当日限制，强制执行一次
"""

from __future__ import annotations

import argparse
import datetime
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
STATE_FILE = BASE_DIR / "logs" / "last_sign_date.txt"


def today() -> str:
    return datetime.date.today().isoformat()


def read_state() -> str:
    try:
        return STATE_FILE.read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def write_state() -> None:
    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    STATE_FILE.write_text(today(), encoding="utf-8")


def run(force: bool) -> int:
    sys.path.insert(0, str(BASE_DIR))

    from loghelper import log

    last = read_state()
    if not force and last == today():
        log.info("今日（%s）已完成签到，跳过本次定时任务", last)
        return 0

    log.info("定时签到任务开始（首次开机后 10 分钟触发）")

    import main as app

    try:
        app.task_run()
    except Exception:
        # 不写入日期，下次开机会自动重试
        log.exception("定时签到任务执行异常，未记录日期，下次开机会重试")
        return 1

    write_state()
    log.info("定时签到任务完成，已记录日期 %s", today())
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="每日首次开机后自动签到")
    parser.add_argument("--check", action="store_true", help="只检查今天是否还会执行")
    parser.add_argument("--force", action="store_true", help="忽略当日限制强制执行")
    args = parser.parse_args()

    last = read_state()
    if args.check:
        print(f"上次执行日期：{last or '（无记录）'}")
        print(f"今天：{today()}")
        print("今天是否还会执行：" + ("否（已执行过）" if last == today() else "是"))
        return 0

    return run(args.force)


if __name__ == "__main__":
    sys.exit(main())
