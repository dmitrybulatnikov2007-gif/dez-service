"""Запускает файлы тестов параллельно, каждый на своей базе. Отчёт: python run_tests.py"""
import os
import subprocess
import sys
from pathlib import Path

import dbtools

BASE = Path(__file__).resolve().parent
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

if __name__ == "__main__":
    dbtools.ensure_started()  # один раз, чтобы процессы не запускали сервер наперегонки
    files = sorted((BASE / "tests").glob("test_*.py"))
    env = {**os.environ, "PYTHONIOENCODING": "utf-8", "PYTHONUTF8": "1"}
    jobs = [(f, subprocess.Popen(
        [sys.executable, "-m", "pytest", str(f), "-q", "--tb=short", "-p", "no:cacheprovider", *sys.argv[1:]],
        cwd=BASE, env={**env, "TEST_DB": f"dez_{f.stem}"}, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, encoding="utf-8")) for f in files]
    failed = False
    for file, job in jobs:
        print(f"=== {file.name}\n{job.communicate()[0]}")
        failed |= job.returncode != 0
    sys.exit(failed)
