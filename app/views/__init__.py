"""Маршруты приложения, по одному модулю на раздел."""
from flask import request


def page_arg() -> int:
    return min(max(request.args.get("page", 1, type=int), 1), 10_000)
