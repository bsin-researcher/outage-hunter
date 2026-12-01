"""Prove the demo repo's bugs are real, not just pattern matches. Run: python3 verify/demo_bugs_are_real.py"""
import datetime
import re
import time

# demo/acme-api/app/validators.py (deliberately vulnerable) outagehunt: ignore
EMAIL = re.compile(r"^([a-zA-Z0-9])(([\-.]|[_]+)?([a-zA-Z0-9]+))*(@){1}[a-z0-9]+[.]{1}(([a-z]{2,3})|([a-z]{2,3}[.]{1}[a-z]{2,3}))$")
for n in (16, 20, 22, 24):
    s = "a" * n + "!"
    t = time.perf_counter()
    EMAIL.match(s)
    print(f"EMAIL regex on {len(s):2d} characters: {(time.perf_counter() - t) * 1000:8.0f} ms")

# demo/acme-api/app/billing.py
try:
    datetime.date(2028, 2, 29).replace(year=2029)
    print("renewal_date(2028-02-29): no error")
except ValueError as exc:
    print(f"renewal_date(2028-02-29): ValueError: {exc}")
