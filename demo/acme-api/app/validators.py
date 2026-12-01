import re

# Accepts things like "jane.doe@example.com"
EMAIL = re.compile(r"^([a-zA-Z0-9])(([\-.]|[_]+)?([a-zA-Z0-9]+))*(@){1}[a-z0-9]+[.]{1}(([a-z]{2,3})|([a-z]{2,3}[.]{1}[a-z]{2,3}))$")


def is_email(value: str) -> bool:
    return EMAIL.match(value) is not None
