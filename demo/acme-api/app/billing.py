from datetime import date


def renewal_date(start: date) -> date:
    """Annual plans renew one year after they start."""
    return start.replace(year=start.year + 1)
