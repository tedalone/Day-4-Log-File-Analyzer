"""Decide which IP addresses look suspicious. Nothing is ever blocked."""

DEFAULT_THRESHOLD = 3


def detect_suspicious_ips(failed_by_ip, threshold=DEFAULT_THRESHOLD):
    """Return (ip, count) pairs with count >= threshold, highest first."""
    if threshold < 1:
        raise ValueError("Threshold must be 1 or higher.")

    suspicious = [
        (ip, count) for ip, count in failed_by_ip.items() if count >= threshold
    ]
    return sorted(suspicious, key=lambda item: (-item[1], item[0]))
