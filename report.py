"""Turn analysis results into a text report and save it."""
from datetime import datetime
from pathlib import Path


def build_report(results, suspicious, threshold, source_name):
    """Return the whole report as one string."""
    lines = [
        "=" * 50,
        "LOG ANALYSIS REPORT",
        "=" * 50,
        f"Source file : {source_name}",
        f"Generated   : {datetime.now():%Y-%m-%d %H:%M:%S}",
        "",
        "SUMMARY",
        f"  Total log entries : {results['total_entries']}",
    ]
    for level, count in results["levels"].items():
        lines.append(f"  {level:<18}: {count}")
    lines.append(f"  Unrecognized      : {results['unrecognized']}")
    lines.append(f"  Unique IPs seen   : {len(results['all_ips'])}")
    if results["all_ips"]:
        lines.append("  IPs: " + ", ".join(sorted(results["all_ips"])))

    lines += ["", "FAILED LOGIN STATISTICS",
              f"  Total failed logins: {results['failed_logins']}"]
    ranked = sorted(results["failed_by_ip"].items(), key=lambda x: (-x[1], x[0]))
    for ip, count in ranked:
        lines.append(f"  {ip:<18} {count}")

    lines += ["", f"SUSPICIOUS IP ADDRESSES (threshold: {threshold})"]
    if suspicious:
        for ip, count in suspicious:
            lines.append(f"  [ALERT] {ip} - {count} failed logins")
        lines.append("  Action: investigate manually. No IPs were blocked.")
    else:
        lines.append("  None reached the threshold.")

    return "\n".join(lines) + "\n"


def save_report(report_text, output_dir):
    """Save the report under a timestamped name and return its path."""
    folder = Path(output_dir)
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"report_{datetime.now():%Y%m%d_%H%M%S_%f}.txt"
    path.write_text(report_text, encoding="utf-8")
    return path
