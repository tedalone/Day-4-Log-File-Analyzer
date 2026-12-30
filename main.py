"""Command-line entry point for the Log File Analyzer."""
import argparse
import sys
from pathlib import Path

from analyzer import analyze_logs, read_log_lines
from detector import DEFAULT_THRESHOLD, detect_suspicious_ips
from report import build_report, save_report

PROJECT_DIR = Path(__file__).resolve().parent


def positive_int(text):
    """Validate the --threshold value."""
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError("must be a whole number")
    if value < 1:
        raise argparse.ArgumentTypeError("must be 1 or higher")
    return value


def parse_arguments(argv=None):
    parser = argparse.ArgumentParser(description="Analyze a log file.")
    parser.add_argument("logfile", nargs="?",
                        default=PROJECT_DIR / "sample_logs.txt",
                        help="log file to analyze (default: sample_logs.txt)")
    parser.add_argument("-t", "--threshold", type=positive_int,
                        default=DEFAULT_THRESHOLD,
                        help="failed logins that make an IP suspicious")
    parser.add_argument("-o", "--output-dir", default=PROJECT_DIR / "reports",
                        help="folder for saved reports")
    return parser.parse_args(argv)


def main(argv=None):
    """Run the analyzer. Return 0 on success and 1 on error."""
    args = parse_arguments(argv)

    try:
        results = analyze_logs(read_log_lines(args.logfile))
    except FileNotFoundError:
        print(f"Error: file not found: {args.logfile}", file=sys.stderr)
        return 1
    except PermissionError:
        print(f"Error: permission denied: {args.logfile}", file=sys.stderr)
        return 1
    except OSError as error:
        print(f"Error: could not read {args.logfile}: {error}", file=sys.stderr)
        return 1

    if results["total_entries"] == 0:
        print("Warning: the log file has no entries.")

    suspicious = detect_suspicious_ips(results["failed_by_ip"], args.threshold)
    report_text = build_report(results, suspicious, args.threshold,
                               Path(args.logfile).name)
    print(report_text)

    try:
        saved_path = save_report(report_text, args.output_dir)
    except OSError as error:
        print(f"Error: could not save report: {error}", file=sys.stderr)
        return 1

    print(f"Report saved to: {saved_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
