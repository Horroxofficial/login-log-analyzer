Yes, replace the contents of your `README.md` with everything **starting at `# Login Log Analyzer`** and **ending at the last bullet under `## Roadmap`** (`- Export structured JSON/CSV reports for SIEM ingestion`).

Do **not** copy the `git add` / `git commit` / `git push` lines at the bottom—those go in PowerShell after you save the file.

Here is the exact block to copy and paste into `README.md` (with zero extra text around it):

```markdown
# Login Log Analyzer

A Python cybersecurity tool that parses authentication logs, flags suspicious IP addresses, detects time-window brute-force bursts, and exports a summary report.

## Features
- **Log Parsing & Validation:** Reads CSV-formatted authentication logs (`YYYY-MM-DD HH:MM:SS,username,ip,STATUS`), handles missing files gracefully, and skips malformed entries with a warning.
- **Sliding-Window Brute-Force Detection:** Parses timestamps with `datetime.strptime` and uses a sliding window (`is_brute_force`) to detect **3 or more failed login attempts from the same IP within 5 minutes (300 seconds)**.
- **Risk Classification & Sorting:** Sorts offending IPs by failed attempt count and assigns suspicion levels:
  - **HIGH SUSPICION:** 5+ failed attempts *or* a detected brute-force burst (3+ attempts within 5 minutes)
  - **MEDIUM SUSPICION:** 3–4 failed attempts (outside a 5-minute burst)
  - **LOW SUSPICION:** Fewer than 3 failed attempts
- **Modular Architecture:** Structured into dedicated functions (`analyze_logins`, `is_brute_force`, `display_suspicious_ips`, `export_report`, and `main`) under `if __name__ == "__main__":`.
- **Automated Reporting:** Prints a summary to the terminal and exports the full sorted report to `analysis_report.txt`.

## Usage
1. Clone the repository and activate your virtual environment (if using one):
   ```powershell
   git clone [https://github.com/Horroxofficial/login-log-analyzer.git](https://github.com/Horroxofficial/login-log-analyzer.git)
   cd login-log-analyzer
   .venv\Scripts\activate

```

2. Run the analyzer:
```powershell
py main.py

```


3. Enter the log file name when prompted (e.g., `sample.log`).

## Sample Log Format

```csv
2026-12-01 09:15:22,alice,192.168.1.10,FAILED
2026-12-01 09:16:03,bob,192.168.1.11,SUCCESS
2026-12-01 09:17:44,alice,192.168.1.10,FAILED
2026-12-01 09:19:01,alice,192.168.1.10,FAILED

```

## Example Output

```text
WARNING: Invalid log entry
HIGH SUSPICION | IP: 192.168.1.10 | Failed Attempts: 3 | Last Timestamp: 2026-12-01 09:19:01
LOW SUSPICION | IP: 10.0.0.5 | Failed Attempts: 2 | Last Timestamp: 2026-12-01 09:21:30

-------LOGIN ACTIVITY SUMMARY-------
Total log entries: 8
Valid entries: 7
Invalid entries: 1
Successful logins: 2
Failed logins: 5

```

## Roadmap

* Add command-line arguments (`argparse`) so users can pass the log file and custom thresholds (window size / max attempts) without interactive prompts
* Add unit tests for `is_brute_force` and log parsing edge cases
* Export structured JSON/CSV reports for SIEM ingestion
