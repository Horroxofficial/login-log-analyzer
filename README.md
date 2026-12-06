# Login Log Analyzer

A Python-based defensive cybersecurity tool that analyzes authentication
logs to identify suspicious login activity.

- Tracks failed login attempts by IP address.
- Records the last timestamp of failed activity.
- Classifies suspicious IPs as Medium or High suspicion.
- Sorts suspicious IPs by failed attempt count.
- Generates an analysis_report.txt report containing login statistics and suspicious IP alerts.

## Project Goals

- Read authentication logs from a file
- Extract login timestamps, usernames, IP addresses, and statuses
- Identify repeated failed login attempts
- Generate a summary of suspicious activity

## Technologies

- Python
- Git
- GitHub

## Project Status

In Development — Core Features Implemented

### Upcoming Features
- Refactor the code using Python functions.
- Build an interactive terminal dashboard.
- Implement time-window-based brute-force detection.
- Add automated testing.

## Disclaimer

This project uses synthetic log data for educational purposes.
It does not access or monitor real systems.
