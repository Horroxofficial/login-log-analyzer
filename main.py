from datetime import datetime
import argparse

def is_brute_force(timestamps, window_seconds):
    if len(timestamps) < 3:
        return False
    for i in range(len(timestamps) - 2):
        if (timestamps[i + 2] - timestamps[i]).total_seconds() <= window_seconds:
            return True
    return False
    
def analyze_logins(logfile) :
    failed_logins = {}

    total_entries = 0
    valid_entries = 0
    invalid_entries = 0
    success_count = 0
    fail_count = 0

    try:    
        with open(logfile, "r") as file:
            print("Analyzing log file...")

            for line in file:
                total_entries += 1
                fields = line.strip().split(",")

                if len(fields) < 4:
                    invalid_entries += 1
                    print("WARNING: Invalid log entry")
                    continue

                valid_entries += 1

                timestamp = fields[0]
                parsed_timestamp = datetime.strptime(timestamp,"%Y-%m-%d %H:%M:%S")
                username = fields[1]
                ip = fields[2]
                status = fields[3]

                if status == "FAILED":
                    fail_count += 1
                    if ip in failed_logins:
                        failed_logins[ip]["count"] += 1
                        failed_logins[ip]["last_timestamp"] = timestamp
                        failed_logins[ip]["timestamps"].append(parsed_timestamp)
                    else:
                        failed_logins[ip] = {
                        "count" : 1,
                        "last_timestamp" : timestamp,
                        "timestamps": [parsed_timestamp]
                        } 
                elif status == "SUCCESS":
                    success_count += 1

            return failed_logins, total_entries, valid_entries, invalid_entries, success_count, fail_count
    except FileNotFoundError:
        print("ERROR: Log file not found")
        return None, 0, 0, 0, 0, 0

def get_suspicion_level(data, window_seconds):
    if data["count"] >= 5 or is_brute_force(data["timestamps"], window_seconds):
        return "HIGH SUSPICION"
    elif data["count"] >= 3 and data["count"] <= 4:
        return "MEDIUM SUSPICION"
    else:
        return "LOW SUSPICION"

def display_suspicious_ips(failed_logins, window_seconds):
    for ip, data in sorted(failed_logins.items(), key=lambda item: item[1]["count"], reverse=True):
        level = get_suspicion_level(data, window_seconds)
        print(f"{level} | IP: {ip} | Failed Attempts: {data['count']} | Last Timestamp: {data['last_timestamp']}")


def export_report(failed_logins, total_entries, valid_entries, invalid_entries, success_count, fail_count, window_seconds):
    with open("analysis_report.txt", "w") as file:
        file.write("======LOGIN ACTIVITY SUMMARY======\n")
        file.write(f"Total log entries: {total_entries}\n")
        file.write(f"Valid entries: {valid_entries}\n")
        file.write(f"Invalid entries: {invalid_entries}\n\n")

        file.write("======SUSPICIOUS IP REPORT======\n")
        for ip, data in sorted(failed_logins.items(), key=lambda item: item[1]["count"], reverse=True):
            level = get_suspicion_level(data, window_seconds)
            file.write(f"{level} | IP: {ip} | Failed Attempts: {data['count']} | Last Timestamp: {data['last_timestamp']}\n")

        file.write(f"Failed Logins: {fail_count}\n")
        file.write(f"Successful Logins: {success_count}\n")

            

def main():
    print ("Login Analyzer")
    print ("Starting security analysis.....\n")

    parser = argparse.ArgumentParser(description="Analyze authentication logs and detect brute-force bursts.")
    parser.add_argument("logfile", help="Path to the login log file")
    parser.add_argument("--window", type=int, default=300, help="Time window in seconds for brute-force detection (default: 300)")
    args = parser.parse_args()
    
    failed_logins, total_entries, valid_entries, invalid_entries, success_count, fail_count = analyze_logins(args.logfile)

    if failed_logins is None:
        return
    display_suspicious_ips(failed_logins, args.window)


    print("\n-------LOGIN ACTIVITY SUMMARY-------")
    print(f"Total log entries: {total_entries}")
    print(f"Valid entries: {valid_entries}")
    print(f"Invalid entries: {invalid_entries}")

    print(f"Successful logins: {success_count}")
    print(f"Failed logins: {fail_count}")

    export_report(
    failed_logins,
    total_entries,
    valid_entries,
    invalid_entries,
    success_count,
    fail_count,
    args.window
    )
    

if __name__ == "__main__":
    main()