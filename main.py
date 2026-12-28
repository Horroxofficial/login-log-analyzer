from datetime import datetime

def is_brute_force(timestamps):
    if len(timestamps) < 3:
        return False
    for i in range(len(timestamps) - 2):
        if (timestamps[i + 2] - timestamps[i]).total_seconds() <= 300:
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


def display_suspicious_ips(failed_logins):

    for ip, count in sorted(failed_logins.items(), key=lambda item: item[1]["count"], reverse=True):
        if count["count"] >= 5 or is_brute_force(count["timestamps"]):
            print(f"HIGH SUSPICION | IP: {ip} | Failed Attempts: {count['count']} | Last Timestamp: {count['last_timestamp']}")
        elif count["count"] >= 3 and count["count"] <= 4:
            print(f"MEDIUM SUSPICION | IP: {ip} | Failed Attempts: {count['count']} | Last Timestamp: {count['last_timestamp']}")
        else:
            print(f"LOW SUSPICION | IP: {ip} | Failed Attempts: {count['count']} | Last Timestamp: {count['last_timestamp']}")


def export_report(failed_logins, total_entries, valid_entries, invalid_entries, success_count, fail_count):
    with open("analysis_report.txt", "w") as file:
            file.write("======LOGIN ACTIVITY SUMMARY====== \n")
            file.write(f"Total log entries: {total_entries} \n")
            file.write(f"Valid entries: {valid_entries} \n")
            file.write(f"Invalid entries: {invalid_entries} \n \n")
    
            file.write("\n======SUSPICIOUS IP REPORT======\n")
            for ip, count in sorted(failed_logins.items(), key=lambda item: item[1]["count"], reverse=True):
                if count["count"] >= 5 or is_brute_force(count["timestamps"]):
                    file.write(f"HIGH SUSPICION | IP: {ip} | Failed Attempts: {count['count']} | Last Timestamp: {count['last_timestamp']} \n")
                elif count["count"] >= 3 and count["count"] <= 4:
                    file.write(f"MEDIUM SUSPICION | IP: {ip} | Failed Attempts: {count['count']} | Last Timestamp: {count['last_timestamp']} \n")
                else:
                    file.write(f"LOW SUSPICION | IP: {ip} | Failed Attempts: {count['count']} | Last Timestamp: {count['last_timestamp']} \n")

            file.write(f"Failed Logins: {fail_count} \n")
            file.write(f"Successful Logins: {success_count} \n")

            

def main():
    print ("Login Analyzer")
    print ("Starting security analysis.....\n")
    
    failed_logins, total_entries, valid_entries, invalid_entries, success_count, fail_count = analyze_logins(input("Enter log file name: "))

    if failed_logins is None:
        return
    display_suspicious_ips(failed_logins)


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
    fail_count
    )
    

if __name__ == "__main__":
    main()