print ("Login Analyzer")
print ("Starting security analysis.....\n")

total_entries = 0
valid_entries = 0
invalid_entries = 0

failed_logins = {}
success_count = 0
fail_count = 0
sus_ip_count = 0

try:
    filename = input("Enter log file name: ")
    with open(filename, "r") as file:
        for line in file:
            total_entries += 1
            fields = line.strip().split(",")

            if len(fields) < 4:
                invalid_entries += 1
                print("WARNING: Invalid log entry")
                continue

            valid_entries += 1 

            ip = fields[2]

            if fields[3] == "FAILED":
                fail_count += 1
                if ip in failed_logins:
                    failed_logins[ip]["count"] += 1
                    failed_logins[ip]["last_timestamp"] = fields[0]
                else:
                    failed_logins[ip] = {
                        "count" : 1,
                        "last_timestamp" : fields[0]
                    }
                # print(f"FAILED LOGIN DETECTED | User: {fields[1]} | IP: {fields[2]}")
            elif fields[3] == "SUCCESS":
                success_count += 1  

    for ip, count in sorted(failed_logins.items(), key=lambda item: item[1]["count"], reverse=True):
            if count["count"] >= 3 and count["count"] <= 4:
                sus_ip_count += 1
                print(f"MEDIUM SUSPICION | IP: {ip} | Failed Attempts: {count['count']} | Last Timestamp: {count['last_timestamp']}")
            elif count["count"] >= 5:
                sus_ip_count += 1
                print(f"HIGH SUSPICION | IP: {ip} | Failed Attempts: {count['count']} | Last Timestamp: {count['last_timestamp']}")

    print ("\n-------LOGIN ACTIVITY SUMMARY-------")
    print (f"Total log entries: {total_entries}")
    print(f"Valid entries: {valid_entries}")
    print(f"Invalid entries: {invalid_entries} \n")

    print (f"Successful logins: {success_count}")
    print (f"Failed logins: {fail_count}")
    print (f"Suspicious IPs: {sus_ip_count}")

    with open("analysis_report.txt", "w") as file:
        file.write("======LOGIN ACTIVITY SUMMARY====== \n")
        file.write(f"Total log entries: {total_entries} \n")
        file.write(f"Valid entries: {valid_entries} \n")
        file.write(f"Invalid entries: {invalid_entries} \n \n")

        file.write("\n======SUSPICIOUS IP REPORT======\n")
        for ip, count in sorted(failed_logins.items(), key=lambda item: item[1]["count"], reverse=True):
            if count["count"] >= 3 and count["count"] <= 4:
                file.write(f"MEDIUM SUSPICION | IP: {ip} | Failed Attempts: {count['count']} | Last Timestamp: {count['last_timestamp']} \n")
            elif count["count"] >= 5:
                file.write(f"HIGH SUSPICION | IP: {ip} | Failed Attempts: {count['count']} | Last Timestamp: {count['last_timestamp']} \n")


except FileNotFoundError:
    print("ERROR: Log file not found")