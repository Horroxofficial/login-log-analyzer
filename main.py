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
    with open("sample.log", "r") as file:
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
                    failed_logins[ip] += 1
                else:
                    failed_logins[ip] = 1
                print(f"FAILED LOGIN DETECTED | User: {fields[1]} | IP: {fields[2]}")
            elif fields[3] == "SUCCESS":
                success_count += 1  

    for ip, count in failed_logins.items():
            if count >= 3:
                sus_ip_count += 1
                print(f"BRUTE FORCE ALERT | IP: {ip} | Failed Attempts: {count}")

    print ("\n-------LOGIN ACTIVITY SUMMARY-------")
    print (f"Total log entries: {total_entries}")
    print(f"Valid entries: {valid_entries}")
    print(f"Invalid entries: {invalid_entries} \n")

    print (f"Successful logins: {success_count}")
    print (f"Failed logins: {fail_count}")
    print (f"Suspicious IPs: {sus_ip_count}")

except FileNotFoundError:
    print("ERROR: Log file not found")