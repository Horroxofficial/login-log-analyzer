print ("Login Analyzer")
print ("Starting security analysis.....")

failed_logins = {}
with open("sample.log", "r") as file:
    for line in file:
        fields = line.strip().split(",")

        ip = fields[2]

        if fields[3] == "FAILED":
            if ip in failed_logins:
                failed_logins[ip] += 1
            else:
                failed_logins[ip] = 1
            print(f"FAILED LOGIN DETECTED | User: {fields[1]} | IP: {fields[2]}")  

for ip, count in failed_logins.items():
        if count >= 3:
            print(f"BRUTE FORCE ALERT | IP: {ip} | Failed Attempts: {count}")