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

print (f"Failed login attempts by IP: {failed_logins}")