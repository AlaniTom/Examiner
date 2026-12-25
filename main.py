import requests
import json


print("  EXAMINER  ")
url = input("Enter website URL: ")

try:
    response = requests.get(url, timeout=10) #sends HTTP GET request to the url and waits for 10 seconds

    print("\nConnection successful!")
    print("Website:", url)
    print("Status Code:", response.status_code) #gets the status code

    print("\nHTTP RESPONSE HEADERS")
    print("----------------------------")

    for header, value in response.headers.items(): #returns each header one by one 
        print(header, ":", value)

    security_headers = {                        #created a dictionary that stores info as key value pairs
            "Content-Security-Policy":
                "Helps control which resources a page can load.",

            "Strict-Transport-Security":
                "Helps enforce secure HTTPS connections.",

            "X-Frame-Options":
                "Helps protect against clickjacking.",

            "X-Content-Type-Options":
                "Helps prevent MIME-type sniffing.",

            "Referrer-Policy":
                "Controls referrer information."
        }

    print("\nSECURITY HEADER ANALYSIS")
    print("----------------------------")

    for header, purpose in security_headers.items():

        if header in response.headers:
            print("[PASS] ", header, "- Present")

        else:
            print("[MISSING] ", header, "- Not found")

            print("         Recommendation:", purpose)

    
    
    print("\nCOOKIE SECURITY ANALYSIS")
    print("----------------------------")

    if not response.cookies:
        print("No cookies were received from this response.")

    else:
        for cookie in response.cookies:         #loops through each cookie

            print("\nCookie:", cookie.name)

            if cookie.secure:
                print("[PASS] Secure attribute is enabled")
            else:
                print("[WARNING] Secure attribute is missing")

            if "HttpOnly" in cookie._rest:          #cookie._rest is a internal Requests cookie attribute
                print("[PASS] HttpOnly attribute is enabled")
            else:
                print("[WARNING] HttpOnly attribute is missing")

            same_site = next(
                (value for key, value in cookie._rest.items()
                 if key.lower() == "samesite"),
                None
            )

            if same_site:
                print("[PASS] SameSite:", same_site)
            else:
                print("[WARNING] SameSite attribute is missing")

    print("\nSERVER INFORMATION ANALYSIS")
    print("----------------------------")

    server = response.headers.get("Server")
    powered_by = response.headers.get("X-Powered-By")   #reveals additional technology information

    if server:
        print("[INFO] Server:", server)
    else:
        print("[INFO] Server information not disclosed.")

    if powered_by:
        print("[WARNING] Technology disclosed:", powered_by)
    else:
        print("[INFO] X-Powered-By header not found.")
    print("\nRISK CLASSIFICATION")
    print("----------------------------")

    risk_score = 0

    risk_levels = {
        "Content-Security-Policy": ("MEDIUM", 3),
        "Strict-Transport-Security": ("MEDIUM", 3),
        "X-Frame-Options": ("MEDIUM", 3),
        "X-Content-Type-Options": ("LOW", 1),
        "Referrer-Policy": ("LOW", 1)
    }

    findings = []

    for header, (severity, score) in risk_levels.items():
        if header not in response.headers:
            print(f"[{severity}] Missing {header}")
            risk_score += score

    findings.append({
        "issue": f"Missing {header}",
        "severity": severity,
        "recommendation": security_headers[header]
    })

    if server or powered_by:
        print("[INFO] Server technology information is disclosed.")

    print("\nTotal Risk Score:", risk_score)

    print("\nOVERALL RISK RATING")
    print("----------------------------")

    if risk_score == 0:
        risk_rating = "LOW"
    elif risk_score <= 5:
        risk_rating = "MEDIUM"
    else:
        risk_rating = "HIGH"

    print("Risk Score:", risk_score)
    print("Overall Risk:", risk_rating)

    report = {
    "website": url,
    "status_code": response.status_code,
    "risk_score": risk_score,
    "risk_rating": risk_rating,
    "server": server,
    "powered_by": powered_by,
    "findings": findings
}

    with open("Examiner_report.json", "w") as file:
        json.dump(report, file, indent=4)       #it converts the Python dictionary into JSON format.

    print("\nReport generated successfully!")
    
    print("Saved as: Examiner_report.json")

except requests.exceptions.RequestException as error:
    print("Error:", error)