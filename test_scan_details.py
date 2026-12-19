from database.history import get_scan_details

records = get_scan_details()

print("\nARXPSI DETAILED SCAN HISTORY")
print("=" * 45)

if not records:
    print("No saved scan records found.")

else:
    latest = records[0]

    print("Scan ID:", latest["id"])
    print("Target:", latest["target"])
    print("Total Ports:", latest["total_ports"])
    print("Open Ports:", latest["open_ports"])

    print("\nStored Port Results:")

    for result in latest["results"][:10]:
        print(result)

    if latest["results"]:
        print("\nAvailable result fields:")
        print(list(latest["results"][0].keys()))