from core.network_discovery import discover_networks

networks = discover_networks()

print("\nARXPSI NETWORK DISCOVERY")

if not networks:
    print("No active network detected.")

for network in networks:
    print("\nInterface:", network["interface"])
    print("IP:", network["ip"])
    print("Subnet:", network["netmask"])
    print("Network:", network["network"])