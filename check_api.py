import requests
import json

try:
    print("=== TESTING MACHINES API ===")
    response = requests.get('http://localhost:8080/api/machines')
    data = response.json()
    
    print(f"Status: {response.status_code}")
    print(f"Success: {data.get('success', False)}")
    print(f"Machine Count: {len(data.get('machines', []))}")
    
    if data.get('machines'):
        print("\nMachines found:")
        for i, machine in enumerate(data['machines'], 1):
            print(f"  {i}. Machine Name: '{machine['machine_name']}'")
            print(f"     Display Name: '{machine['display_name']}'")
            print(f"     IP Address: '{machine['ip_address']}'")
            print(f"     Is Remote: {machine['is_remote']}")
            print(f"     Is Active: {machine['is_active']}")
            print()
    else:
        print("No machines returned by API")
    
    print("=== RAW API RESPONSE ===")
    print(json.dumps(data, indent=2))

except Exception as e:
    print(f"Error: {e}")