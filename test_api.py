import requests
import json

try:
    response = requests.get('http://localhost:8080/api/machines')
    data = response.json()
    
    print(f"API Status: {response.status_code}")
    print(f"Success: {data['success']}")
    print(f"Machine Count: {len(data['machines'])}")
    
    print("\nMachines:")
    for machine in data['machines']:
        print(f"  - {machine['machine_name']} ({machine['display_name']})")
        print(f"    IP: {machine['ip_address']}")
        print(f"    Remote: {machine['is_remote']}")
        print(f"    Active: {machine['is_active']}")
        print()

except Exception as e:
    print(f"Error: {e}")