import requests
import json

try:
    # First check that both machines are visible
    print("=== TESTING MACHINES API ===")
    response = requests.get('http://localhost:8080/api/machines')
    data = response.json()
    
    print(f"API Status: {response.status_code}")
    print(f"Success: {data['success']}")
    print(f"Machine Count: {len(data['machines'])}")
    
    print("\nMachines found:")
    for machine in data['machines']:
        print(f"  - {machine['machine_name']} ({machine['display_name']})")
        print(f"    IP: {machine['ip_address']}")
        print(f"    Remote: {machine['is_remote']}")
        print(f"    Active: {machine['is_active']}")
    
    # Now test extracting events from the remote server to trigger sample data generation
    print("\n=== TESTING REMOTE SERVER EVENT EXTRACTION ===")
    if len(data['machines']) > 1:
        remote_machine = next((m for m in data['machines'] if m['is_remote']), None)
        if remote_machine:
            print(f"Triggering event extraction for remote machine: {remote_machine['machine_name']}")
            extract_response = requests.post(f"http://localhost:8080/api/machines/{remote_machine['machine_name']}/extract-events")
            extract_data = extract_response.json()
            
            print(f"Extract Status: {extract_response.status_code}")
            print(f"Extract Success: {extract_data.get('success', False)}")
            print(f"Total Events: {extract_data.get('total_events', 0)}")
            print(f"Message: {extract_data.get('message', 'No message')}")

except Exception as e:
    print(f"Error: {e}")