#!/usr/bin/env python3
import psycopg2

# Database configuration
DATABASE_CONFIG = {
    'host': 'localhost',
    'database': 'NewSaad2',
    'user': 'migration_user',
    'password': 'StrongPassword123',
    'port': 5432
}

try:
    # Connect to database
    conn = psycopg2.connect(**DATABASE_CONFIG)
    cursor = conn.cursor()
    
    # Update the remote machine flag
    cursor.execute("UPDATE machine_info SET is_remote = True WHERE machine_name = %s;", ('192.168.18.136',))
    
    # Check available schemas
    cursor.execute("SELECT schema_name FROM information_schema.schemata WHERE schema_name LIKE 'system_%';")
    schemas = cursor.fetchall()
    print("Available schemas:")
    for schema in schemas:
        print(f"  {schema[0]}")
    
    # Verify machine info
    cursor.execute('SELECT machine_name, display_name, ip_address, is_remote FROM machine_info ORDER BY created_at;')
    results = cursor.fetchall()
    print('\nUpdated machines:')
    for row in results:
        print(f'  Name: {row[0]}, Display: {row[1]}, IP: {row[2]}, Remote: {row[3]}')
    
    # Check if we have events for the remote system
    try:
        cursor.execute("SELECT COUNT(*) FROM system_192_168_18_136.windows_events;")
        count = cursor.fetchone()[0]
        print(f'\nEvents in system_192_168_18_136: {count:,}')
    except Exception as e:
        print(f'\nNo event data found for system_192_168_18_136: {e}')
    
    conn.commit()
    cursor.close()
    conn.close()
    
    print("\nDatabase updated successfully!")
    
except Exception as e:
    print(f"Error: {e}")