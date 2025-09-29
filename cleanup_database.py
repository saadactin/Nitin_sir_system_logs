#!/usr/bin/env python3
"""
Database Cleanup Script
Removes all existing data to start fresh
"""

import psycopg2
import sys

def cleanup_database():
    try:
        # Connect to the database
        conn = psycopg2.connect(
            host='localhost',
            database='NewSaad2',
            user='migration_user',
            password='StrongPassword123'
        )
        cursor = conn.cursor()
        
        print("🔥 CLEANING UP DATABASE - REMOVING ALL DATA")
        print("=" * 60)
        
        # 1. Drop all event tables (schemas)
        print("1. Dropping all event log schemas...")
        cursor.execute("""
            SELECT schema_name 
            FROM information_schema.schemata 
            WHERE schema_name LIKE 'system_%'
        """)
        schemas = cursor.fetchall()
        
        for schema in schemas:
            schema_name = schema[0]
            print(f"   Dropping schema: {schema_name}")
            cursor.execute(f"DROP SCHEMA IF EXISTS {schema_name} CASCADE")
        
        # 2. Clear machine_info table
        print("2. Clearing machine_info table...")
        cursor.execute("DELETE FROM machine_info")
        deleted_machines = cursor.rowcount
        print(f"   Deleted {deleted_machines} machine records")
        
        # 3. Reset the sequence for machine_info ID
        print("3. Resetting machine_info ID sequence...")
        cursor.execute("ALTER SEQUENCE machine_info_id_seq RESTART WITH 1")
        
        # 4. Drop and recreate system_report schema
        print("4. Recreating system_report schema...")
        cursor.execute("DROP SCHEMA IF EXISTS system_report CASCADE")
        cursor.execute("CREATE SCHEMA IF NOT EXISTS system_report")
        
        # Commit all changes
        conn.commit()
        
        print("✅ DATABASE CLEANUP COMPLETED SUCCESSFULLY!")
        print("=" * 60)
        print("Database is now clean and ready for fresh start")
        print("You can now run: python app.py")
        
        cursor.close()
        conn.close()
        
    except Exception as e:
        print(f"❌ Error during cleanup: {e}")
        sys.exit(1)

if __name__ == "__main__":
    print("⚠️  WARNING: This will delete ALL data in the database!")
    print("This includes:")
    print("  - All machine records")
    print("  - All event log data") 
    print("  - All schemas and tables")
    print()
    
    response = input("Are you sure you want to continue? (yes/no): ").lower().strip()
    if response == 'yes':
        cleanup_database()
    else:
        print("❌ Cleanup cancelled")
        sys.exit(0)