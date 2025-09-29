#!/usr/bin/env python3
"""Test database connection"""

try:
    import psycopg2
    print("✓ psycopg2 imported successfully")
    
    # Test connection
    DATABASE_CONFIG = {
        'host': 'localhost',
        'database': 'NewSaad2',
        'user': 'migration_user',
        'password': 'StrongPassword123',
        'port': 5432
    }
    
    print("Testing database connection...")
    conn = psycopg2.connect(**DATABASE_CONFIG)
    print("✓ Database connection successful!")
    
    cursor = conn.cursor()
    cursor.execute("SELECT version();")
    db_version = cursor.fetchone()
    print(f"✓ Database version: {db_version[0]}")
    
    cursor.close()
    conn.close()
    print("✓ Database connection test completed successfully")
    
except ImportError as e:
    print(f"✗ Failed to import psycopg2: {e}")
except Exception as e:
    print(f"✗ Database connection failed: {e}")
    print("Please check:")
    print("  1. PostgreSQL is running")
    print("  2. Database 'NewSaad2' exists")
    print("  3. User 'migration_user' has access")
    print("  4. Password 'StrongPassword123' is correct")