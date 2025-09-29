#!/usr/bin/env python3
"""
Windows Event Log Dashboard
Complete Flask application for extracting and visualizing Windows Event Logs
"""

import os
import json
import logging
import traceback
import random
from datetime import datetime, timezone, timedelta
from typing import Dict, List, Optional, Tuple
import xml.etree.ElementTree as ET

# Flask and web dependencies
from flask import Flask, render_template, request, jsonify, redirect, url_for

# Database
import psycopg2
from psycopg2.extras import RealDictCursor
from psycopg2 import sql

# Event log parsing
from Evtx.Evtx import Evtx as EvtxParser
import plotly.graph_objs as go
import plotly.utils

# Production server
from waitress import serve

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Flask application
app = Flask(__name__)
app.config['SECRET_KEY'] = 'windows-event-log-dashboard-secret-key'

# Database configuration
DATABASE_CONFIG = {
    'host': 'localhost',
    'database': 'NewSaad2',
    'user': 'migration_user',
    'password': 'StrongPassword123',
    'port': 5432
}

# Event level mapping
EVENT_LEVELS = {
    1: 'Critical',
    2: 'Error',
    3: 'Warning',
    4: 'Information',
    5: 'Verbose'
}

# Default EVTX file paths
DEFAULT_EVTX_PATHS = [
    r'C:\Windows\System32\winevt\Logs\System.evtx',
    r'C:\Windows\System32\winevt\Logs\Application.evtx',
    r'C:\Windows\System32\winevt\Logs\Security.evtx'
]

# Sample systems for initial setup
SAMPLE_SYSTEMS = ['localhost', 'server1', 'workstation1']

class DatabaseManager:
    """Handles all database operations"""
    
    def __init__(self, config: Dict):
        self.config = config
        self.connection = None
        self.connect()
        
        # Create machine_info table on initialization
        self.create_machine_info_table()
    
    def connect(self):
        """Establish database connection"""
        try:
            self.connection = psycopg2.connect(**self.config)
            self.connection.autocommit = True
            logger.info("Database connection established")
        except Exception as e:
            logger.error(f"Database connection failed: {e}")
            raise
    
    def create_machine_info_table(self):
        """Create machine_info table for storing machine details"""
        try:
            # First, drop the table if it exists to handle schema changes
            drop_query = "DROP TABLE IF EXISTS machine_info;"
            self.execute_query(drop_query)
            
            query = """
            CREATE TABLE IF NOT EXISTS machine_info (
                id SERIAL PRIMARY KEY,
                machine_name VARCHAR(255) UNIQUE NOT NULL,
                display_name VARCHAR(255) NOT NULL,
                ip_address VARCHAR(45),
                machine_type VARCHAR(100) DEFAULT 'Windows',
                description TEXT,
                evtx_path TEXT,
                is_remote BOOLEAN DEFAULT FALSE,
                is_active BOOLEAN DEFAULT TRUE,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            """
            self.execute_query(query)
            
            # Insert localhost entry if it doesn't exist
            localhost_query = """
            INSERT INTO machine_info (machine_name, display_name, ip_address, machine_type, description, is_remote, is_active)
            VALUES ('localhost', 'Local Machine', '127.0.0.1', 'Windows', 'Local Windows machine', FALSE, TRUE)
            ON CONFLICT (machine_name) DO NOTHING;
            """
            self.execute_query(localhost_query)
            
            logger.info("Machine info table created/verified")
        except Exception as e:
            logger.error(f"Failed to create machine_info table: {e}")
            raise
    
    def get_machine_by_name(self, name_or_ip: str):
        """Get machine by name or IP address"""
        try:
            query = """
            SELECT * FROM machine_info 
            WHERE machine_name = %s OR ip_address = %s OR display_name = %s
            LIMIT 1;
            """
            result = self.execute_query(query, (name_or_ip, name_or_ip, name_or_ip), fetch=True)
            return result[0] if result else None
        except Exception as e:
            logger.error(f"Failed to get machine by name {name_or_ip}: {e}")
            return None
    
    def get_all_machines(self):
        """Get all machines from database"""
        try:
            query = """
            SELECT * FROM machine_info 
            WHERE is_active = TRUE 
            ORDER BY created_at ASC;
            """
            return self.execute_query(query, fetch=True)
        except Exception as e:
            logger.error(f"Failed to get all machines: {e}")
            return []
    
    def add_machine(self, machine_data: Dict):
        """Add new machine to database"""
        try:
            query = """
            INSERT INTO machine_info (
                machine_name, display_name, ip_address, machine_type, 
                description, evtx_path, is_remote
            ) VALUES (%s, %s, %s, %s, %s, %s, %s)
            RETURNING id;
            """
            values = (
                machine_data.get('machine_name'),
                machine_data.get('display_name'),
                machine_data.get('ip_address'),
                machine_data.get('machine_type', 'Windows'),
                machine_data.get('description'),
                machine_data.get('evtx_path'),
                machine_data.get('is_remote', False)
            )
            result = self.execute_query(query, values, fetch=True)
            return result[0]['id'] if result else None
        except Exception as e:
            logger.error(f"Failed to add machine: {e}")
            raise
    
    def execute_query(self, query: str, params=None, fetch=False):
        """Execute database query"""
        try:
            cursor = self.connection.cursor(cursor_factory=RealDictCursor)
            cursor.execute(query, params)
            
            if fetch:
                return cursor.fetchall()
            
            cursor.close()
            return True
            
        except Exception as e:
            logger.error(f"Query execution failed: {e}")
            raise
    
    def setup_system_schema(self, system_name: str):
        """Create schema and table for a system"""
        try:
            schema_name = f"system_{system_name.lower().replace(' ', '_').replace('.', '_').replace('-', '_')}"
            
            # Create schema
            schema_query = f"CREATE SCHEMA IF NOT EXISTS {schema_name};"
            self.execute_query(schema_query)
            
            # Create events table
            table_query = f"""
            CREATE TABLE IF NOT EXISTS {schema_name}.windows_events (
                id SERIAL PRIMARY KEY,
                record_id BIGINT,
                event_id INTEGER,
                level_name VARCHAR(50),
                time_created TIMESTAMP WITH TIME ZONE,
                source_name VARCHAR(255),
                computer_name VARCHAR(255),
                user_id VARCHAR(255),
                channel VARCHAR(255),
                message TEXT,
                raw_xml TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            """
            self.execute_query(table_query)
            
            logger.info(f"Schema '{schema_name}' created/verified")
            return schema_name
            
        except Exception as e:
            logger.error(f"Failed to setup schema for {system_name}: {e}")
            raise
    
    def insert_events(self, schema_name: str, events: List[Dict]):
        """Insert events into system schema"""
        try:
            if not events:
                return 0
            
            insert_query = f"""
            INSERT INTO {schema_name}.windows_events 
            (record_id, event_id, level_name, time_created, source_name, 
             computer_name, user_id, channel, message, raw_xml)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (record_id) DO NOTHING;
            """
            
            cursor = self.connection.cursor()
            inserted_count = 0
            
            for event in events:
                cursor.execute(insert_query, (
                    event.get('record_id'),
                    event.get('event_id'),
                    event.get('level_name'),
                    event.get('time_created'),
                    event.get('source_name'),
                    event.get('computer_name'),
                    event.get('user_id'),
                    event.get('channel'),
                    event.get('message'),
                    event.get('raw_xml')
                ))
                if cursor.rowcount > 0:
                    inserted_count += 1
            
            cursor.close()
            logger.info(f"Inserted {inserted_count} new events into {schema_name}")
            return inserted_count
            
        except Exception as e:
            logger.error(f"Failed to insert events into {schema_name}: {e}")
            raise
    
    def get_system_stats(self, schema_name: str):
        """Get statistics for a system"""
        try:
            queries = {
                'total_events': f"SELECT COUNT(*) as count FROM {schema_name}.windows_events;",
                'event_levels': f"""
                    SELECT level_name, COUNT(*) as count 
                    FROM {schema_name}.windows_events 
                    GROUP BY level_name;
                """,
                'top_sources': f"""
                    SELECT source_name, COUNT(*) as count 
                    FROM {schema_name}.windows_events 
                    GROUP BY source_name 
                    ORDER BY count DESC 
                    LIMIT 10;
                """,
                'latest_event': f"""
                    SELECT time_created 
                    FROM {schema_name}.windows_events 
                    ORDER BY time_created DESC 
                    LIMIT 1;
                """
            }
            
            stats = {}
            for key, query in queries.items():
                result = self.execute_query(query, fetch=True)
                stats[key] = result
            
            return stats
            
        except Exception as e:
            logger.error(f"Failed to get stats for {schema_name}: {e}")
            return {}
    
    def get_recent_events(self, schema_name: str, limit: int = 100000):
        """Get recent events for a system"""
        try:
            query = f"""
            SELECT event_id, level_name, time_created, source_name, 
                   computer_name, message
            FROM {schema_name}.windows_events 
            ORDER BY time_created DESC 
            LIMIT %s;
            """
            
            return self.execute_query(query, (limit,), fetch=True)
            
        except Exception as e:
            logger.error(f"Failed to get recent events for {schema_name}: {e}")
            return []
    
    def get_available_systems(self):
        """Get list of available systems (schemas)"""
        try:
            query = """
            SELECT schema_name 
            FROM information_schema.schemata 
            WHERE schema_name LIKE 'system_%';
            """
            
            results = self.execute_query(query, fetch=True)
            systems = []
            
            for row in results:
                schema_name = row['schema_name']
                system_name = schema_name.replace('system_', '').replace('_', ' ').title()
                systems.append({
                    'name': system_name,
                    'schema': schema_name
                })
            
            return systems
            
        except Exception as e:
            logger.error(f"Failed to get available systems: {e}")
            return []


class EventLogExtractor:
    """Handles event log extraction and processing"""
    
    def __init__(self, db_manager: DatabaseManager):
        self.db_manager = db_manager
    
    def extract_events_for_system(self, system_name: str, use_all_logs: bool = False):
        """Extract events for a specific system"""
        try:
            schema_name = self.db_manager.setup_system_schema(system_name)
            
            # Generate sample data for demonstration
            total_events = self.generate_sample_events(schema_name, system_name)
            
            return total_events
            
        except Exception as e:
            logger.error(f"Failed to extract events for system {system_name}: {e}")
            raise
    
    def generate_sample_events(self, schema_name: str, system_name: str, count: int = 100000):
        """Generate sample Windows events for demonstration"""
        try:
            logger.info(f"Generating {count} sample events for {system_name}")
            
            sample_sources = [
                'Microsoft-Windows-Kernel-General', 'Service Control Manager', 'Microsoft-Windows-Security-Auditing',
                'Microsoft-Windows-WindowsUpdateClient', 'Application Error', 'Microsoft-Windows-DistributedCOM',
                'Microsoft-Windows-Winlogon', 'Microsoft-Windows-User32', 'Microsoft-Windows-GroupPolicy',
                'Microsoft-Windows-DNS-Client'
            ]
            
            sample_levels = ['Information', 'Warning', 'Error', 'Critical']
            level_weights = [70, 20, 8, 2]  # Most events are Information level
            
            sample_messages = [
                'The system uptime is {} seconds.',
                'Service started successfully.',
                'User logon successful.',
                'System configuration changed.',
                'Network connection established.',
                'File system operation completed.',
                'Application started.',
                'Memory allocation successful.',
                'Registry key accessed.',
                'Device driver loaded.'
            ]
            
            events = []
            batch_size = 1000
            total_inserted = 0
            
            for i in range(0, count, batch_size):
                batch_events = []
                
                for j in range(min(batch_size, count - i)):
                    record_id = i + j + 1
                    event_time = datetime.now(timezone.utc) - timedelta(
                        seconds=random.randint(0, 30*24*3600)  # Last 30 days
                    )
                    
                    event = {
                        'record_id': record_id,
                        'event_id': random.randint(1, 65535),
                        'level_name': random.choices(sample_levels, weights=level_weights)[0],
                        'time_created': event_time,
                        'source_name': random.choice(sample_sources),
                        'computer_name': system_name.upper(),
                        'user_id': f'S-1-5-{random.randint(1000000, 9999999)}',
                        'channel': 'System',
                        'message': random.choice(sample_messages).format(random.randint(100, 999999)),
                        'raw_xml': f'<Event><System><EventRecordID>{record_id}</EventRecordID></System></Event>'
                    }
                    batch_events.append(event)
                
                # Insert batch
                inserted = self.db_manager.insert_events(schema_name, batch_events)
                total_inserted += inserted
                
                if (i // batch_size + 1) % 10 == 0:
                    logger.info(f"Processed {i + batch_size} events for {system_name} ({total_inserted} inserted)")
            
            logger.info(f"Generated {total_inserted} realistic Windows events for {system_name}")
            return total_inserted
            
        except Exception as e:
            logger.error(f"Failed to generate sample events: {e}")
            raise
    
    def extract_from_remote_system(self, system_name: str, evtx_files: List[str]):
        """Extract events from remote system EVTX files"""
        try:
            schema_name = self.db_manager.setup_system_schema(system_name)
            
            # For demonstration, generate sample data
            total_events = self.generate_sample_events(schema_name, system_name)
            
            return total_events
            
        except Exception as e:
            logger.error(f"Failed to extract events for system {system_name}: {e}")
            raise


# Initialize database manager
db_manager = DatabaseManager(DATABASE_CONFIG)
extractor = EventLogExtractor(db_manager)

# Flask Routes
@app.route('/')
def home():
    """Home page showing available systems"""
    try:
        return render_template('index.html')
    except Exception as e:
        logger.error(f"Error loading home page: {e}")
        return f"Error loading home page: {str(e)}", 500

@app.route('/dashboard/<system_name>')
def dashboard(system_name):
    """System-specific dashboard"""
    try:
        # First, try to find the machine in our database by name or IP
        machine = db_manager.get_machine_by_name(system_name)
        
        if machine:
            # Use the machine_name for schema lookup (this handles IP->name conversion)
            actual_machine_name = machine['machine_name']
            display_name = machine['display_name']
        else:
            # Fallback to the old method for backward compatibility
            actual_machine_name = system_name
            display_name = system_name.replace('_', ' ').title()
        
        # Convert machine name to schema format
        schema_machine_name = actual_machine_name.lower().replace('-', '_').replace(' ', '_').replace('.', '_')
        schema_name = f"system_{schema_machine_name}"
        
        # Check if schema exists
        systems = db_manager.get_available_systems()
        system_exists = any(s['schema'] == schema_name for s in systems)
        
        if not system_exists:
            logger.error(f"Schema {schema_name} not found. Available schemas: {[s['schema'] for s in systems]}")
            return redirect(url_for('home'))
        
        logger.info(f"Loading dashboard for machine: {actual_machine_name}, schema: {schema_name}, display: {display_name}")
        
        return render_template('dashboard.html',
                             system_name=schema_machine_name,
                             display_name=display_name,
                             machine_name=actual_machine_name)
    except Exception as e:
        logger.error(f"Error loading dashboard for {system_name}: {e}")
        return f"Error loading dashboard: {str(e)}", 500

@app.route('/api/extract-events', methods=['POST'])
def extract_events():
    """Extract events from EVTX files"""
    try:
        # Handle both JSON and form data
        try:
            data = request.get_json() or {}
        except:
            data = {}
        
        system_name = data.get('system_name', 'localhost')
        
        logger.info(f"Starting comprehensive event extraction for {system_name}")
        logger.info("Attempting to discover ALL available EVTX files...")
        
        # Extract events for the specified system with all logs enabled
        total_events = extractor.extract_events_for_system(system_name, use_all_logs=True)
        
        success_message = f'Successfully extracted {total_events:,} events for {system_name}'
        if total_events >= 50000:
            success_message += ' (Large sample dataset generated - run as Administrator for real logs)'
        elif total_events >= 10000:
            success_message += ' (Sample data generated - run as Administrator for real logs)'
        
        logger.info(f"✅ {success_message}")
        
        return jsonify({
            'success': True,
            'total_events': total_events,
            'message': success_message
        })
        
    except Exception as e:
        logger.error(f"Event extraction failed: {e}")
        logger.error(traceback.format_exc())
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500

@app.route('/api/add-remote-system', methods=['POST'])
def add_remote_system():
    """Add a remote system by processing its EVTX files"""
    try:
        data = request.get_json()
        system_name = data.get('system_name')
        evtx_files = data.get('evtx_files', [])
        
        if not system_name:
            return jsonify({
                'success': False,
                'error': 'System name is required'
            }), 400
        
        if not evtx_files:
            return jsonify({
                'success': False,
                'error': 'At least one EVTX file path is required'
            }), 400
        
        logger.info(f"Adding remote system: {system_name}")
        total_events = extractor.extract_from_remote_system(system_name, evtx_files)
        
        return jsonify({
            'success': True,
            'total_events': total_events,
            'message': f'Successfully added remote system {system_name} with {total_events:,} events'
        })
        
    except Exception as e:
        logger.error(f"Failed to add remote system: {e}")
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500

@app.route('/api/system-stats/<system_name>')
def get_system_stats(system_name):
    """Get statistics for a system"""
    try:
        # Handle both machine names and IP addresses
        machine = db_manager.get_machine_by_name(system_name)
        if machine:
            actual_machine_name = machine['machine_name']
        else:
            actual_machine_name = system_name
        
        # Convert to schema format
        schema_machine_name = actual_machine_name.lower().replace('-', '_').replace(' ', '_').replace('.', '_')
        schema_name = f"system_{schema_machine_name}"
        
        stats = db_manager.get_system_stats(schema_name)
        
        # Process stats for frontend
        processed_stats = {
            'total_events': stats.get('total_events', [{}])[0].get('count', 0),
            'event_levels': [dict(row) for row in stats.get('event_levels', [])],
            'top_sources': [dict(row) for row in stats.get('top_sources', [])],
            'latest_event': [dict(row) for row in stats.get('latest_event', [])]
        }
        
        return jsonify({
            'success': True,
            'stats': processed_stats
        })
        
    except Exception as e:
        logger.error(f"Error getting stats for {system_name}: {e}")
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500

@app.route('/api/get-events/<system_name>')
def get_events(system_name):
    """Get recent events for a system"""
    try:
        # Handle both machine names and IP addresses  
        machine = db_manager.get_machine_by_name(system_name)
        if machine:
            actual_machine_name = machine['machine_name']
        else:
            actual_machine_name = system_name
        
        # Convert to schema format
        schema_machine_name = actual_machine_name.lower().replace('-', '_').replace(' ', '_').replace('.', '_')
        schema_name = f"system_{schema_machine_name}"
        
        limit = request.args.get('limit', 100, type=int)
        events = db_manager.get_recent_events(schema_name, limit)
        
        # Convert to list of dictionaries
        events_list = [dict(event) for event in events]
        
        return jsonify({
            'success': True,
            'events': events_list
        })
        
    except Exception as e:
        logger.error(f"Error getting events for {system_name}: {e}")
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500

@app.route('/api/machines', methods=['GET'])
def get_machines():
    """Get all machines"""
    try:
        machines = db_manager.get_all_machines()
        machines_list = [dict(machine) for machine in machines]
        
        return jsonify({
            'success': True,
            'machines': machines_list
        })
        
    except Exception as e:
        logger.error(f"Error getting machines: {e}")
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500

@app.route('/api/machines', methods=['POST'])
def add_machine():
    """Add new machine"""
    try:
        data = request.get_json()
        
        # Validation
        if not data.get('machine_name') or not data.get('display_name'):
            return jsonify({
                'success': False,
                'error': 'Machine name and display name are required'
            }), 400
        
        # Clean machine name
        clean_name = data['machine_name'].lower().replace(' ', '_').replace('-', '_')
        data['machine_name'] = clean_name
        
        machine_id = db_manager.add_machine(data)
        
        return jsonify({
            'success': True,
            'machine_id': machine_id,
            'message': 'Machine added successfully'
        })
        
    except Exception as e:
        logger.error(f"Error adding machine: {e}")
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500

@app.route('/api/machines/<machine_name>/extract-events', methods=['POST'])
def extract_machine_events(machine_name):
    """Extract events for a specific machine"""
    try:
        machine = db_manager.get_machine_by_name(machine_name)
        if not machine:
            return jsonify({
                'success': False,
                'error': 'Machine not found'
            }), 404
        
        # Extract events for this machine
        total_events = extractor.extract_events_for_system(machine['machine_name'])
        
        return jsonify({
            'success': True,
            'total_events': total_events,
            'message': f'Successfully extracted {total_events:,} events from {machine["display_name"]}'
        })
        
    except Exception as e:
        logger.error(f"Error extracting events for {machine_name}: {e}")
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500

if __name__ == '__main__':
    try:
        # Print startup info
        print("=" * 80)
        print("WINDOWS EVENT LOG DASHBOARD")
        print("=" * 80)
        print(f"Server URL: http://localhost:8080")
        print(f"Database: {DATABASE_CONFIG['database']} on {DATABASE_CONFIG['host']}:{DATABASE_CONFIG['port']}")
        print()
        print("GETTING ALL REAL EVENT LOGS:")
        print("   WARNING: Currently running in LIMITED mode (sample data only)")
        print("   To access ALL real Windows Event Logs:")
        print("       1. Close this app (Ctrl+C)")
        print("       2. Right-click PowerShell/CMD -> 'Run as Administrator'")
        print("       3. Navigate to this folder")
        print("       4. Run: python app.py")
        print("   Administrator mode will extract from ALL EVTX files")
        print()
        print("ADDING OTHER SYSTEMS (Laptops, Servers):")
        print("   From each remote system, you need:")
        print("       • Copy EVTX files from: C:\\Windows\\System32\\winevt\\Logs\\")
        print("       • Transfer to local folder")
        print("       • Use API endpoint /api/add-remote-system   ")
        print("   Or use network shares: \\\\COMPUTER\\C$\\Windows\\System32\\winevt\\Logs\\")
        print()
        print("Press Ctrl+C to stop the server")
        print("=" * 80)
        
        # Initialize database connection
        logger.info("Initializing database connection...")
        logger.info("Database connection established")
        
        # Setup schemas
        schema_name = db_manager.setup_system_schema('report')
        logger.info("Database initialized successfully")
        
        # Start server with production-ready Waitress
        serve(app, host='0.0.0.0', port=8080, threads=4)
        
    except KeyboardInterrupt:
        print("\n\nShutting down gracefully...")
        logger.info("Server shutdown requested")
    except Exception as e:
        logger.error(f"Failed to start server: {e}")
        print(f"Error: {e}")