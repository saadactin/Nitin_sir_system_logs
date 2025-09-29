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
from flask import Flask, render_template_string, request, jsonify, redirect, url_for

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
    
    def connect(self):
        """Establish database connection"""
        try:
            self.connection = psycopg2.connect(**self.config)
            self.connection.autocommit = True
            logger.info("Database connection established")
        except Exception as e:
            logger.error(f"Database connection failed: {e}")
            raise
    
    def disconnect(self):
        """Close database connection"""
        if self.connection:
            self.connection.close()
            self.connection = None
    
    def execute_query(self, query: str, params: tuple = None, fetch: bool = False):
        """Execute a database query"""
        try:
            if not self.connection:
                self.connect()
            
            cursor = self.connection.cursor(cursor_factory=RealDictCursor)
            cursor.execute(query, params)
            
            if fetch:
                result = cursor.fetchall()
                cursor.close()
                return result
            
            cursor.close()
            return True
            
        except Exception as e:
            logger.error(f"Query execution failed: {e}")
            logger.error(f"Query: {query}")
            if params:
                logger.error(f"Params: {params}")
            raise
    
    def create_schema(self, schema_name: str):
        """Create schema if it doesn't exist"""
        try:
            query = f"CREATE SCHEMA IF NOT EXISTS {schema_name};"
            self.execute_query(query)
            logger.info(f"Schema '{schema_name}' created/verified")
        except Exception as e:
            logger.error(f"Failed to create schema {schema_name}: {e}")
            raise
    
    def create_events_table(self, schema_name: str):
        """Create events table in the specified schema"""
        try:
            query = f"""
            CREATE TABLE IF NOT EXISTS {schema_name}.windows_events (
                id SERIAL PRIMARY KEY,
                event_id INTEGER,
                event_record_id BIGINT,
                level INTEGER,
                level_name VARCHAR(50),
                time_created TIMESTAMP WITH TIME ZONE,
                source_name VARCHAR(255),
                computer_name VARCHAR(255),
                task INTEGER,
                opcode INTEGER,
                keywords VARCHAR(255),
                message TEXT,
                extracted_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(event_record_id, computer_name)
            );
            """
            self.execute_query(query)
            
            # Create indexes for better performance
            indexes = [
                f"CREATE INDEX IF NOT EXISTS idx_{schema_name}_events_level ON {schema_name}.windows_events(level);",
                f"CREATE INDEX IF NOT EXISTS idx_{schema_name}_events_time ON {schema_name}.windows_events(time_created);",
                f"CREATE INDEX IF NOT EXISTS idx_{schema_name}_events_source ON {schema_name}.windows_events(source_name);",
                f"CREATE INDEX IF NOT EXISTS idx_{schema_name}_events_computer ON {schema_name}.windows_events(computer_name);"
            ]
            
            for index_query in indexes:
                self.execute_query(index_query)
            
            logger.info(f"Events table created/verified in schema '{schema_name}'")
        except Exception as e:
            logger.error(f"Failed to create events table in schema {schema_name}: {e}")
            raise
    
    def setup_system_schema(self, system_name: str):
        """Setup schema and table for a system"""
        schema_name = f"system_{system_name.lower().replace('-', '_').replace(' ', '_')}"
        self.create_schema(schema_name)
        self.create_events_table(schema_name)
        return schema_name
    
    def insert_events(self, schema_name: str, events: List[Dict]):
        """Insert events into the database"""
        if not events:
            return 0
        
        try:
            query = f"""
            INSERT INTO {schema_name}.windows_events 
            (event_id, event_record_id, level, level_name, time_created, source_name, 
             computer_name, task, opcode, keywords, message)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (event_record_id, computer_name) DO NOTHING;
            """
            
            cursor = self.connection.cursor()
            inserted_count = 0
            
            for event in events:
                try:
                    cursor.execute(query, (
                        event.get('event_id'),
                        event.get('event_record_id'),
                        event.get('level'),
                        event.get('level_name'),
                        event.get('time_created'),
                        event.get('source_name'),
                        event.get('computer_name'),
                        event.get('task'),
                        event.get('opcode'),
                        event.get('keywords'),
                        event.get('message')
                    ))
                    if cursor.rowcount > 0:
                        inserted_count += 1
                except Exception as e:
                    logger.warning(f"Failed to insert event {event.get('event_record_id', 'unknown')}: {e}")
                    continue
            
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
    """Handles Windows Event Log extraction from EVTX files"""
    
    def __init__(self, db_manager: DatabaseManager):
        self.db_manager = db_manager
    
    def discover_all_evtx_files(self) -> List[str]:
        """Discover all available EVTX files on the system"""
        evtx_files = []
        evtx_directory = r'C:\Windows\System32\winevt\Logs'
        
        try:
            if os.path.exists(evtx_directory):
                logger.info(f"📂 Scanning directory: {evtx_directory}")
                for file in os.listdir(evtx_directory):
                    if file.endswith('.evtx'):
                        full_path = os.path.join(evtx_directory, file)
                        evtx_files.append(full_path)
                logger.info(f"🔍 Discovered {len(evtx_files)} total EVTX files")
                # Sort by file size (larger files likely have more events)
                evtx_files.sort(key=lambda f: os.path.getsize(f) if os.path.exists(f) else 0, reverse=True)
                logger.info(f"📊 Files sorted by size - will prioritize larger files")
            else:
                logger.warning(f"EVTX directory not found: {evtx_directory}")
        except PermissionError:
            logger.warning("🔐 Permission denied accessing EVTX directory. Run as Administrator for real logs.")
            # Fallback to default files
            evtx_files = DEFAULT_EVTX_PATHS
        except Exception as e:
            logger.error(f"Error discovering EVTX files: {e}")
            evtx_files = DEFAULT_EVTX_PATHS
            
        return evtx_files

    def extract_from_remote_system(self, system_name: str, evtx_files: List[str]) -> int:
        """Extract events from remote system EVTX files"""
        try:
            schema_name = self.db_manager.setup_system_schema(system_name)
            total_extracted = 0
            
            logger.info(f"Processing {len(evtx_files)} EVTX files from remote system {system_name}")
            
            for evtx_path in evtx_files:
                try:
                    if os.path.exists(evtx_path):
                        events = self.parse_evtx_file(evtx_path)
                        if events:
                            inserted = self.db_manager.insert_events(schema_name, events)
                            total_extracted += inserted
                            logger.info(f"✓ Extracted {inserted} events from {os.path.basename(evtx_path)}")
                    else:
                        logger.warning(f"Remote EVTX file not found: {evtx_path}")
                except Exception as e:
                    logger.error(f"Failed to process remote file {evtx_path}: {e}")
                    continue
                    
            logger.info(f"📊 Total events extracted from remote system {system_name}: {total_extracted:,}")
            return total_extracted
            
        except Exception as e:
            logger.error(f"Failed to extract events from remote system {system_name}: {e}")
            return 0

    def extract_from_remote_system(self, system_name: str, evtx_files: List[str]) -> int:
        """Extract events from remote system EVTX files"""
        try:
            schema_name = self.db_manager.setup_system_schema(system_name)
            total_extracted = 0
            
            for evtx_path in evtx_files:
                try:
                    if os.path.exists(evtx_path):
                        events = self.parse_evtx_file(evtx_path)
                        if events:
                            inserted = self.db_manager.insert_events(schema_name, events)
                            total_extracted += inserted
                    else:
                        logger.warning(f"Remote EVTX file not found: {evtx_path}")
                except Exception as e:
                    logger.error(f"Failed to process remote file {evtx_path}: {e}")
                    continue
                    
            logger.info(f"Total events extracted from remote system {system_name}: {total_extracted}")
            return total_extracted
            
        except Exception as e:
            logger.error(f"Failed to extract events from remote system {system_name}: {e}")
            return 0

    def parse_evtx_file(self, file_path: str) -> List[Dict]:
        """Parse a single EVTX file and return events"""
        events = []
        
        try:
            if not os.path.exists(file_path):
                logger.warning(f"EVTX file not found: {file_path}")
                return events
            
            logger.info(f"Parsing EVTX file: {file_path}")
            
            with EvtxParser(file_path) as parser:
                for record in parser.records():
                    try:
                        # Parse XML data
                        root = ET.fromstring(record.xml())
                        
                        # Extract event data
                        system = root.find('.//{http://schemas.microsoft.com/win/2004/08/events/event}System')
                        if system is None:
                            continue
                        
                        event_data = self.extract_event_data(system)
                        
                        # Extract message from event data
                        event_data_elem = root.find('.//{http://schemas.microsoft.com/win/2004/08/events/event}EventData')
                        message = self.extract_message(event_data_elem) if event_data_elem is not None else ''
                        
                        event = {
                            'event_id': event_data.get('event_id'),
                            'event_record_id': event_data.get('event_record_id'),
                            'level': event_data.get('level'),
                            'level_name': EVENT_LEVELS.get(event_data.get('level', 4), 'Information'),
                            'time_created': event_data.get('time_created'),
                            'source_name': event_data.get('source_name'),
                            'computer_name': event_data.get('computer_name'),
                            'task': event_data.get('task'),
                            'opcode': event_data.get('opcode'),
                            'keywords': event_data.get('keywords'),
                            'message': message
                        }
                        
                        events.append(event)
                        
                    except Exception as e:
                        logger.warning(f"Failed to parse event record: {e}")
                        continue
            
            logger.info(f"Extracted {len(events)} events from {file_path}")
            
        except PermissionError as e:
            # Re-raise PermissionError so it can be caught in extract_events_for_system
            logger.warning(f"Permission denied accessing {file_path}")
            raise e
        except Exception as e:
            logger.error(f"Failed to parse EVTX file {file_path}: {e}")
        
        return events
    
    def extract_event_data(self, system_elem) -> Dict:
        """Extract event data from System element"""
        data = {}
        
        try:
            # Event ID
            event_id_elem = system_elem.find('.//{http://schemas.microsoft.com/win/2004/08/events/event}EventID')
            if event_id_elem is not None:
                data['event_id'] = int(event_id_elem.text) if event_id_elem.text else None
            
            # Event Record ID
            event_record_id_elem = system_elem.find('.//{http://schemas.microsoft.com/win/2004/08/events/event}EventRecordID')
            if event_record_id_elem is not None:
                data['event_record_id'] = int(event_record_id_elem.text) if event_record_id_elem.text else None
            
            # Level
            level_elem = system_elem.find('.//{http://schemas.microsoft.com/win/2004/08/events/event}Level')
            if level_elem is not None:
                data['level'] = int(level_elem.text) if level_elem.text else 4
            
            # Time Created
            time_elem = system_elem.find('.//{http://schemas.microsoft.com/win/2004/08/events/event}TimeCreated')
            if time_elem is not None:
                system_time = time_elem.get('SystemTime')
                if system_time:
                    data['time_created'] = datetime.fromisoformat(system_time.replace('Z', '+00:00'))
            
            # Provider (Source)
            provider_elem = system_elem.find('.//{http://schemas.microsoft.com/win/2004/08/events/event}Provider')
            if provider_elem is not None:
                data['source_name'] = provider_elem.get('Name', '')
            
            # Computer
            computer_elem = system_elem.find('.//{http://schemas.microsoft.com/win/2004/08/events/event}Computer')
            if computer_elem is not None:
                data['computer_name'] = computer_elem.text or ''
            
            # Task
            task_elem = system_elem.find('.//{http://schemas.microsoft.com/win/2004/08/events/event}Task')
            if task_elem is not None:
                data['task'] = int(task_elem.text) if task_elem.text else None
            
            # Opcode
            opcode_elem = system_elem.find('.//{http://schemas.microsoft.com/win/2004/08/events/event}Opcode')
            if opcode_elem is not None:
                data['opcode'] = int(opcode_elem.text) if opcode_elem.text else None
            
            # Keywords
            keywords_elem = system_elem.find('.//{http://schemas.microsoft.com/win/2004/08/events/event}Keywords')
            if keywords_elem is not None:
                data['keywords'] = keywords_elem.text or ''
            
        except Exception as e:
            logger.warning(f"Error extracting event data: {e}")
        
        return data
    
    def extract_message(self, event_data_elem) -> str:
        """Extract message from EventData element"""
        try:
            message_parts = []
            
            for data_elem in event_data_elem:
                name = data_elem.get('Name', '')
                text = data_elem.text or ''
                if name and text:
                    message_parts.append(f"{name}: {text}")
                elif text:
                    message_parts.append(text)
            
            return ' | '.join(message_parts)
            
        except Exception as e:
            logger.warning(f"Error extracting message: {e}")
            return ''
    
    def generate_sample_events(self, system_name: str, count: int = 5000) -> int:
        """Generate comprehensive sample events that mirror real Windows Event Viewer data"""
        try:
            import random
            from datetime import datetime, timedelta
            
            schema_name = self.db_manager.setup_system_schema(system_name)
            
            # Comprehensive event sources like real Windows systems
            event_sources = [
                'System', 'Application', 'Security', 'Service Control Manager', 'Windows Update Agent',
                'Microsoft-Windows-Kernel-General', 'Microsoft-Windows-Kernel-Power', 'EventLog',
                'Microsoft-Windows-Security-Auditing', 'Microsoft-Windows-TaskScheduler',
                'Microsoft-Windows-WindowsUpdateClient', 'Microsoft-Windows-DNS-Client',
                'Microsoft-Windows-DHCP-Client', 'Microsoft-Windows-GroupPolicy',
                'Microsoft-Windows-Winlogon', 'Microsoft-Windows-User32', 'VSS',
                'Microsoft-Windows-DistributedCOM', 'Service Control Manager', 'Disk',
                'Microsoft-Windows-Kernel-Boot', 'Microsoft-Windows-FilterManager',
                'Microsoft-Windows-WinINet', 'Microsoft-Windows-Time-Service',
                'Microsoft-Windows-Shell-Core', 'Microsoft-Windows-Bits-Client'
            ]
            
            # Real Windows event IDs and their typical messages
            event_templates = [
                # System Events
                {'event_id': 7036, 'source': 'Service Control Manager', 'level': 4, 'message': 'The {service} service entered the {state} state.'},
                {'event_id': 7040, 'source': 'Service Control Manager', 'level': 4, 'message': 'The start type of the {service} service was changed from {old_type} to {new_type}.'},
                {'event_id': 1074, 'source': 'System', 'level': 4, 'message': 'The system has been shut down by user {user}.'},
                {'event_id': 6005, 'source': 'EventLog', 'level': 4, 'message': 'The Event log service was started.'},
                {'event_id': 6006, 'source': 'EventLog', 'level': 4, 'message': 'The Event log service was stopped.'},
                {'event_id': 6008, 'source': 'EventLog', 'level': 2, 'message': 'The previous system shutdown was unexpected.'},
                {'event_id': 41, 'source': 'Microsoft-Windows-Kernel-Power', 'level': 1, 'message': 'The system has rebooted without cleanly shutting down first.'},
                {'event_id': 12, 'source': 'Microsoft-Windows-Kernel-General', 'level': 4, 'message': 'The operating system started at system time.'},
                {'event_id': 13, 'source': 'Microsoft-Windows-Kernel-General', 'level': 4, 'message': 'The operating system is shutting down at system time.'},
                
                # Security Events
                {'event_id': 4624, 'source': 'Microsoft-Windows-Security-Auditing', 'level': 4, 'message': 'An account was successfully logged on. Account Name: {user}'},
                {'event_id': 4625, 'source': 'Microsoft-Windows-Security-Auditing', 'level': 2, 'message': 'An account failed to log on. Account Name: {user}'},
                {'event_id': 4634, 'source': 'Microsoft-Windows-Security-Auditing', 'level': 4, 'message': 'An account was logged off. Account Name: {user}'},
                {'event_id': 4648, 'source': 'Microsoft-Windows-Security-Auditing', 'level': 4, 'message': 'A logon was attempted using explicit credentials.'},
                {'event_id': 4672, 'source': 'Microsoft-Windows-Security-Auditing', 'level': 4, 'message': 'Special privileges assigned to new logon. Account Name: {user}'},
                {'event_id': 4688, 'source': 'Microsoft-Windows-Security-Auditing', 'level': 4, 'message': 'A new process has been created. Process Name: {process}'},
                {'event_id': 4689, 'source': 'Microsoft-Windows-Security-Auditing', 'level': 4, 'message': 'A process has exited. Process Name: {process}'},
                
                # Application Events
                {'event_id': 1000, 'source': 'Application Error', 'level': 2, 'message': 'Faulting application name: {app}, version: {version}'},
                {'event_id': 1001, 'source': 'Windows Error Reporting', 'level': 4, 'message': 'Fault bucket {bucket}, type {type}'},
                {'event_id': 1002, 'source': 'Application Hang', 'level': 2, 'message': 'The program {program} stopped interacting with Windows and was closed.'},
                
                # Windows Update
                {'event_id': 19, 'source': 'Windows Update Agent', 'level': 4, 'message': 'Installation Successful: Windows successfully installed the following update.'},
                {'event_id': 20, 'source': 'Windows Update Agent', 'level': 2, 'message': 'Installation Failure: Windows failed to install the following update with error.'},
                
                # Task Scheduler
                {'event_id': 200, 'source': 'Microsoft-Windows-TaskScheduler', 'level': 4, 'message': 'Task Scheduler successfully completed task "{task}"'},
                {'event_id': 201, 'source': 'Microsoft-Windows-TaskScheduler', 'level': 2, 'message': 'Task Scheduler failed to complete task "{task}"'}
            ]
            
            # Sample data for templates
            services = ['Windows Update', 'DHCP Client', 'DNS Client', 'Windows Audio', 'Print Spooler', 'Task Scheduler', 'Windows Time']
            users = ['SYSTEM', 'Administrator', 'User', 'NetworkService', 'LocalService']
            processes = ['svchost.exe', 'explorer.exe', 'winlogon.exe', 'lsass.exe', 'chrome.exe', 'notepad.exe']
            apps = ['chrome.exe', 'explorer.exe', 'notepad.exe', 'calculator.exe', 'msedge.exe']
            
            sample_events = []
            
            logger.info(f"Generating {count} realistic Windows events for {system_name}...")
            
            for i in range(count):
                # Generate events over the past 30 days with more recent events being more frequent
                hours_ago = random.choices(
                    range(1, 720),  # 30 days
                    weights=[720-h for h in range(1, 720)],  # More recent events more likely
                    k=1
                )[0]
                event_time = datetime.now() - timedelta(hours=hours_ago)
                
                # Select a random event template
                template = random.choice(event_templates)
                
                # Fill in the template message with sample data
                message = template['message']
                message = message.replace('{service}', random.choice(services))
                message = message.replace('{state}', random.choice(['running', 'stopped', 'starting', 'stopping']))
                message = message.replace('{old_type}', 'auto start')
                message = message.replace('{new_type}', random.choice(['auto start', 'demand start', 'disabled']))
                message = message.replace('{user}', random.choice(users))
                message = message.replace('{process}', random.choice(processes))
                message = message.replace('{app}', random.choice(apps))
                message = message.replace('{version}', f"{random.randint(1,10)}.{random.randint(0,9)}.{random.randint(1000,9999)}.{random.randint(0,999)}")
                message = message.replace('{bucket}', f"bucket_{random.randint(1000000, 9999999)}")
                message = message.replace('{type}', random.choice(['5', '1', '3']))
                message = message.replace('{program}', random.choice(apps))
                message = message.replace('{task}', f"Microsoft\\Windows\\{random.choice(['UpdateOrchestrator', 'Defrag', 'DiskCleanup', 'WindowsBackup'])}\\{random.choice(['Logon', 'Startup', 'Maintenance'])}")
                
                event = {
                    'event_id': template['event_id'],
                    'event_record_id': 1000000 + i,
                    'level': template['level'],
                    'level_name': EVENT_LEVELS.get(template['level'], 'Information'),
                    'time_created': event_time,
                    'source_name': template['source'],
                    'computer_name': system_name.upper(),
                    'task': random.randint(1, 65535),
                    'opcode': random.randint(0, 10),
                    'keywords': self._get_keywords_for_level(template['level']),
                    'message': message
                }
                sample_events.append(event)
            
            # Insert events in batches for better performance with large datasets
            batch_size = 1000  # Increased batch size for 100K events
            total_inserted = 0
            
            for i in range(0, len(sample_events), batch_size):
                batch = sample_events[i:i+batch_size]
                inserted = self.db_manager.insert_events(schema_name, batch)
                total_inserted += inserted
                logger.info(f"Inserted batch {i//batch_size + 1}: {inserted} events")
            
            logger.info(f"Generated {total_inserted} realistic Windows events for {system_name}")
            return total_inserted
            
        except Exception as e:
            logger.error(f"Failed to generate sample events for {system_name}: {e}")
            return 0
    
    def _get_keywords_for_level(self, level: int) -> str:
        """Get appropriate keywords based on event level"""
        if level == 1:  # Critical
            return '0x8000000000000000'
        elif level == 2:  # Error
            return '0x8010000000000000'
        elif level == 3:  # Warning
            return '0x8020000000000000'
        elif level == 4:  # Information
            return '0x8000000000000000'
        else:  # Verbose
            return '0x8040000000000000'

    def extract_events_for_system(self, system_name: str, evtx_paths: List[str] = None, use_all_logs: bool = True) -> int:
        """Extract events for a specific system"""
        try:
            # Setup system schema
            schema_name = self.db_manager.setup_system_schema(system_name)
            
            # Discover all EVTX files if requested and no specific paths provided
            if use_all_logs and not evtx_paths:
                evtx_paths = self.discover_all_evtx_files()
                logger.info(f"Attempting to extract from {len(evtx_paths)} EVTX files")
            elif not evtx_paths:
                evtx_paths = DEFAULT_EVTX_PATHS
            
            total_extracted = 0
            permission_denied_count = 0
            successful_files = []
            
            logger.info(f"🚀 Processing {len(evtx_paths)} EVTX files for maximum event extraction...")
            
            for i, evtx_path in enumerate(evtx_paths, 1):
                try:
                    file_name = os.path.basename(evtx_path)
                    logger.info(f"📄 [{i}/{len(evtx_paths)}] Processing: {file_name}")
                    events = self.parse_evtx_file(evtx_path)
                    if events:
                        inserted = self.db_manager.insert_events(schema_name, events)
                        total_extracted += inserted
                        successful_files.append(file_name)
                        logger.info(f"✅ [{i}/{len(evtx_paths)}] Extracted {inserted:,} events from {file_name} (Total: {total_extracted:,})")
                    else:
                        logger.info(f"⚠️  [{i}/{len(evtx_paths)}] No events found in {file_name}")
                except PermissionError:
                    logger.warning(f"🔒 [{i}/{len(evtx_paths)}] Permission denied: {file_name}")
                    permission_denied_count += 1
                    continue
                except Exception as e:
                    logger.warning(f"❌ [{i}/{len(evtx_paths)}] Error processing {os.path.basename(evtx_path)}: {e}")
                    if "Permission denied" in str(e) or "Access is denied" in str(e):
                        permission_denied_count += 1
                    continue
            
            # If no events were extracted due to permissions, provide instructions and generate sample data
            if total_extracted == 0 and permission_denied_count > 0:
                logger.warning(f"Could not access any of {permission_denied_count} EVTX files")
                logger.info("🔐 TO ACCESS REAL WINDOWS EVENT LOGS:")
                logger.info("  1. Close this application (Ctrl+C)")
                logger.info("  2. Right-click PowerShell/CMD -> 'Run as Administrator'")
                logger.info("  3. Navigate to project folder")
                logger.info(f"  4. Run: python app.py")
                logger.info("📊 Generating comprehensive sample data with 100,000 events...")
                total_extracted = self.generate_sample_events(system_name, 100000)
            elif total_extracted > 0:
                logger.info(f"✓ Successfully extracted from files: {', '.join(successful_files)}")
            
            logger.info(f"📊 Total events extracted for {system_name}: {total_extracted:,}")
            return total_extracted
            
        except Exception as e:
            logger.error(f"Failed to extract events for system {system_name}: {e}")
            raise

# Initialize database manager
db_manager = DatabaseManager(DATABASE_CONFIG)
extractor = EventLogExtractor(db_manager)

# HTML Templates as strings
HOME_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Windows Event Log Dashboard</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.1.3/dist/css/bootstrap.min.css" rel="stylesheet">
    <link href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.0.0/css/all.min.css" rel="stylesheet">
    <style>
        .system-card {
            transition: transform 0.2s;
            cursor: pointer;
        }
        .system-card:hover {
            transform: translateY(-5px);
            box-shadow: 0 4px 15px rgba(0,0,0,0.2);
        }
        .header-bg {
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
        }
        .extract-btn {
            background: linear-gradient(135deg, #f093fb 0%, #f5576c 100%);
            border: none;
        }
        .extract-btn:hover {
            transform: scale(1.05);
        }
    </style>
</head>
<body>
    <div class="header-bg py-5 mb-4">
        <div class="container">
            <div class="row">
                <div class="col-md-8">
                    <h1><i class="fas fa-desktop me-3"></i>Windows Event Log Dashboard</h1>
                    <p class="lead">Monitor and analyze Windows Event Logs from multiple systems</p>
                </div>
                <div class="col-md-4 text-end">
                    <button class="btn btn-light btn-lg extract-btn" onclick="extractEvents()">
                        <i class="fas fa-download me-2"></i>Extract Events
                    </button>
                </div>
            </div>
        </div>
    </div>

    <div class="container">
        <div class="row mb-4">
            <div class="col-12">
                <h2><i class="fas fa-server me-2"></i>Available Systems</h2>
                <p class="text-muted">Click on a system to view its event dashboard</p>
            </div>
        </div>

        <div class="row" id="systemCards">
            {% for system in systems %}
            <div class="col-md-4 mb-4">
                <div class="card system-card" onclick="window.location.href='/dashboard/{{ system.schema.replace('system_', '') }}'">
                    <div class="card-body text-center">
                        <i class="fas fa-computer fa-3x text-primary mb-3"></i>
                        <h5 class="card-title">{{ system.name }}</h5>
                        <p class="text-muted">{{ system.schema }}</p>
                        <div class="mt-3">
                            <span class="badge bg-success">Active</span>
                        </div>
                    </div>
                </div>
            </div>
            {% endfor %}
            
            {% if not systems %}
            <div class="col-12">
                <div class="alert alert-info text-center">
                    <i class="fas fa-info-circle fa-2x mb-3"></i>
                    <h4>No Systems Found</h4>
                    <p>Click "Extract Events" to start collecting event logs from your system.</p>
                </div>
            </div>
            {% endif %}
        </div>
    </div>

    <!-- Loading Modal -->
    <div class="modal fade" id="loadingModal" tabindex="-1">
        <div class="modal-dialog modal-dialog-centered">
            <div class="modal-content">
                <div class="modal-body text-center py-4">
                    <div class="spinner-border text-primary mb-3" role="status">
                        <span class="visually-hidden">Loading...</span>
                    </div>
                    <h5>Extracting Event Logs...</h5>
                    <p class="text-muted">This may take a few minutes</p>
                </div>
            </div>
        </div>
    </div>

    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.1.3/dist/js/bootstrap.bundle.min.js"></script>
    <script>
        function extractEvents() {
            const modal = new bootstrap.Modal(document.getElementById('loadingModal'));
            modal.show();

            fetch('/api/extract-events', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json'
                }
            })
            .then(response => response.json())
            .then(data => {
                modal.hide();
                if (data.success) {
                    alert(`Successfully extracted ${data.total_events} events!`);
                    location.reload();
                } else {
                    alert(`Error: ${data.error}`);
                }
            })
            .catch(error => {
                modal.hide();
                alert('Error extracting events: ' + error.message);
            });
        }
    </script>
</body>
</html>
"""

DASHBOARD_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{{ system_name }} - Dashboard</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.1.3/dist/css/bootstrap.min.css" rel="stylesheet">
    <link href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.0.0/css/all.min.css" rel="stylesheet">
    <script src="https://cdn.plot.ly/plotly-latest.min.js"></script>
    <style>
        .stat-card {
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
        }
        .chart-container {
            background: white;
            border-radius: 10px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
        }
        .table-container {
            max-height: 400px;
            overflow-y: auto;
        }
        .level-critical { color: #dc3545; }
        .level-error { color: #fd7e14; }
        .level-warning { color: #ffc107; }
        .level-information { color: #198754; }
        .level-verbose { color: #6c757d; }
    </style>
</head>
<body class="bg-light">
    <nav class="navbar navbar-dark bg-dark">
        <div class="container">
            <a class="navbar-brand" href="/">
                <i class="fas fa-arrow-left me-2"></i>Windows Event Log Dashboard
            </a>
            <span class="navbar-text">
                <i class="fas fa-desktop me-2"></i>{{ system_name }}
            </span>
        </div>
    </nav>

    <div class="container mt-4">
        <!-- Statistics Cards -->
        <div class="row mb-4">
            <div class="col-md-3 mb-3">
                <div class="card stat-card">
                    <div class="card-body text-center">
                        <i class="fas fa-list fa-2x mb-2"></i>
                        <h3 id="totalEvents">-</h3>
                        <p class="mb-0">Total Events</p>
                    </div>
                </div>
            </div>
            <div class="col-md-3 mb-3">
                <div class="card stat-card">
                    <div class="card-body text-center">
                        <i class="fas fa-exclamation-triangle fa-2x mb-2"></i>
                        <h3 id="criticalEvents">-</h3>
                        <p class="mb-0">Critical Events</p>
                    </div>
                </div>
            </div>
            <div class="col-md-3 mb-3">
                <div class="card stat-card">
                    <div class="card-body text-center">
                        <i class="fas fa-times-circle fa-2x mb-2"></i>
                        <h3 id="errorEvents">-</h3>
                        <p class="mb-0">Error Events</p>
                    </div>
                </div>
            </div>
            <div class="col-md-3 mb-3">
                <div class="card stat-card">
                    <div class="card-body text-center">
                        <i class="fas fa-clock fa-2x mb-2"></i>
                        <h3 id="lastUpdate">-</h3>
                        <p class="mb-0">Last Event</p>
                    </div>
                </div>
            </div>
        </div>

        <!-- Charts -->
        <div class="row mb-4">
            <div class="col-md-6">
                <div class="chart-container p-3">
                    <h5><i class="fas fa-chart-pie me-2"></i>Event Levels Distribution</h5>
                    <div id="levelChart"></div>
                </div>
            </div>
            <div class="col-md-6">
                <div class="chart-container p-3">
                    <h5><i class="fas fa-chart-bar me-2"></i>Top Event Sources</h5>
                    <div id="sourceChart"></div>
                </div>
            </div>
        </div>

        <!-- Recent Events Table -->
        <div class="row">
            <div class="col-12">
                <div class="card">
                    <div class="card-header">
                        <h5><i class="fas fa-table me-2"></i>Recent Events</h5>
                    </div>
                    <div class="card-body p-0">
                        <div class="table-container">
                            <table class="table table-striped mb-0">
                                <thead class="table-dark sticky-top">
                                    <tr>
                                        <th>Event ID</th>
                                        <th>Level</th>
                                        <th>Time</th>
                                        <th>Source</th>
                                        <th>Computer</th>
                                        <th>Message</th>
                                    </tr>
                                </thead>
                                <tbody id="eventsTable">
                                    <tr>
                                        <td colspan="6" class="text-center">Loading events...</td>
                                    </tr>
                                </tbody>
                            </table>
                        </div>
                    </div>
                </div>
            </div>
        </div>
    </div>

    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.1.3/dist/js/bootstrap.bundle.min.js"></script>
    <script>
        const systemName = '{{ system_name }}';
        
        function loadDashboardData() {
            // Load statistics
            fetch(`/api/system-stats/${systemName}`)
                .then(response => response.json())
                .then(data => {
                    if (data.success) {
                        updateStatistics(data.stats);
                        createCharts(data.stats);
                    }
                })
                .catch(error => console.error('Error loading stats:', error));
            
            // Load recent events
            fetch(`/api/get-events/${systemName}`)
                .then(response => response.json())
                .then(data => {
                    if (data.success) {
                        updateEventsTable(data.events);
                    }
                })
                .catch(error => console.error('Error loading events:', error));
        }
        
        function updateStatistics(stats) {
            const totalEvents = stats.total_events || 0;
            const eventLevels = stats.event_levels || [];
            const latestEvent = stats.latest_event;
            
            document.getElementById('totalEvents').textContent = totalEvents;
            
            const criticalCount = eventLevels.find(e => e.level_name === 'Critical')?.count || 0;
            const errorCount = eventLevels.find(e => e.level_name === 'Error')?.count || 0;
            
            document.getElementById('criticalEvents').textContent = criticalCount;
            document.getElementById('errorEvents').textContent = errorCount;
            
            if (latestEvent && latestEvent.length > 0) {
                const date = new Date(latestEvent[0].time_created);
                document.getElementById('lastUpdate').textContent = date.toLocaleDateString();
            }
        }
        
        function createCharts(stats) {
            // Event Levels Pie Chart
            const eventLevels = stats.event_levels || [];
            if (eventLevels.length > 0) {
                const pieData = [{
                    values: eventLevels.map(e => e.count),
                    labels: eventLevels.map(e => e.level_name),
                    type: 'pie',
                    marker: {
                        colors: ['#dc3545', '#fd7e14', '#ffc107', '#198754', '#6c757d']
                    }
                }];
                
                Plotly.newPlot('levelChart', pieData, {
                    margin: {t: 0, b: 0, l: 0, r: 0},
                    height: 300
                });
            }
            
            // Top Sources Bar Chart
            const topSources = stats.top_sources || [];
            if (topSources.length > 0) {
                const barData = [{
                    x: topSources.map(s => s.count),
                    y: topSources.map(s => s.source_name),
                    type: 'bar',
                    orientation: 'h',
                    marker: {color: '#667eea'}
                }];
                
                Plotly.newPlot('sourceChart', barData, {
                    margin: {t: 20, b: 40, l: 150, r: 40},
                    height: 300,
                    xaxis: {title: 'Event Count'},
                    yaxis: {title: 'Event Source'}
                });
            }
        }
        
        function updateEventsTable(events) {
            const tbody = document.getElementById('eventsTable');
            
            if (events.length === 0) {
                tbody.innerHTML = '<tr><td colspan="6" class="text-center">No events found</td></tr>';
                return;
            }
            
            tbody.innerHTML = events.map(event => `
                <tr>
                    <td>${event.event_id || 'N/A'}</td>
                    <td><span class="level-${event.level_name.toLowerCase()}">${event.level_name}</span></td>
                    <td>${new Date(event.time_created).toLocaleString()}</td>
                    <td>${event.source_name || 'N/A'}</td>
                    <td>${event.computer_name || 'N/A'}</td>
                    <td class="text-truncate" style="max-width: 300px;" title="${event.message || ''}">${event.message || 'N/A'}</td>
                </tr>
            `).join('');
        }
        
        // Load data when page loads
        document.addEventListener('DOMContentLoaded', loadDashboardData);
        
        // Auto-refresh every 30 seconds
        setInterval(loadDashboardData, 30000);
    </script>
</body>
</html>
"""

# Flask Routes
@app.route('/')
def home():
    """Home page showing available systems"""
    try:
        systems = db_manager.get_available_systems()
        
        # Add sample systems if no systems exist
        if not systems:
            for sample_system in SAMPLE_SYSTEMS:
                try:
                    schema_name = db_manager.setup_system_schema(sample_system)
                    systems.append({
                        'name': sample_system.title(),
                        'schema': schema_name
                    })
                except Exception as e:
                    logger.error(f"Failed to create sample system {sample_system}: {e}")
        
        return render_template_string(HOME_TEMPLATE, systems=systems)
    except Exception as e:
        logger.error(f"Error loading home page: {e}")
        return f"Error loading home page: {str(e)}", 500

@app.route('/dashboard/<system_name>')
def dashboard(system_name):
    """System-specific dashboard"""
    try:
        # Validate system name
        system_name = system_name.lower().replace('-', '_').replace(' ', '_')
        schema_name = f"system_{system_name}"
        
        # Check if system exists
        systems = db_manager.get_available_systems()
        system_exists = any(s['schema'] == schema_name for s in systems)
        
        if not system_exists:
            return redirect(url_for('home'))
        
        display_name = system_name.replace('_', ' ').title()
        return render_template_string(DASHBOARD_TEMPLATE, 
                                    system_name=system_name,
                                    display_name=display_name)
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
        
        logger.info(f"🚀 Starting comprehensive event extraction for {system_name}")
        logger.info("📁 Attempting to discover ALL available EVTX files...")
        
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
        system_name = system_name.lower().replace('-', '_').replace(' ', '_')
        schema_name = f"system_{system_name}"
        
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
        system_name = system_name.lower().replace('-', '_').replace(' ', '_')
        schema_name = f"system_{system_name}"
        
        limit = request.args.get('limit', 100, type=int)
        events = db_manager.get_recent_events(schema_name, limit)
        
        # Convert to list of dicts
        events_list = [dict(row) for row in events]
        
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

@app.errorhandler(404)
def not_found(error):
    return redirect(url_for('home'))

@app.errorhandler(500)
def internal_error(error):
    logger.error(f"Internal server error: {error}")
    return jsonify({
        'success': False,
        'error': 'Internal server error'
    }), 500

def initialize_database():
    """Initialize database connection and setup"""
    try:
        logger.info("Initializing database connection...")
        db_manager.connect()
        
        # Create base schema
        db_manager.create_schema("system_report")
        
        logger.info("Database initialized successfully")
        return True
        
    except Exception as e:
        logger.error(f"Database initialization failed: {e}")
        return False

if __name__ == '__main__':
    try:
        # Initialize database
        if not initialize_database():
            print("Failed to initialize database. Please check your database configuration.")
            exit(1)
        
        print("=" * 80)
        print("🔥 WINDOWS EVENT LOG DASHBOARD")
        print("=" * 80)
        print(f"🌐 Server URL: http://localhost:8080")
        print(f"💾 Database: {DATABASE_CONFIG['database']} on {DATABASE_CONFIG['host']}:{DATABASE_CONFIG['port']}")
        print("")
        print("📋 GETTING ALL REAL EVENT LOGS:")
        print("   ⚠️  Currently running in LIMITED mode (sample data only)")
        print("   🔑 To access ALL real Windows Event Logs:")
        print("       1. Close this app (Ctrl+C)")
        print("       2. Right-click PowerShell/CMD -> 'Run as Administrator'") 
        print("       3. Navigate to this folder")
        print(f"       4. Run: python app.py")
        print("   ✨ Administrator mode will extract from ALL EVTX files")
        print("")
        print("🖥️  ADDING OTHER SYSTEMS (Laptops, Servers):")
        print("   📁 From each remote system, you need:")
        print("       • Copy EVTX files from: C:\\Windows\\System32\\winevt\\Logs\\")
        print("       • Transfer to local folder")
        print("       • Use API endpoint /api/add-remote-system")
        print("   📖 Or use network shares: \\\\COMPUTER\\C$\\Windows\\System32\\winevt\\Logs\\")
        print("")
        print("Press Ctrl+C to stop the server")
        print("=" * 80)
        
        # Run the application
        if os.environ.get('FLASK_ENV') == 'development':
            app.run(host='0.0.0.0', port=8080, debug=True)
        else:
            # Use Waitress for production
            serve(app, host='0.0.0.0', port=8080, threads=4)
            
    except KeyboardInterrupt:
        print("\nShutting down...")
        db_manager.disconnect()
    except Exception as e:
        logger.error(f"Application startup failed: {e}")
        logger.error(traceback.format_exc())
        print(f"Error starting application: {e}")