#!/usr/bin/env python3
"""
Windows Event Log Dashboard
Complete Flask application for extracting and visualizing Windows Event Logs
"""

import os
import json
import logging
import traceback
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple
import xml.etree.ElementTree as ET

# Flask and web dependencies
from flask import Flask, render_template_string, request, jsonify, redirect, url_for

# Database
import psycopg2
from psycopg2.extras import RealDictCursor
from psycopg2 import sql
PSYCOPG2_AVAILABLE = True

# Event log parsing
from evtx import PyEvtxParser
EVTX_AVAILABLE = True

import pandas as pd
PANDAS_AVAILABLE = True

import plotly.graph_objs as go
import plotly.utils
PLOTLY_AVAILABLE = True

# Production server
from waitress import serve
WAITRESS_AVAILABLE = True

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

# Sample systems for demo
SAMPLE_SYSTEMS = ['localhost', 'server1', 'workstation1']

# In-memory storage for demo mode
DEMO_DATA = {
    'systems': {},
    'events': {}
}

class InMemoryDatabaseManager:
    """In-memory database manager for demo mode"""
    
    def __init__(self, config: Dict):
        self.config = config
        self.connection = True  # Mock connection
        # Initialize with sample data
        self.initialize_demo_data()
    
    def initialize_demo_data(self):
        """Initialize with sample event data"""
        import random
        from datetime import datetime, timedelta
        
        for system in SAMPLE_SYSTEMS:
            schema_name = f"system_{system.lower()}"
            DEMO_DATA['systems'][schema_name] = {
                'name': system,
                'schema': schema_name
            }
            
            # Generate sample events
            events = []
            for i in range(100):
                event_time = datetime.now() - timedelta(hours=random.randint(1, 72))
                event = {
                    'id': i + 1,
                    'event_id': random.choice([1000, 1001, 4624, 4625, 7001, 7034]),
                    'event_record_id': 1000000 + i,
                    'level': random.choice([1, 2, 3, 4, 5]),
                    'level_name': random.choice(['Critical', 'Error', 'Warning', 'Information', 'Verbose']),
                    'time_created': event_time.isoformat(),
                    'source_name': random.choice(['System', 'Application', 'Security', 'Service Control Manager']),
                    'computer_name': system.upper(),
                    'task': random.randint(1, 100),
                    'opcode': random.randint(1, 10),
                    'keywords': 'Audit Success',
                    'message': f'Sample event message {i + 1} for demonstration',
                    'extracted_at': datetime.now().isoformat()
                }
                events.append(event)
            
            DEMO_DATA['events'][schema_name] = events
    
    def connect(self):
        """Mock connect"""
        return True
    
    def disconnect(self):
        """Mock disconnect"""
        pass
    
    def execute_query(self, query: str, params: tuple = None, fetch: bool = False):
        """Mock execute query"""
        return [] if fetch else True
    
    def create_schema(self, schema_name: str):
        """Mock create schema"""
        if schema_name not in DEMO_DATA['systems']:
            DEMO_DATA['systems'][schema_name] = {
                'name': schema_name.replace('system_', ''),
                'schema': schema_name
            }
        return True
    
    def create_events_table(self, schema_name: str):
        """Mock create table"""
        if schema_name not in DEMO_DATA['events']:
            DEMO_DATA['events'][schema_name] = []
        return True
    
    def setup_system_schema(self, system_name: str):
        """Setup schema for system"""
        schema_name = f"system_{system_name.lower().replace('-', '_').replace(' ', '_')}"
        self.create_schema(schema_name)
        self.create_events_table(schema_name)
        return schema_name
    
    def insert_events(self, schema_name: str, events: List[Dict]):
        """Mock insert events"""
        if schema_name not in DEMO_DATA['events']:
            DEMO_DATA['events'][schema_name] = []
        
        # Add new events to existing ones
        existing_ids = {e.get('event_record_id') for e in DEMO_DATA['events'][schema_name]}
        new_events = [e for e in events if e.get('event_record_id') not in existing_ids]
        
        DEMO_DATA['events'][schema_name].extend(new_events)
        return len(new_events)
    
    def get_system_stats(self, schema_name: str):
        """Get mock statistics"""
        events = DEMO_DATA['events'].get(schema_name, [])
        
        # Count by level
        level_counts = {}
        for event in events:
            level_name = event.get('level_name', 'Information')
            level_counts[level_name] = level_counts.get(level_name, 0) + 1
        
        # Count by source
        source_counts = {}
        for event in events:
            source = event.get('source_name', 'Unknown')
            source_counts[source] = source_counts.get(source, 0) + 1
        
        # Sort sources by count
        top_sources = sorted(source_counts.items(), key=lambda x: x[1], reverse=True)[:10]
        
        return {
            'total_events': [{'count': len(events)}],
            'event_levels': [{'level_name': k, 'count': v} for k, v in level_counts.items()],
            'top_sources': [{'source_name': k, 'count': v} for k, v in top_sources],
            'latest_event': [{'time_created': events[-1]['time_created']}] if events else []
        }
    
    def get_recent_events(self, schema_name: str, limit: int = 100):
        """Get mock recent events"""
        events = DEMO_DATA['events'].get(schema_name, [])
        # Sort by time_created (newest first) and limit
        sorted_events = sorted(events, key=lambda x: x.get('time_created', ''), reverse=True)
        return sorted_events[:limit]
    
    def get_available_systems(self):
        """Get available systems"""
        systems = []
        for schema_name, system_info in DEMO_DATA['systems'].items():
            systems.append({
                'name': system_info['name'].title(),
                'schema': schema_name
            })
        return systems

class DatabaseManager:
    """Handles all database operations"""
    
    def __init__(self, config: Dict):
        self.config = config
        self.connection = None
        self._use_demo_mode = not PSYCOPG2_AVAILABLE
    
    def connect(self):
        """Establish database connection"""
        if self._use_demo_mode:
            return True
            
        try:
            self.connection = psycopg2.connect(**self.config)
            self.connection.autocommit = True
            logger.info("Database connection established")
        except Exception as e:
            logger.error(f"Database connection failed: {e}")
            logger.info("Falling back to demo mode...")
            self._use_demo_mode = True
    
    def disconnect(self):
        """Close database connection"""
        if self.connection and not self._use_demo_mode:
            self.connection.close()
            self.connection = None
    
    def execute_query(self, query: str, params: tuple = None, fetch: bool = False):
        """Execute a database query"""
        if self._use_demo_mode:
            return [] if fetch else True
            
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
        if self._use_demo_mode:
            return True
            
        try:
            query = f"CREATE SCHEMA IF NOT EXISTS {schema_name};"
            self.execute_query(query)
            logger.info(f"Schema '{schema_name}' created/verified")
        except Exception as e:
            logger.error(f"Failed to create schema {schema_name}: {e}")
            raise
    
    def create_events_table(self, schema_name: str):
        """Create events table in the specified schema"""
        if self._use_demo_mode:
            return True
            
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
        
        if self._use_demo_mode:
            # Use demo manager for insert
            demo_manager = InMemoryDatabaseManager({})
            return demo_manager.insert_events(schema_name, events)
        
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
        if self._use_demo_mode:
            demo_manager = InMemoryDatabaseManager({})
            return demo_manager.get_system_stats(schema_name)
        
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
    
    def get_recent_events(self, schema_name: str, limit: int = 100):
        """Get recent events for a system"""
        if self._use_demo_mode:
            demo_manager = InMemoryDatabaseManager({})
            return demo_manager.get_recent_events(schema_name, limit)
        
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
        if self._use_demo_mode:
            demo_manager = InMemoryDatabaseManager({})
            return demo_manager.get_available_systems()
        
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
        self._use_demo_mode = not EVTX_AVAILABLE
    
    def parse_evtx_file(self, file_path: str) -> List[Dict]:
        """Parse a single EVTX file and return events"""
        events = []
        
        if self._use_demo_mode:
            logger.info(f"Demo mode: Simulating parsing of {file_path}")
            # Return some sample events for demo
            import random
            from datetime import datetime, timedelta
            
            for i in range(10):
                event_time = datetime.now() - timedelta(hours=random.randint(1, 48))
                event = {
                    'event_id': random.choice([1000, 1001, 4624, 4625, 7001, 7034]),
                    'event_record_id': 2000000 + i,
                    'level': random.choice([1, 2, 3, 4, 5]),
                    'level_name': random.choice(['Critical', 'Error', 'Warning', 'Information', 'Verbose']),
                    'time_created': event_time,
                    'source_name': random.choice(['System', 'Application', 'Security']),
                    'computer_name': 'DEMO-PC',
                    'task': random.randint(1, 100),
                    'opcode': random.randint(1, 10),
                    'keywords': 'Demo Event',
                    'message': f'Demo event {i + 1} extracted from {file_path}'
                }
                events.append(event)
            
            return events
        
        try:
            if not os.path.exists(file_path):
                logger.warning(f"EVTX file not found: {file_path}")
                return events
            
            logger.info(f"Parsing EVTX file: {file_path}")
            parser = PyEvtxParser(file_path)
            
            for record in parser.records():
                try:
                    # Parse XML data
                    root = ET.fromstring(record['data'])
                    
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
    
    def extract_events_for_system(self, system_name: str, evtx_paths: List[str] = None) -> int:
        """Extract events for a specific system"""
        try:
            # Setup system schema
            schema_name = self.db_manager.setup_system_schema(system_name)
            
            # Use default paths if none provided
            if not evtx_paths:
                evtx_paths = DEFAULT_EVTX_PATHS
            
            total_extracted = 0
            
            for evtx_path in evtx_paths:
                try:
                    events = self.parse_evtx_file(evtx_path)
                    if events:
                        inserted = self.db_manager.insert_events(schema_name, events)
                        total_extracted += inserted
                except Exception as e:
                    logger.error(f"Failed to process {evtx_path}: {e}")
                    continue
            
            logger.info(f"Total events extracted for {system_name}: {total_extracted}")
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
        logger.info("Starting event extraction")
        
        # Extract events for localhost (can be modified to support multiple systems)
        total_events = extractor.extract_events_for_system('localhost')
        
        return jsonify({
            'success': True,
            'total_events': total_events,
            'message': f'Successfully extracted {total_events} events'
        })
        
    except Exception as e:
        logger.error(f"Event extraction failed: {e}")
        logger.error(traceback.format_exc())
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
        
        if PSYCOPG2_AVAILABLE:
            db_manager.connect()
            # Create base schema
            db_manager.create_schema("system_report")
            logger.info("PostgreSQL database initialized successfully")
        else:
            logger.info("Running in demo mode with in-memory data")
        
        return True
        
    except Exception as e:
        logger.error(f"Database initialization failed: {e}")
        logger.info("Falling back to demo mode...")
        return True  # Continue with demo mode

if __name__ == '__main__':
    try:
        # Initialize database
        if not initialize_database():
            print("Failed to initialize database completely, but continuing in demo mode.")
        
        print("=" * 60)
        print("Windows Event Log Dashboard")
        print("=" * 60)
        print(f"Server starting on http://localhost:8080")
        
        if PSYCOPG2_AVAILABLE:
            print(f"Database: {DATABASE_CONFIG['database']} on {DATABASE_CONFIG['host']}:{DATABASE_CONFIG['port']}")
        else:
            print("Running in DEMO MODE with sample data")
            print("Install psycopg2-binary for full PostgreSQL support")
        
        if not EVTX_AVAILABLE:
            print("EVTX parsing not available - using demo data")
            print("Install python-evtx for real event log parsing")
            
        print("Press Ctrl+C to stop the server")
        print("=" * 60)
        
        # Run the application
        if WAITRESS_AVAILABLE and os.environ.get('FLASK_ENV') != 'development':
            # Use Waitress for production
            serve(app, host='0.0.0.0', port=8080, threads=4)
        else:
            # Use Flask development server
            app.run(host='0.0.0.0', port=8080, debug=True)
            
    except KeyboardInterrupt:
        print("\nShutting down...")
        if hasattr(db_manager, 'disconnect'):
            db_manager.disconnect()
    except Exception as e:
        logger.error(f"Application startup failed: {e}")
        logger.error(traceback.format_exc())
        print(f"Error starting application: {e}")