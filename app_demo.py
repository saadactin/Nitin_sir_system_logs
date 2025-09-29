#!/usr/bin/env python3
"""
Windows Event Log Dashboard - Simple Demo Version
Complete Flask application for demonstrating event log visualization
"""

import os
import json
import logging
import traceback
from datetime import datetime, timedelta
from typing import Dict, List, Optional
import random

# Flask and web dependencies
from flask import Flask, render_template_string, request, jsonify, redirect, url_for

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Flask application
app = Flask(__name__)
app.config['SECRET_KEY'] = 'windows-event-log-dashboard-secret-key'

# Event level mapping
EVENT_LEVELS = {
    1: 'Critical',
    2: 'Error',
    3: 'Warning',
    4: 'Information',
    5: 'Verbose'
}

# Sample systems for demo
SAMPLE_SYSTEMS = ['localhost', 'server1', 'workstation1']

# In-memory storage for demo
DEMO_DATA = {
    'systems': {},
    'events': {}
}

def initialize_demo_data():
    """Initialize with sample event data"""
    for system in SAMPLE_SYSTEMS:
        schema_name = f"system_{system.lower()}"
        DEMO_DATA['systems'][schema_name] = {
            'name': system,
            'schema': schema_name
        }
        
        # Generate sample events
        events = []
        for i in range(150):
            event_time = datetime.now() - timedelta(hours=random.randint(1, 168))
            level = random.choice([1, 2, 3, 4, 5])
            event = {
                'id': i + 1,
                'event_id': random.choice([1000, 1001, 4624, 4625, 7001, 7034, 1074, 6005, 6006]),
                'event_record_id': 1000000 + i,
                'level': level,
                'level_name': EVENT_LEVELS[level],
                'time_created': event_time.isoformat(),
                'source_name': random.choice(['System', 'Application', 'Security', 'Service Control Manager', 'Windows Update', 'Kernel-General']),
                'computer_name': system.upper(),
                'task': random.randint(1, 100),
                'opcode': random.randint(1, 10),
                'keywords': random.choice(['Audit Success', 'Audit Failure', 'Classic', 'Wdmaud']),
                'message': f'Sample event message {i + 1} - {random.choice(["Service started successfully", "User logged on", "System shutdown initiated", "Driver loaded", "Process terminated", "Network connection established"])}',
                'extracted_at': datetime.now().isoformat()
            }
            events.append(event)
        
        DEMO_DATA['events'][schema_name] = events

# Initialize demo data
initialize_demo_data()

class DemoDatabase:
    """Simple in-memory database for demo"""
    
    def get_system_stats(self, schema_name: str):
        """Get statistics for a system"""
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
        """Get recent events"""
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
    
    def extract_demo_events(self, system_name: str):
        """Simulate extracting new events"""
        schema_name = f"system_{system_name.lower()}"
        
        # Add some new random events
        existing_events = DEMO_DATA['events'].get(schema_name, [])
        start_id = len(existing_events)
        
        new_events = []
        for i in range(25):  # Add 25 new events
            event_time = datetime.now() - timedelta(minutes=random.randint(1, 60))
            level = random.choice([1, 2, 3, 4, 5])
            event = {
                'id': start_id + i + 1,
                'event_id': random.choice([1000, 1001, 4624, 4625, 7001, 7034]),
                'event_record_id': 2000000 + i,
                'level': level,
                'level_name': EVENT_LEVELS[level],
                'time_created': event_time.isoformat(),
                'source_name': random.choice(['System', 'Application', 'Security']),
                'computer_name': system_name.upper(),
                'task': random.randint(1, 100),
                'opcode': random.randint(1, 10),
                'keywords': 'Demo Extract',
                'message': f'New demo event {i + 1} - extracted at {datetime.now().strftime("%H:%M:%S")}',
                'extracted_at': datetime.now().isoformat()
            }
            new_events.append(event)
        
        DEMO_DATA['events'][schema_name].extend(new_events)
        return len(new_events)

# Initialize database
db = DemoDatabase()

# HTML Templates
HOME_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Windows Event Log Dashboard - Demo</title>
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
        .demo-badge {
            position: absolute;
            top: 10px;
            right: 10px;
            background: #ff6b6b;
            color: white;
            padding: 5px 10px;
            border-radius: 15px;
            font-size: 0.8em;
        }
    </style>
</head>
<body>
    <div class="demo-badge">
        <i class="fas fa-flask me-1"></i>DEMO MODE
    </div>
    
    <div class="header-bg py-5 mb-4">
        <div class="container">
            <div class="row">
                <div class="col-md-8">
                    <h1><i class="fas fa-desktop me-3"></i>Windows Event Log Dashboard</h1>
                    <p class="lead">Monitor and analyze Windows Event Logs - Demo Version</p>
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
                <div class="alert alert-info">
                    <i class="fas fa-info-circle me-2"></i>
                    <strong>Demo Mode:</strong> This is a demonstration version with sample data. 
                    Install PostgreSQL and python-evtx for full functionality.
                </div>
            </div>
        </div>
        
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
                            <span class="badge bg-success">Demo Active</span>
                        </div>
                    </div>
                </div>
            </div>
            {% endfor %}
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
                    <h5>Simulating Event Extraction...</h5>
                    <p class="text-muted">Generating sample events</p>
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
                    alert(`Demo: Successfully extracted ${data.total_events} sample events!`);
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
    <title>{{ system_name }} - Dashboard Demo</title>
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
        .level-critical { color: #dc3545; font-weight: bold; }
        .level-error { color: #fd7e14; font-weight: bold; }
        .level-warning { color: #ffc107; }
        .level-information { color: #198754; }
        .level-verbose { color: #6c757d; }
        .demo-badge {
            position: absolute;
            top: 10px;
            right: 10px;
            background: #ff6b6b;
            color: white;
            padding: 5px 10px;
            border-radius: 15px;
            font-size: 0.8em;
        }
    </style>
</head>
<body class="bg-light">
    <div class="demo-badge">
        <i class="fas fa-flask me-1"></i>DEMO
    </div>
    
    <nav class="navbar navbar-dark bg-dark">
        <div class="container">
            <a class="navbar-brand" href="/">
                <i class="fas fa-arrow-left me-2"></i>Windows Event Log Dashboard
            </a>
            <span class="navbar-text">
                <i class="fas fa-desktop me-2"></i>{{ system_name }} (Demo)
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
                        <h5><i class="fas fa-table me-2"></i>Recent Events (Demo Data)</h5>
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
                                        <td colspan="6" class="text-center">Loading demo events...</td>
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
                tbody.innerHTML = '<tr><td colspan="6" class="text-center">No demo events found</td></tr>';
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
        systems = db.get_available_systems()
        return render_template_string(HOME_TEMPLATE, systems=systems)
    except Exception as e:
        logger.error(f"Error loading home page: {e}")
        return f"Error loading home page: {str(e)}", 500

@app.route('/dashboard/<system_name>')
def dashboard(system_name):
    """System-specific dashboard"""
    try:
        system_name = system_name.lower().replace('-', '_').replace(' ', '_')
        return render_template_string(DASHBOARD_TEMPLATE, system_name=system_name)
    except Exception as e:
        logger.error(f"Error loading dashboard for {system_name}: {e}")
        return f"Error loading dashboard: {str(e)}", 500

@app.route('/api/extract-events', methods=['POST'])
def extract_events():
    """Extract events (demo simulation)"""
    try:
        logger.info("Starting demo event extraction")
        total_events = 0
        
        # Extract for all systems
        for system in SAMPLE_SYSTEMS:
            events_count = db.extract_demo_events(system)
            total_events += events_count
        
        return jsonify({
            'success': True,
            'total_events': total_events,
            'message': f'Demo: Successfully generated {total_events} sample events'
        })
        
    except Exception as e:
        logger.error(f"Demo event extraction failed: {e}")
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
        
        stats = db.get_system_stats(schema_name)
        
        # Process stats for frontend
        processed_stats = {
            'total_events': stats.get('total_events', [{}])[0].get('count', 0),
            'event_levels': stats.get('event_levels', []),
            'top_sources': stats.get('top_sources', []),
            'latest_event': stats.get('latest_event', [])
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
        
        limit = request.args.get('limit', 50, type=int)
        events = db.get_recent_events(schema_name, limit)
        
        return jsonify({
            'success': True,
            'events': events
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

if __name__ == '__main__':
    try:
        print("=" * 60)
        print("Windows Event Log Dashboard - DEMO VERSION")
        print("=" * 60)
        print(f"Server starting on http://localhost:8080")
        print("Running in DEMO MODE with sample data")
        print("This version demonstrates the UI without requiring:")
        print("  - PostgreSQL database")
        print("  - python-evtx library")
        print("  - Real Windows event logs")
        print("")
        print("Features available in demo:")
        print("  ✓ Interactive web dashboard")
        print("  ✓ Sample event data")
        print("  ✓ Statistics and charts")
        print("  ✓ Event extraction simulation")
        print("")
        print("Press Ctrl+C to stop the server")
        print("=" * 60)
        
        # Run the application with Flask dev server
        app.run(host='0.0.0.0', port=8080, debug=True)
            
    except KeyboardInterrupt:
        print("\nShutting down...")
    except Exception as e:
        logger.error(f"Application startup failed: {e}")
        logger.error(traceback.format_exc())
        print(f"Error starting application: {e}")