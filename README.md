# Windows Event Log Dashboard

A comprehensive Flask web application for extracting, storing, and visualizing Windows Event Logs from .evtx files.

## Features

- **Event Extraction**: Parse Windows Event Log (.evtx) files from System, Application, and Security logs
- **PostgreSQL Storage**: Store events in separate schemas for different systems
- **Web Dashboard**: Interactive web interface with real-time visualizations
- **Multi-System Support**: Handle multiple Windows systems with automatic schema creation
- **Real-Time Analytics**: Charts and statistics for event analysis
- **Responsive Design**: Bootstrap-based responsive UI

## Prerequisites

1. **Python 3.7+**
2. **PostgreSQL** server running on localhost:5432
3. **Database Setup**: 
   - Database: `NewSaad2`
   - User: `migration_user`
   - Password: `StrongPassword123`
4. **Windows System** (for accessing .evtx files)
5. **Administrator privileges** (to read Windows Event Logs)

## Installation

1. **Clone or download the project**:
   ```bash
   cd c:\Users\SaadSayyed\Desktop\system_logs
   ```

2. **Install dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

3. **Verify PostgreSQL database connection**:
   - Ensure PostgreSQL is running
   - Database `NewSaad2` exists
   - User `migration_user` has necessary permissions

## Usage

### Running the Application

```bash
python app.py
```

The application will start on `http://localhost:8080`

### First Time Setup

1. **Access the web interface** at `http://localhost:8080`
2. **Click "Extract Events"** to start collecting event logs
3. **View dashboards** by clicking on system cards

### Features Overview

#### Homepage
- Lists all available systems
- One-click event extraction
- System status overview

#### System Dashboard
- Real-time statistics (Total Events, Critical Events, Error Events)
- Event level distribution (Pie chart)
- Top event sources (Bar chart)
- Recent events table with filtering

#### API Endpoints
- `POST /api/extract-events` - Extract events from EVTX files
- `GET /api/system-stats/<system_name>` - Get system statistics
- `GET /api/get-events/<system_name>` - Get recent events

## Configuration

### Database Configuration
Edit the `DATABASE_CONFIG` in `app.py`:
```python
DATABASE_CONFIG = {
    'host': 'localhost',
    'database': 'NewSaad2',
    'user': 'migration_user',
    'password': 'StrongPassword123',
    'port': 5432
}
```

### EVTX File Paths
Default paths in `app.py`:
```python
DEFAULT_EVTX_PATHS = [
    r'C:\Windows\System32\winevt\Logs\System.evtx',
    r'C:\Windows\System32\winevt\Logs\Application.evtx',
    r'C:\Windows\System32\winevt\Logs\Security.evtx'
]
```

### Sample Systems
Modify `SAMPLE_SYSTEMS` in `app.py` to add your systems:
```python
SAMPLE_SYSTEMS = ['localhost', 'server1', 'workstation1']
```

## Database Schema

### Table Structure
Each system gets its own schema (`system_<system_name>`) with a `windows_events` table:

```sql
CREATE TABLE windows_events (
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
```

### Event Levels
- 1: Critical
- 2: Error  
- 3: Warning
- 4: Information
- 5: Verbose

## Troubleshooting

### Common Issues

1. **Permission Denied on EVTX files**:
   - Run command prompt as Administrator
   - Run `python app.py` from elevated command prompt

2. **Database Connection Failed**:
   - Verify PostgreSQL is running
   - Check database credentials
   - Ensure database `NewSaad2` exists

3. **EVTX Files Not Found**:
   - Verify Windows Event Log service is running
   - Check if .evtx files exist in the specified paths
   - Ensure sufficient disk space

4. **Python Dependencies**:
   - Use virtual environment: `python -m venv venv`
   - Activate: `venv\Scripts\activate`
   - Install: `pip install -r requirements.txt`

### Logs
Application logs are displayed in the console. For production, configure proper logging:

```python
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('app.log'),
        logging.StreamHandler()
    ]
)
```

## Security Considerations

- Run with minimal required privileges
- Use parameterized SQL queries (implemented)
- Input validation for system names (implemented)
- Consider HTTPS for production deployments
- Regular database backups recommended

## Performance Tips

- **Batch Processing**: Events are inserted in batches for better performance
- **Indexing**: Database indexes on common query fields
- **Pagination**: Limit query results to prevent memory issues
- **Connection Pooling**: Consider implementing for high-load scenarios

## Production Deployment

1. **Use Waitress** (included):
   ```python
   # Set environment variable
   set FLASK_ENV=production
   python app.py
   ```

2. **Configure reverse proxy** (nginx/Apache)
3. **Set up SSL/TLS certificates**
4. **Configure firewall rules**
5. **Set up monitoring and logging**

## License

This project is for educational and internal use. Ensure compliance with your organization's policies and Windows licensing terms.

## Support

For issues and questions:
1. Check the troubleshooting section
2. Review application logs
3. Verify system requirements
4. Check database connectivity

## Architecture

```
┌─────────────────┐    ┌──────────────────┐    ┌─────────────────┐
│   Web Browser   │◄──►│   Flask App      │◄──►│   PostgreSQL    │
│   (Dashboard)   │    │   (app.py)       │    │   (NewSaad2)    │
└─────────────────┘    └──────────────────┘    └─────────────────┘
                                │
                                ▼
                       ┌──────────────────┐
                       │   EVTX Files     │
                       │   (Windows Logs) │
                       └──────────────────┘
```

The application consists of:
- **Frontend**: Bootstrap-based responsive web interface
- **Backend**: Flask web server with REST API
- **Database**: PostgreSQL with schema-per-system architecture
- **Parser**: python-evtx for reading Windows Event Log files
- **Visualization**: Plotly.js for interactive charts