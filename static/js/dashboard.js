/* Dashboard page JavaScript functionality */

// Dashboard will get systemName and displayName from template
let currentStats = null;
let currentEvents = null;

// Load dashboard data when page loads
document.addEventListener('DOMContentLoaded', function() {
    console.log('Dashboard loaded for system:', systemName);
    loadDashboardData();
    
    // Auto-refresh every 30 seconds
    setInterval(loadDashboardData, 30000);
});

// Load all dashboard data
function loadDashboardData() {
    loadStatistics();
    loadRecentEvents();
}

// Load statistics data
function loadStatistics() {
    console.log('Loading statistics for:', systemName);
    
    fetch(`/api/system-stats/${systemName}`)
        .then(response => response.json())
        .then(data => {
            if (data.success) {
                currentStats = data.stats;
                updateStatistics(data.stats);
                createCharts(data.stats);
            } else {
                console.error('Failed to load statistics:', data.error);
                showNoDataMessage('statistics');
            }
        })
        .catch(error => {
            console.error('Error loading statistics:', error);
            showNoDataMessage('statistics');
        });
}

// Load recent events
function loadRecentEvents() {
    console.log('Loading recent events for:', systemName);
    
    fetch(`/api/get-events/${systemName}`)
        .then(response => response.json())
        .then(data => {
            if (data.success) {
                currentEvents = data.events;
                updateEventsTable(data.events);
            } else {
                console.error('Failed to load events:', data.error);
                showNoDataMessage('events');
            }
        })
        .catch(error => {
            console.error('Error loading events:', error);
            showNoDataMessage('events');
        });
}

// Update statistics cards
function updateStatistics(stats) {
    const totalEvents = stats.total_events || 0;
    const eventLevels = stats.event_levels || [];
    const latestEvent = stats.latest_event;
    
    // Update total events
    const totalElement = document.getElementById('totalEvents');
    if (totalElement) {
        totalElement.textContent = formatNumber(totalEvents);
    }
    
    // Update critical events
    const criticalCount = eventLevels.find(e => e.level_name === 'Critical')?.count || 0;
    const criticalElement = document.getElementById('criticalEvents');
    if (criticalElement) {
        criticalElement.textContent = formatNumber(criticalCount);
    }
    
    // Update error events
    const errorCount = eventLevels.find(e => e.level_name === 'Error')?.count || 0;
    const errorElement = document.getElementById('errorEvents');
    if (errorElement) {
        errorElement.textContent = formatNumber(errorCount);
    }
    
    // Update last event time
    const lastUpdateElement = document.getElementById('lastUpdate');
    if (lastUpdateElement && latestEvent && latestEvent.length > 0) {
        const date = new Date(latestEvent[0].time_created);
        lastUpdateElement.textContent = date.toLocaleDateString();
    }
}

// Create dashboard charts
function createCharts(stats) {
    createLevelChart(stats.event_levels);
    createSourceChart(stats.top_sources);
}

// Create event levels pie chart
function createLevelChart(eventLevels) {
    if (!eventLevels || eventLevels.length === 0) {
        document.getElementById('levelChart').innerHTML = '<p class="text-center text-muted py-4">No level data available</p>';
        return;
    }
    
    const pieData = [{
        values: eventLevels.map(e => e.count),
        labels: eventLevels.map(e => e.level_name),
        type: 'pie',
        marker: {
            colors: ['#dc3545', '#fd7e14', '#ffc107', '#198754', '#6c757d']
        },
        textinfo: 'label+percent',
        textposition: 'outside'
    }];
    
    const layout = {
        margin: {t: 0, b: 0, l: 0, r: 0},
        height: 300,
        showlegend: true,
        legend: {
            orientation: 'h',
            y: -0.1
        }
    };
    
    Plotly.newPlot('levelChart', pieData, layout, {responsive: true});
}

// Create top sources bar chart
function createSourceChart(topSources) {
    if (!topSources || topSources.length === 0) {
        document.getElementById('sourceChart').innerHTML = '<p class="text-center text-muted py-4">No source data available</p>';
        return;
    }
    
    const barData = [{
        x: topSources.map(s => s.count),
        y: topSources.map(s => s.source_name),
        type: 'bar',
        orientation: 'h',
        marker: {
            color: '#007bff',
            opacity: 0.8
        }
    }];
    
    const layout = {
        margin: {t: 20, b: 40, l: 150, r: 40},
        height: 300,
        xaxis: {
            title: 'Event Count',
            showgrid: true
        },
        yaxis: {
            title: 'Event Source',
            automargin: true
        }
    };
    
    Plotly.newPlot('sourceChart', barData, layout, {responsive: true});
}

// Update events table
function updateEventsTable(events) {
    const tbody = document.getElementById('eventsTable');
    
    if (!events || events.length === 0) {
        tbody.innerHTML = `
            <tr>
                <td colspan="6" class="text-center py-4">
                    <i class="fas fa-info-circle text-muted me-2"></i>
                    No events found for this system
                </td>
            </tr>
        `;
        return;
    }
    
    tbody.innerHTML = events.map(event => `
        <tr>
            <td>${event.event_id || 'N/A'}</td>
            <td>
                <span class="badge bg-${getLevelColor(event.level_name)} level-${event.level_name.toLowerCase()}">
                    ${event.level_name}
                </span>
            </td>
            <td class="text-nowrap">${formatDate(event.time_created)}</td>
            <td>${event.source_name || 'N/A'}</td>
            <td>${event.computer_name || 'N/A'}</td>
            <td class="text-truncate" style="max-width: 300px;" title="${event.message || ''}">
                ${event.message || 'N/A'}
            </td>
        </tr>
    `).join('');
}

// Show no data message
function showNoDataMessage(type) {
    if (type === 'statistics') {
        // Update stat cards to show no data
        ['totalEvents', 'criticalEvents', 'errorEvents', 'lastUpdate'].forEach(id => {
            const element = document.getElementById(id);
            if (element) {
                element.textContent = 'N/A';
            }
        });
        
        // Show message in charts
        document.getElementById('levelChart').innerHTML = '<p class="text-center text-muted py-4">No data available - extract events first</p>';
        document.getElementById('sourceChart').innerHTML = '<p class="text-center text-muted py-4">No data available - extract events first</p>';
    }
    
    if (type === 'events') {
        const tbody = document.getElementById('eventsTable');
        tbody.innerHTML = `
            <tr>
                <td colspan="6" class="text-center py-4">
                    <i class="fas fa-exclamation-triangle text-warning me-2"></i>
                    No event data available - please extract events first
                </td>
            </tr>
        `;
    }
}

// Export functions for external use
function refreshDashboard() {
    loadDashboardData();
    showAlert('Dashboard refreshed!', 'info', 2000);
}

function exportData() {
    if (!currentStats || !currentEvents) {
        showAlert('No data available to export', 'warning');
        return;
    }
    
    const exportData = {
        system: systemName,
        displayName: displayName,
        stats: currentStats,
        events: currentEvents.slice(0, 1000), // Limit to first 1000 events
        exportedAt: new Date().toISOString()
    };
    
    const dataStr = JSON.stringify(exportData, null, 2);
    const dataUri = 'data:application/json;charset=utf-8,'+ encodeURIComponent(dataStr);
    
    const exportFileDefaultName = `${systemName}_dashboard_${new Date().toISOString().split('T')[0]}.json`;
    
    const linkElement = document.createElement('a');
    linkElement.setAttribute('href', dataUri);
    linkElement.setAttribute('download', exportFileDefaultName);
    linkElement.click();
    
    showAlert('Dashboard data exported successfully!', 'success');
}

// Handle window resize for charts
window.addEventListener('resize', function() {
    if (currentStats) {
        setTimeout(() => {
            Plotly.Plots.resize('levelChart');
            Plotly.Plots.resize('sourceChart');
        }, 100);
    }
});