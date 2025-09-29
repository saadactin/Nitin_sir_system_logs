/* Home page JavaScript functionality */
let machines = [];

// Load machines on page load
document.addEventListener('DOMContentLoaded', function() {
    console.log('DOM loaded, starting loadMachines');
    const testContainer = document.getElementById('machineCards');
    console.log('machineCards element found:', testContainer);
    
    if (!testContainer) {
        showAlert('ERROR: machineCards element not found!', 'danger');
        return;
    }
    
    loadMachines();
});

// Load machines from API
function loadMachines() {
    console.log('Loading machines...');
    
    const container = document.getElementById('machineCards');
    showLoading(container);
    
    fetch('/api/machines')
        .then(response => {
            console.log('Response status:', response.status);
            if (!response.ok) {
                throw new Error(`HTTP ${response.status}: ${response.statusText}`);
            }
            return response.json();
        })
        .then(data => {
            console.log('Received data:', data);
            if (data.success) {
                machines = data.machines;
                console.log('Machines array:', machines);
                renderMachineCards();
            } else {
                console.error('Failed to load machines:', data.error);
                showAlert('Error loading machines: ' + data.error, 'danger');
            }
        })
        .catch(error => {
            console.error('Error:', error);
            showAlert('Error loading machines: ' + error.message, 'danger');
        })
        .finally(() => {
            showLoading(container, false);
        });
}

// Render machine cards
function renderMachineCards() {
    console.log('renderMachineCards called with machines:', machines);
    const container = document.getElementById('machineCards');
    console.log('Container found:', container);
    
    if (machines.length === 0) {
        console.log('No machines found, showing empty state');
        container.innerHTML = `
            <div class="col-12">
                <div class="empty-state">
                    <i class="fas fa-server"></i>
                    <h4>No Machines Found</h4>
                    <p>Click "Add Machine" to start monitoring event logs from multiple systems.</p>
                    <button class="btn btn-primary btn-lg" onclick="showAddMachineModal()">
                        <i class="fas fa-plus me-2"></i>Add Your First Machine
                    </button>
                </div>
            </div>
        `;
        return;
    }

    console.log('Rendering', machines.length, 'machines');
    let html = '';
    
    machines.forEach(machine => {
        const cardClass = machine.is_remote ? 'machine-card remote' : 'machine-card';
        const machineIcon = machine.is_remote ? 'fa-network-wired' : 'fa-desktop';
        const machineTypeColor = machine.is_remote ? 'success' : 'primary';
        
        html += `
            <div class="col-md-4 mb-4">
                <div class="card ${cardClass} card-hover" onclick="showMachineStats('${machine.machine_name}', '${machine.display_name}')">
                    <div class="card-body">
                        <div class="d-flex justify-content-between align-items-start mb-3">
                            <div>
                                <i class="fas ${machineIcon} fa-2x text-${machineTypeColor} mb-2"></i>
                                <h5 class="card-title">${machine.display_name}</h5>
                            </div>
                            <span class="badge bg-${machineTypeColor} badge-machine-type">
                                ${machine.is_remote ? 'Remote' : 'Local'}
                            </span>
                        </div>
                        
                        <p class="text-muted small mb-2">
                            <i class="fas fa-tag me-1"></i>${machine.machine_type}
                        </p>
                        
                        ${machine.ip_address ? `
                            <p class="text-muted small mb-2">
                                <i class="fas fa-globe me-1"></i>${machine.ip_address}
                            </p>
                        ` : ''}
                        
                        ${machine.description ? `
                            <p class="text-muted small mb-3 text-truncate-custom" title="${machine.description}">
                                ${machine.description}
                            </p>
                        ` : ''}
                        
                        <div class="d-grid gap-2">
                            <button class="btn btn-primary btn-sm btn-animated" onclick="event.stopPropagation(); extractMachineEvents('${machine.machine_name}', '${machine.display_name}')">
                                <i class="fas fa-download me-2"></i>Extract Events
                            </button>
                            <button class="btn btn-outline-secondary btn-sm btn-animated" onclick="event.stopPropagation(); viewDashboard('${machine.machine_name}')">
                                <i class="fas fa-chart-bar me-2"></i>View Dashboard
                            </button>
                            <button class="btn btn-info btn-sm btn-animated" onclick="event.stopPropagation(); showMachineStats('${machine.machine_name}', '${machine.display_name}')">
                                <i class="fas fa-chart-pie me-2"></i>Quick Stats
                            </button>
                        </div>
                    </div>
                </div>
            </div>
        `;
    });

    container.innerHTML = html;
}

// Show add machine modal
function showAddMachineModal() {
    const modal = new bootstrap.Modal(document.getElementById('addMachineModal'));
    modal.show();
}

// Save new machine
function saveMachine() {
    const form = document.getElementById('addMachineForm');
    
    const machineData = {
        machine_name: document.getElementById('machineName').value,
        display_name: document.getElementById('displayName').value,
        ip_address: document.getElementById('ipAddress').value,
        machine_type: document.getElementById('machineType').value,
        description: document.getElementById('description').value,
        evtx_path: document.getElementById('evtxPath').value,
        is_remote: document.getElementById('isRemote').checked
    };

    // Validation
    if (!machineData.machine_name || !machineData.display_name) {
        showAlert('Please fill in all required fields', 'danger');
        return;
    }

    const saveButton = document.querySelector('#addMachineModal .btn-primary');
    const originalText = saveButton.innerHTML;
    saveButton.innerHTML = '<i class="fas fa-spinner fa-spin me-2"></i>Saving...';
    saveButton.disabled = true;

    fetch('/api/machines', {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json'
        },
        body: JSON.stringify(machineData)
    })
    .then(response => response.json())
    .then(data => {
        if (data.success) {
            const modal = bootstrap.Modal.getInstance(document.getElementById('addMachineModal'));
            modal.hide();
            form.reset();
            loadMachines();
            showAlert('Machine added successfully!', 'success');
        } else {
            showAlert('Error adding machine: ' + data.error, 'danger');
        }
    })
    .catch(error => {
        console.error('Error:', error);
        showAlert('Error adding machine: ' + error.message, 'danger');
    })
    .finally(() => {
        saveButton.innerHTML = originalText;
        saveButton.disabled = false;
    });
}

// Extract events for a machine
function extractMachineEvents(machineName, displayName) {
    const modal = new bootstrap.Modal(document.getElementById('loadingModal'));
    document.getElementById('loadingMessage').textContent = `Extracting events from ${displayName}...`;
    modal.show();

    fetch(`/api/machines/${machineName}/extract-events`, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json'
        }
    })
    .then(response => response.json())
    .then(data => {
        modal.hide();
        if (data.success) {
            showAlert(`Successfully extracted ${formatNumber(data.total_events)} events from ${displayName}!`, 'success');
        } else {
            showAlert(`Error extracting events: ${data.error}`, 'danger');
        }
    })
    .catch(error => {
        modal.hide();
        console.error('Error:', error);
        showAlert('Error extracting events: ' + error.message, 'danger');
    });
}

// View machine dashboard
function viewDashboard(machineName) {
    window.location.href = `/dashboard/${machineName}`;
}

// Refresh machines list
function refreshMachines() {
    loadMachines();
    showAlert('Machines refreshed!', 'info', 2000);
}

// Show machine statistics modal
function showMachineStats(machineName, displayName) {
    console.log('Showing stats for:', machineName, displayName);
    
    const modal = new bootstrap.Modal(document.getElementById('machineStatsModal'));
    const modalTitle = document.getElementById('statsModalTitle');
    const modalBody = document.getElementById('statsModalBody');
    const fullDashboardBtn = document.getElementById('viewFullDashboardBtn');
    
    modalTitle.textContent = `${displayName} - Event Log Statistics`;
    modalBody.innerHTML = `
        <div class="d-flex justify-content-center py-5">
            <div class="spinner-border text-primary" role="status">
                <span class="visually-hidden">Loading statistics...</span>
            </div>
        </div>
    `;
    
    fullDashboardBtn.onclick = () => {
        modal.hide();
        window.location.href = `/dashboard/${machineName}`;
    };
    
    modal.show();
    
    // Load statistics
    Promise.all([
        fetch(`/api/system-stats/${machineName}`).then(r => r.json()),
        fetch(`/api/get-events/${machineName}?limit=10`).then(r => r.json())
    ])
    .then(([statsData, eventsData]) => {
        if (statsData.success && eventsData.success) {
            displayStatsInModal(statsData.stats, eventsData.events, displayName);
        } else {
            throw new Error('Failed to load data');
        }
    })
    .catch(error => {
        console.error('Error loading stats:', error);
        modalBody.innerHTML = `
            <div class="alert alert-warning text-center">
                <i class="fas fa-exclamation-triangle fa-2x mb-3"></i>
                <h5>No Data Available</h5>
                <p>This machine has no event log data yet. Click "Extract Events" first to collect data.</p>
                <button class="btn btn-primary" onclick="bootstrap.Modal.getInstance(document.getElementById('machineStatsModal')).hide(); extractMachineEvents('${machineName}', '${displayName}')">
                    <i class="fas fa-download me-2"></i>Extract Events Now
                </button>
            </div>
        `;
    });
}

// Display statistics in modal
function displayStatsInModal(stats, recentEvents, displayName) {
    const modalBody = document.getElementById('statsModalBody');
    
    const totalEvents = stats.total_events || 0;
    const eventLevels = stats.event_levels || [];
    const topSources = stats.top_sources || [];
    const latestEvent = stats.latest_event;
    
    const criticalCount = eventLevels.find(e => e.level_name === 'Critical')?.count || 0;
    const errorCount = eventLevels.find(e => e.level_name === 'Error')?.count || 0;
    const warningCount = eventLevels.find(e => e.level_name === 'Warning')?.count || 0;
    const infoCount = eventLevels.find(e => e.level_name === 'Information')?.count || 0;
    
    let lastEventDate = 'N/A';
    if (latestEvent && latestEvent.length > 0) {
        lastEventDate = formatDate(latestEvent[0].time_created);
    }
    
    modalBody.innerHTML = `
        <!-- Statistics Cards -->
        <div class="row mb-4">
            <div class="col-md-3 mb-3">
                <div class="card bg-primary text-white">
                    <div class="card-body text-center">
                        <i class="fas fa-list fa-2x mb-2"></i>
                        <h3>${formatNumber(totalEvents)}</h3>
                        <p class="mb-0">Total Events</p>
                    </div>
                </div>
            </div>
            <div class="col-md-3 mb-3">
                <div class="card bg-danger text-white">
                    <div class="card-body text-center">
                        <i class="fas fa-exclamation-triangle fa-2x mb-2"></i>
                        <h3>${formatNumber(criticalCount)}</h3>
                        <p class="mb-0">Critical Events</p>
                    </div>
                </div>
            </div>
            <div class="col-md-3 mb-3">
                <div class="card bg-warning text-white">
                    <div class="card-body text-center">
                        <i class="fas fa-times-circle fa-2x mb-2"></i>
                        <h3>${formatNumber(errorCount)}</h3>
                        <p class="mb-0">Error Events</p>
                    </div>
                </div>
            </div>
            <div class="col-md-3 mb-3">
                <div class="card bg-info text-white">
                    <div class="card-body text-center">
                        <i class="fas fa-exclamation-circle fa-2x mb-2"></i>
                        <h3>${formatNumber(warningCount)}</h3>
                        <p class="mb-0">Warnings</p>
                    </div>
                </div>
            </div>
        </div>
        
        <!-- Event Levels Chart -->
        <div class="row mb-4">
            <div class="col-md-6">
                <div class="chart-container">
                    <h6><i class="fas fa-chart-pie me-2"></i>Event Levels Distribution</h6>
                    <div id="modalLevelChart" style="height: 250px;"></div>
                </div>
            </div>
            <div class="col-md-6">
                <div class="chart-container">
                    <h6><i class="fas fa-chart-bar me-2"></i>Top Event Sources</h6>
                    <div id="modalSourceChart" style="height: 250px;"></div>
                </div>
            </div>
        </div>
        
        <!-- Recent Events -->
        <div class="row">
            <div class="col-12">
                <div class="card">
                    <div class="card-header">
                        <h6 class="mb-0"><i class="fas fa-list me-2"></i>Recent Events</h6>
                    </div>
                    <div class="card-body p-0">
                        <div class="table-responsive" style="max-height: 300px; overflow-y: auto;">
                            <table class="table table-striped table-sm mb-0">
                                <thead class="table-dark sticky-top">
                                    <tr>
                                        <th>Level</th>
                                        <th>Time</th>
                                        <th>Source</th>
                                        <th>Event ID</th>
                                        <th>Message</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    ${recentEvents.map(event => `
                                        <tr>
                                            <td><span class="badge bg-${getLevelColor(event.level_name)}">${event.level_name}</span></td>
                                            <td class="text-nowrap">${formatDate(event.time_created)}</td>
                                            <td>${event.source_name || 'N/A'}</td>
                                            <td>${event.event_id || 'N/A'}</td>
                                            <td class="text-truncate" style="max-width: 250px;" title="${event.message || ''}">
                                                ${event.message || 'N/A'}
                                            </td>
                                        </tr>
                                    `).join('')}
                                </tbody>
                            </table>
                        </div>
                    </div>
                </div>
            </div>
        </div>
        
        <div class="row mt-3">
            <div class="col-12">
                <div class="alert alert-info">
                    <i class="fas fa-info-circle me-2"></i>
                    <strong>Last Event:</strong> ${lastEventDate}
                </div>
            </div>
        </div>
    `;
    
    // Create charts
    setTimeout(() => {
        // Event Levels Pie Chart
        if (eventLevels.length > 0) {
            const pieData = [{
                values: eventLevels.map(e => e.count),
                labels: eventLevels.map(e => e.level_name),
                type: 'pie',
                marker: {
                    colors: ['#dc3545', '#fd7e14', '#ffc107', '#198754', '#6c757d']
                }
            }];
            
            Plotly.newPlot('modalLevelChart', pieData, {
                margin: {t: 10, b: 10, l: 10, r: 10},
                height: 250,
                showlegend: true
            });
        }
        
        // Top Sources Bar Chart
        if (topSources.length > 0) {
            const barData = [{
                x: topSources.slice(0, 5).map(s => s.count),
                y: topSources.slice(0, 5).map(s => s.source_name),
                type: 'bar',
                orientation: 'h',
                marker: {color: '#007bff'}
            }];
            
            Plotly.newPlot('modalSourceChart', barData, {
                margin: {t: 10, b: 40, l: 120, r: 40},
                height: 250,
                xaxis: {title: 'Count'},
                yaxis: {title: 'Source'}
            });
        }
    }, 100);
}