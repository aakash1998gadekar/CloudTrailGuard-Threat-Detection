let allAlerts = [];

async function init() {
    await loadScenarios();
    await analyzeScenario();
}

async function loadScenarios() {
    const res = await fetch('/api/detect/scenarios');
    const scenarios = await res.json();
    const select = document.getElementById('scenario-select');
    const cards = document.getElementById('scenario-cards');

    scenarios.forEach(s => {
        const opt = document.createElement('option');
        opt.value = s.id;
        opt.textContent = s.name;
        select.appendChild(opt);

        const card = document.createElement('div');
        card.className = 'scenario-card';
        card.onclick = () => {
            select.value = s.id;
            analyzeScenario();
        };
        card.innerHTML = `<h4>${s.name}</h4><p>${s.description}</p><p style="margin-top:0.3rem;font-size:0.75rem;color:#4fc3f7;">${s.techniques.join(', ')}</p>`;
        cards.appendChild(card);
    });
}

async function analyzeScenario() {
    const scenarioId = document.getElementById('scenario-select').value;
    const url = scenarioId ? `/api/detect/analyze?scenario_id=${scenarioId}` : '/api/detect/analyze';

    const res = await fetch(url, { method: 'POST' });
    const data = await res.json();

    allAlerts = data.alerts || [];
    updateKPIs(data);
    renderAlerts(allAlerts);
    await loadTimeline();
    await loadMitre();
}

function updateKPIs(data) {
    document.getElementById('kpi-total').textContent = data.total_alerts;
    document.getElementById('kpi-critical').textContent = data.by_severity?.CRITICAL || 0;
    document.getElementById('kpi-high').textContent = data.by_severity?.HIGH || 0;
    document.getElementById('kpi-medium').textContent = data.by_severity?.MEDIUM || 0;

    const techniques = new Set(allAlerts.map(a => a.mitre_technique_id));
    document.getElementById('kpi-techniques').textContent = techniques.size;
}

async function loadTimeline() {
    const res = await fetch('/api/alerts/timeline');
    const data = await res.json();

    const times = data.timeline.map(t => t.timestamp);
    const severityMap = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };
    const values = data.timeline.map(t => severityMap[t.severity] || 1);
    const colors = data.timeline.map(t => {
        if (t.severity === 'CRITICAL') return '#ff1744';
        if (t.severity === 'HIGH') return '#ef5350';
        if (t.severity === 'MEDIUM') return '#ffa726';
        return '#4fc3f7';
    });
    const labels = data.timeline.map(t => `${t.rule_name}<br>${t.user} (${t.source_ip})`);

    const trace = {
        x: times, y: values, mode: 'markers',
        marker: { color: colors, size: 12 },
        text: labels, hoverinfo: 'text+x',
    };

    const layout = {
        paper_bgcolor: 'transparent', plot_bgcolor: 'transparent',
        font: { color: '#7a8a9e' },
        margin: { t: 10, b: 40, l: 40, r: 10 },
        height: 250,
        yaxis: { tickvals: [1, 2, 3, 4], ticktext: ['LOW', 'MED', 'HIGH', 'CRIT'], gridcolor: '#2a3545' },
        xaxis: { gridcolor: '#2a3545' },
    };

    Plotly.newPlot('chart-timeline', [trace], layout, { responsive: true, displayModeBar: false });
}

async function loadMitre() {
    const res = await fetch('/api/alerts/mitre-matrix');
    const data = await res.json();

    const techniques = data.techniques.sort((a, b) => b.count - a.count);
    const labels = techniques.map(t => `${t.technique_id}`);
    const values = techniques.map(t => t.count);
    const colors = techniques.map(t => {
        const tactic = t.tactic;
        if (tactic.includes('Evasion')) return '#ff1744';
        if (tactic.includes('Escalation')) return '#ef5350';
        if (tactic.includes('Exfiltration')) return '#ffa726';
        if (tactic.includes('Persistence')) return '#ab47bc';
        if (tactic.includes('Discovery')) return '#4fc3f7';
        return '#66bb6a';
    });

    const trace = {
        y: labels, x: values, type: 'bar', orientation: 'h',
        marker: { color: colors },
        text: techniques.map(t => t.technique),
        hoverinfo: 'text+x',
    };

    const layout = {
        paper_bgcolor: 'transparent', plot_bgcolor: 'transparent',
        font: { color: '#7a8a9e', size: 10 },
        margin: { t: 10, b: 30, l: 80, r: 10 },
        height: 250,
        xaxis: { gridcolor: '#2a3545' },
        yaxis: { gridcolor: '#2a3545' },
    };

    Plotly.newPlot('chart-mitre', [trace], layout, { responsive: true, displayModeBar: false });
}

function renderAlerts(alerts) {
    const tbody = document.getElementById('alerts-body');
    tbody.innerHTML = '';

    alerts.forEach(a => {
        const row = document.createElement('tr');
        row.onclick = () => showAlertDetail(a);
        const time = new Date(a.timestamp).toLocaleTimeString();
        row.innerHTML = `
            <td>${time}</td>
            <td><span class="badge badge-${a.severity.toLowerCase()}">${a.severity}</span></td>
            <td>${a.rule_name}</td>
            <td>${a.mitre_technique_id}</td>
            <td>${a.user_identity}</td>
            <td>${a.source_ip}</td>
            <td>${a.event_name}</td>
        `;
        tbody.appendChild(row);
    });
}

function showAlertDetail(alert) {
    document.getElementById('modal-title').textContent = alert.rule_name;
    document.getElementById('modal-body').innerHTML = `
        <p><strong>Description:</strong> ${alert.description}</p>
        <p><strong>Severity:</strong> <span class="badge badge-${alert.severity.toLowerCase()}">${alert.severity}</span></p>
        <p><strong>MITRE Tactic:</strong> ${alert.mitre_tactic}</p>
        <p><strong>MITRE Technique:</strong> ${alert.mitre_technique} (${alert.mitre_technique_id})</p>
        <p><strong>User:</strong> ${alert.user_identity}</p>
        <p><strong>Source IP:</strong> ${alert.source_ip}</p>
        <p><strong>Event:</strong> ${alert.event_name}</p>
        <p><strong>Region:</strong> ${alert.aws_region}</p>
        <p><strong>Evidence:</strong></p>
        <pre style="background:#131920;padding:0.5rem;border-radius:4px;font-size:0.8rem;overflow-x:auto;">${JSON.stringify(alert.evidence, null, 2)}</pre>
        <div class="recommendation-box">
            <strong>🛡️ Recommendation:</strong><br>${alert.recommendation}
        </div>
    `;
    document.getElementById('alert-modal').style.display = 'flex';
}

function closeModal() {
    document.getElementById('alert-modal').style.display = 'none';
}

document.addEventListener('DOMContentLoaded', init);
document.getElementById('alert-modal').addEventListener('click', (e) => {
    if (e.target === e.currentTarget) closeModal();
});
