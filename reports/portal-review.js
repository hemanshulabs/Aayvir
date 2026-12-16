
    const SCENARIOS = {
      ddos: {
        features: {
          "duration_seconds": 119.893441,
          "source_packets": 309629.0,
          "destination_packets": 0.0,
          "source_bytes": 9908128.0,
          "destination_bytes": 0.0,
          "packets_per_second": 2582.534936,
          "bytes_per_second": 82641.11796
        },
        crit: 90,
        ind: 3,
        bypass: false
      },
      syn: {
        features: {
          "duration_seconds": 0.674665,
          "source_packets": 10.0,
          "destination_packets": 8.0,
          "source_bytes": 564.0,
          "destination_bytes": 354.0,
          "packets_per_second": 25.197692,
          "bytes_per_second": 1360.675298
        },
        crit: 65,
        ind: 4,
        bypass: false
      },
      benign: {
        features: {
          "duration_seconds": 1.0,
          "source_packets": 2.0,
          "destination_packets": 2.0,
          "source_bytes": 120.0,
          "destination_bytes": 100.0,
          "packets_per_second": 4.0,
          "bytes_per_second": 220.0
        },
        crit: 35,
        ind: 0,
        bypass: false
      },
      bypass: {
        features: {
          "duration_seconds": 120.0,
          "source_packets": 310000.0,
          "destination_packets": 0.0,
          "source_bytes": 9920000.0,
          "destination_bytes": 0.0,
          "packets_per_second": 2583.0,
          "bytes_per_second": 82650.0
        },
        crit: 95,
        ind: 2,
        bypass: true
      }
    };

    let activeScenario = 'ddos';

    const TITLES = {
      policies: ["Policy Health", "See which attacks were contained, which reached the service and why."],
      overview: ["Security Operations & Threat Simulator", "Interactive testing environment for evaluating adaptive defense mechanisms"],
      adaptive: ["Adaptive Defense & Replay Validation", "Learning cases and recorded benign regression results"],
      sandbox: ["Virtual Lab Sandbox", "Boundary-enforced virtual firewall, decoy honeypots, and safety timeouts"],
      benchmarks: ["Model Benchmark & Governance", "Deterministic multi-algorithm comparison across 8 attack families"],
      acceptance: ["System Acceptance Verification", "10 industry specification compliance criteria with verified evidence"],
      incidents: ["Incident Records & Retention", "Persisted telemetry audit log with dry-run retention pruning"]
    };

    async function requestJson(path, options) {
      const response = await fetch(path, options);
      const data = await response.json();
      if (!response.ok) throw new Error(typeof data.detail === 'string' ? data.detail : `HTTP ${response.status}`);
      return data;
    }

    async function loadOverview() {
      const [models, incidents] = await Promise.allSettled([
        requestJson('/api/models/status'),
        requestJson('/api/incidents?limit=500'),
      ]);
      document.getElementById('runtime-models').textContent =
        models.status === 'fulfilled' && models.value.ready
          ? models.value.loaded_families.join(', ').toUpperCase() : 'Unavailable';
      document.getElementById('runtime-incidents').textContent =
        incidents.status === 'fulfilled' ? incidents.value.length : 'Unavailable';
    }

    async function loadBenchmarks() {
      const body = document.getElementById('model-benchmark-body');
      body.replaceChildren();
      try {
        const rows = await requestJson('/api/models/benchmark');
        for (const data of rows) {
          const row = body.insertRow();
          [
            data.family.replaceAll('_', ' '), data.dataset, data.external_dataset ?? 'Unavailable',
            data.test_f1.toFixed(4), data.external_f1?.toFixed(4) ?? 'Unavailable',
            data.gate_passed ? 'Passed' : 'Failed', data.loaded ? `Loaded (${data.version})` : 'Inactive',
          ].forEach(value => { row.insertCell().textContent = value; });
        }
        if (!rows.length) throw new Error('No benchmark results.');
      } catch (error) {
        const cell = body.insertRow().insertCell();
        cell.colSpan = 7;
        cell.textContent = error.message;
      }
    }

    let retentionPreview = null;

    let policyData;
    const policyEl = key => document.getElementById('policy-' + key);
    const stateColors = {Safe:'var(--success)', Critical:'var(--danger)', Unverified:'#8594A8'};
    function policyTable(key, headers, rows) {
      const table = document.createElement('table');
      const head = table.createTHead().insertRow();
      headers.forEach(title => {
        const th = document.createElement('th');
        th.textContent = title;
        head.append(th);
      });
      const body = table.createTBody();
      rows.forEach(values => {
        const row = body.insertRow();
        values.forEach(value => {
          const cell = row.insertCell();
          if (value instanceof Node) cell.append(value);
          else cell.textContent = value;
        });
      });
      policyEl(key).replaceChildren(table);
    }
    function inspectPolicy(e) {
      policyEl('detail-title').textContent = e.id + ' ? ' + e.policy + ' ? ' + e.state;
      policyEl('reason').textContent = e.reason + (e.http_status ? ' HTTP ' + e.http_status : '');
      policyTable('controls', ['Control', 'Status', 'Evidence'], e.controls.map(c => [c.control,c.status,c.detail]));
    }
    function policyButton(e, bar) {
      const b = document.createElement('button');
      b.title = [e.time,e.attack,e.state,e.reason].join(' ? ');
      b.setAttribute('aria-label',b.title);
      b.onclick = () => inspectPolicy(e);
      if (bar) b.style.cssText = 'height:32px;flex:1;max-width:42px;min-width:3px;border:0;border-radius:3px;cursor:pointer;background:' + stateColors[e.state];
      else {
        b.className = 'btn btn-secondary';
        b.textContent = e.state;
        b.style.color = stateColors[e.state];
      }
      return b;
    }
    function drawPolicies() {
      const pick = policyEl('picker').value;
      const rows = policyData.events.filter(e => !pick || pick === e.policy);
      const first = rows[0];
      policyEl('latest').textContent = first ? 'Latest test ? ' + first.state + ' ? ' + first.attack + ' ? ' + first.reason : 'No tests recorded. Safety unverified.';
      for (const key of ['counts','bars','timeline','detail-title','reason','controls']) policyEl(key).replaceChildren();
      for (const [name,color] of Object.entries(stateColors)) {
        const n = rows.filter(e => e.state === name).length;
        const tag = document.createElement('strong');
        tag.textContent = name + '  ' + n;
        tag.style.color = color;
        policyEl('counts').append(tag);
        const bar = document.createElement('div');
        bar.style.cssText = 'background:' + color + ';width:' + (100*n/(rows.length || 1)) + '%';
        policyEl('bars').append(bar);
      }
      rows.slice(0,30).reverse().forEach(e => policyEl('timeline').append(policyButton(e,true)));
      policyTable('events',['Safety','Detected','Expected','Severity','Policy','Outcome','Time'],rows.map(e =>
        [policyButton(e,false),e.attack,e.expected || '?',e.severity,e.policy,e.outcome,e.time.slice(0,19)]));
      if (first) inspectPolicy(first);
    }
    async function loadPolicies() {
      try {
        policyData = await requestJson('/api/policies/health');
        const select = policyEl('picker');
        const previous = select.value;
        select.replaceChildren(new Option('All policies',''));
        const catalogue = policyData.policies.map(p => {
          select.add(new Option(p.policy,p.policy));
          const c = p.counts;
          return [p.policy,p.status,c.Safe+c.Critical+c.Unverified || 'Untested', c.Safe,c.Critical,c.Unverified,p.families,p.severities,p.controls.join(', ')];
        });
        select.value = previous;
        policyTable('list',['Version','Status','Tests','Safe','Critical','Unverified','Families','Severity','Controls'],catalogue);
        drawPolicies();
      } catch (err) {
        policyEl('latest').textContent = 'Could not refresh evidence. Previous results may be stale.';
      }
    }

    function navigate(viewId) {
      document.querySelectorAll('.nav-link').forEach(l => l.classList.remove('active'));
      document.querySelectorAll('.view-pane').forEach(p => p.classList.remove('active'));

      event.currentTarget.classList.add('active');
      document.getElementById('view-' + viewId).classList.add('active');

      document.getElementById('page-title').innerText = TITLES[viewId][0];
      document.getElementById('page-desc').innerText = TITLES[viewId][1];

      if (viewId === 'overview') loadOverview();
      if (viewId === 'benchmarks') loadBenchmarks();
      if (viewId === 'adaptive') loadLearningCases();
      if (viewId === 'policies') loadPolicies();
      if (viewId === 'incidents') loadIncidentsTable();
    }

    function selectScenario(scen) {
      activeScenario = scen;
      document.querySelectorAll('.scenario-card').forEach(c => c.classList.remove('active'));
      document.getElementById('scen-' + scen).classList.add('active');
      const d = SCENARIOS[scen];
      document.getElementById('slider-crit').value = d.crit;
      document.getElementById('crit-display').innerText = 'Tier ' + d.crit + ' / 100';
      document.getElementById('slider-ind').value = d.ind;
      document.getElementById('ind-display').innerText = d.ind + ' Indicators';
    }

    async function executeSimulation() {
      const btn = document.getElementById('btn-run-sim');
      btn.disabled = true;
      btn.innerHTML = '<span class="spinner"></span> Analyzing telemetry...';

      const d = SCENARIOS[activeScenario];
      const crit = parseInt(document.getElementById('slider-crit').value, 10);
      const ind = parseInt(document.getElementById('slider-ind').value, 10);

      try {
        const input = { asset_criticality: crit, behavior_indicators: ind };
        const path = d.bypass ? '/api/scenarios/run' : '/api/analyze';
        const payload = d.bypass
          ? { ...input, family: 'ddos', base_features: d.features, variation_ratio: 0, force_simulated_bypass: true }
          : { ...input, features: d.features };
        const result = await requestJson(path, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload)
        });
        renderResultSuccess(d.bypass ? result.incident : result);
        loadOverview();
      } catch (e) {
        renderResultError(e.message);
      } finally {
        btn.disabled = false;
        btn.innerHTML = '<span>Analyze & Mitigate Traffic</span>';
      }
    }

    function renderResultSuccess(r) {
      const isBlocked = r.outcome === 'blocked';
      const confPct = (r.confidence * 100).toFixed(1);
      const outcome = {blocked: 'Simulated containment', bypassed: 'Simulated bypass', observed: 'Observed in simulation'}[r.outcome];

      const cont = document.getElementById('result-container');
      cont.innerHTML = `
        <div class="outcome-header">
          <div class="outcome-pill ${isBlocked ? 'outcome-blocked' : 'outcome-allowed'}">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><path d="${isBlocked ? 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z' : 'M20 6L9 17l-5-5'}"/></svg>
            <span>${outcome}</span>
          </div>
          <span class="badge badge-neutral">${r.incident_id || 'LOGGED'}</span>
        </div>

        <div class="metric-row">
          <span class="metric-label">Detected Threat Family</span>
          <span class="metric-value" style="color:var(--brand);text-transform:uppercase;">${r.family}</span>
        </div>

        <div class="metric-row">
          <span class="metric-label">Inference Confidence</span>
          <span class="metric-value">${confPct}%</span>
        </div>
        <div class="meter-bar">
          <div class="meter-fill" style="width:${confPct}%;background:${isBlocked ? 'var(--danger)' : 'var(--success)'};"></div>
        </div>

        <div class="metric-row" style="margin-top:0.75rem;">
          <span class="metric-label">Severity</span>
          <span class="metric-value">${r.severity}</span>
        </div>

        <div class="metric-row" style="margin-top:0.75rem;">
          <span class="metric-label">Enforced Policy</span>
          <span class="metric-value" style="color:var(--text-primary);">${r.policy_id}</span>
        </div>

        <div class="metric-row">
          <span class="metric-label">Automated Actions</span>
          <div style="display:flex;gap:0.35rem;flex-wrap:wrap;">
            ${r.actions.map(a => `<span class="badge badge-brand" style="font-size:0.7rem;">${a}</span>`).join('')}
          </div>
        </div>
      `;
    }

    function renderResultError(msg) {
      document.getElementById('result-container').innerHTML = `
        <div class="result-empty" style="color:var(--danger);">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/></svg>
          <div style="font-weight:700;font-size:0.95rem;margin-bottom:0.25rem;">Simulation Boundary Rejected</div>
          <div id="simulation-error-detail" style="font-size:0.8rem;color:var(--text-secondary);"></div>
        </div>
      `;
      document.getElementById('simulation-error-detail').textContent = msg;
    }

    // Adaptive Tab
    async function loadLearningCases() {
      try {
        const cases = await requestJson('/api/learning-cases');
        const tbody = document.getElementById('tbody-learning-cases');

        if (!cases || cases.length === 0) {
          tbody.innerHTML = '<tr><td colspan="8" style="text-align:center;color:var(--text-muted);padding:1.5rem;">No learning cases registered yet. Click "+ Generate Test Bypass" above.</td></tr>';
          return;
        }

        tbody.innerHTML = cases.map(c => {
          const cid = c.case.case_id;
          const status = c.candidate.status;
          const valStatus = (c.validation || {}).status || 'pending';
          const isPassed = valStatus === 'passed';

          return `
            <tr>
              <td><span style="font-family:'JetBrains Mono',monospace;font-weight:700;">${cid}</span></td>
              <td>${c.case.incident_id}</td>
              <td><span class="badge badge-brand">${c.case.family}</span></td>
              <td>${c.case.weakness}</td>
              <td><code>${c.candidate.proposed_policy_id}</code></td>
              <td><span class="badge ${status === 'active' ? 'badge-success' : 'badge-neutral'}">${status}</span></td>
              <td><span class="badge ${isPassed ? 'badge-success' : 'badge-neutral'}">${valStatus}</span></td>
              <td>
                <div style="display:flex;gap:0.4rem;">
                  <button class="btn btn-secondary" style="padding:0.3rem 0.65rem;font-size:0.75rem;" onclick="runValidation('${cid}')">
                    Automated Replay
                  </button>
                  ${isPassed && c.validation.comparison?.outage_reproduced && status === 'inactive_pending_validation' ? `
                    <button class="btn btn-success" style="padding:0.3rem 0.65rem;font-size:0.75rem;" onclick="activatePolicy('${cid}')">
                      Promote
                    </button>
                  ` : ''}
                </div>
              </td>
            </tr>
          `;
        }).join('');
      } catch (e) {
        console.error(e);
      }
    }

    async function triggerTestBypass() {
      try {
        await requestJson('/api/scenarios/run', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            family: "ddos",
            base_features: SCENARIOS.ddos.features,
            target: "127.0.0.1",
            duration_seconds: 5,
            force_simulated_bypass: true
          })
        });
        loadLearningCases();
      } catch (e) {
        alert("Bypass test failed: " + e.message);
      }
    }

    async function runValidation(cid) {
      try {
        const data = await requestJson(`/api/learning-cases/${cid}/validate-automated`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ max_false_positive_rate: 0.05 })
        });
        alert(`Validation Completed:
- Bypass Blocked: ${data.validation.bypass_retest_blocked}
- Benign Tested: ${data.validation.benign_cases_tested}
- False Positives: ${data.validation.benign_false_positives}
Status: ${data.validation.status.toUpperCase()}`);
        loadLearningCases();
      } catch (e) {
        alert("Validation error: " + e.message);
      }
    }

    async function activatePolicy(cid) {
      if (!window.confirm('Activate this validated policy in simulation?')) return;
      try {
        const d = await requestJson(`/api/learning-cases/${cid}/activate`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ operator: "dashboard_admin", confirmation: "ACTIVATE_SIMULATED_POLICY" })
        });
        alert(`Policy ${d.id} (version ${d.version}) activated successfully.`);
        loadLearningCases();
      } catch (e) {
        alert("Activation error: " + e.message);
      }
    }

    // Virtual Lab Sandbox
    async function callLabAction(action, target, dur=5) {
      const box = document.getElementById('lab-log-box');
      box.innerHTML += `<div>> Executing '${action}' on target '${target}' (${dur}s)...</div>`;
      try {
        const d = await requestJson('/api/lab/test-action', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ action: action, target: target, duration_seconds: dur, force_bypass: false })
        });
        const color = d.results[0].status === 'simulated_success' ? '#34d399' : '#f87171';
        box.innerHTML += `<div style="color:${color};">> Outcome: ${d.outcome.toUpperCase()} · ${d.results[0].detail}</div>`;
      } catch (e) {
        box.innerHTML += `<div style="color:#f87171;">> Error: ${e.message}</div>`;
      }
      box.scrollTop = box.scrollHeight;
    }

    async function rotateMtdAlias() {
      const box = document.getElementById('lab-log-box');
      box.innerHTML += `<div>> Requesting MTD alias rotation...</div>`;
      try {
        const data = await requestJson('/api/scenarios/run', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ family: 'ddos', base_features: SCENARIOS.ddos.features, variation_ratio: 0, asset_criticality: 100 })
        });
        const entry = document.createElement('div');
        const rotation = data.mtd_rotation;
        entry.textContent = rotation
          ? `Simulated alias rotated from ${rotation.old_alias} to ${rotation.new_alias}.`
          : 'This simulation did not trigger an alias rotation.';
        box.append(entry);
      } catch (e) {
        box.innerHTML += `<div style="color:#f87171;">> Error: ${e.message}</div>`;
      }
    }

    // Acceptance Criteria (T1-T10)
    const CRITERIA = [
      { id: "T1", title: "Known-Family Threat Detection", desc: "The loaded DDoS classifier evaluates a sample flow and records the result" },
      { id: "T2", title: "High-Severity Control Selection", desc: "Automated engine maps critical threat to containment policy with target isolation" },
      { id: "T3", title: "Unique Bounded Scenario Generation", desc: "Enforces target allow-list and bounds simulation to safe local subnet" },
      { id: "T4", title: "Successful Containment", desc: "Simulated control adapters record a containment outcome" },
      { id: "T5", title: "Controlled Evasive Bypass Capture", desc: "Forced bypass traffic logs an evasive event and registers a learning case" },
      { id: "T6", title: "Weakness Classification & Recommendation", desc: "Engine diagnoses policy mismatch and generates a candidate rule" },
      { id: "T7", title: "Automated Candidate Validation", desc: "Replays a sample flow and measures false positives on the benign suite" },
      { id: "T8", title: "Policy Activation, Retest & Rollback", desc: "Promotes verified candidate, confirms bypass containment, and restores baseline" },
      { id: "T9", title: "Moving Target Defense (MTD) Shuffling", desc: "Rotates a simulated public alias while keeping the internal identity private" },
      { id: "T10", title: "Multi-Format Export & Correlated Audit", desc: "Generates structured JSON and CSV audit trails with correlated request IDs" }
    ];

    function renderAcceptanceRows() {
      const cont = document.getElementById('test-list-container');
      cont.innerHTML = CRITERIA.map(c => `
        <div class="test-row" id="row-${c.id}">
          <div class="test-info">
            <span class="test-code">${c.id}</span>
            <div>
              <div class="test-name">${c.title}</div>
              <div class="test-desc">${c.desc}</div>
            </div>
          </div>
          <span id="badge-${c.id}" class="badge badge-neutral">Ready</span>
        </div>
      `).join('');
    }

    async function runAcceptanceTests() {
      const btn = document.getElementById('btn-run-all-acceptance');
      const spinner = document.getElementById('acceptance-spinner');
      const label = document.getElementById('acceptance-btn-label');
      btn.disabled = true;
      spinner.style.display = 'inline-block';
      label.innerText = 'Evaluating Audit Criteria...';

      CRITERIA.forEach(c => {
        const b = document.getElementById('badge-' + c.id);
        b.className = 'badge badge-brand';
        b.innerText = 'Testing...';
      });

      try {
        const report = await requestJson('/api/acceptance/run?full_report=true', { method: 'POST' });
        const data = report.evidence;

        CRITERIA.forEach(c => {
          const b = document.getElementById('badge-' + c.id);
          const r = data[c.id];
          if (r && r.status === 'PASSED') {
            b.className = 'badge badge-success';
            b.innerText = 'Verified · Passed';
          } else {
            b.className = 'badge badge-danger';
            b.innerText = 'Failed';
          }
        });
        const summary = `${report.passed}/${report.total_demonstrations} passed`;
        label.innerText = summary;
        document.getElementById('runtime-acceptance').textContent = summary;
      } catch (e) {
        document.getElementById('runtime-acceptance').textContent = 'Run failed';
        CRITERIA.forEach(c => {
          const badge = document.getElementById('badge-' + c.id);
          badge.className = 'badge badge-neutral';
          badge.textContent = 'Unavailable';
        });
        alert("Acceptance test failed: " + e.message);
        label.innerText = 'Run Full Acceptance Audit';
      } finally {
        btn.disabled = false;
        spinner.style.display = 'none';
      }
    }

    // Incidents
    async function loadIncidentsTable() {
      try {
        const items = await requestJson('/api/incidents?limit=50');
        const tbody = document.getElementById('tbody-incidents');
        if (!items || items.length === 0) {
          tbody.innerHTML = '<tr><td colspan="7" style="text-align:center;color:var(--text-muted);padding:1.5rem;">No incidents persisted.</td></tr>';
          return;
        }
        tbody.innerHTML = items.map(i => `
          <tr>
            <td><span style="font-family:'JetBrains Mono',monospace;font-weight:700;">${i.incident_id}</span></td>
            <td style="color:var(--text-muted);">${new Date(i.created_at).toLocaleTimeString()}</td>
            <td><span class="badge badge-brand">${i.family}</span></td>
            <td>${(i.confidence * 100).toFixed(1)}%</td>
            <td><span class="badge ${i.severity === 'critical' ? 'badge-danger' : 'badge-neutral'}">${i.severity}</span></td>
            <td><code>${i.policy_id}</code></td>
            <td>${i.outcome}</td>
          </tr>
        `).join('');
      } catch (e) {
        console.error(e);
      }
    }

    async function previewRetention() {
      const days = parseInt(document.getElementById('ret-days').value, 10);
      try {
        const d = await requestJson('/api/storage/retention/preview', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ older_than_days: days })
        });
        retentionPreview = { days, cutoff: d.cutoff };
        const box = document.getElementById('retention-info-box');
        box.style.display = 'block';
        box.innerHTML = `<strong>Dry-Run Preview:</strong> Cutoff: ${d.cutoff} · Prunable records: <strong>${d.total_prunable}</strong>`;
      } catch (e) {
        retentionPreview = null;
        alert("Preview failed: " + e.message);
      }
    }

    async function executeRetentionPrune() {
      const conf = document.getElementById('ret-confirm').value;
      if (conf !== 'CONFIRM_PRUNE_RECORDS') {
        alert("Authorization failed: Please type 'CONFIRM_PRUNE_RECORDS'");
        return;
      }
      const days = parseInt(document.getElementById('ret-days').value, 10);
      if (!retentionPreview || retentionPreview.days !== days) {
        alert('Preview this retention window before pruning.');
        return;
      }
      try {
        const d = await requestJson('/api/storage/retention/prune', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ confirmation: conf, operator: "web_admin", cutoff_date: retentionPreview.cutoff })
        });
        alert(`Successfully deleted ${d.total_deleted} stale records.`);
        retentionPreview = null;
        document.getElementById('retention-info-box').style.display = 'none';
        loadIncidentsTable();
        loadOverview();
      } catch (e) {
        alert("Prune error: " + e.message);
      }
    }

    // Safety Polling
    async function pollSafety() {
      try {
        const d = await requestJson('/api/safety/status');
        const pill = document.getElementById('global-status-pill');
        const text = document.getElementById('global-status-text');
        const btnStop = document.getElementById('btn-emergency-stop');
        const btnResume = document.getElementById('btn-resume-ops');

        document.getElementById('runtime-safety').textContent = d.engaged ? 'Halted' : 'Operational';
        if (d.engaged) {
          pill.className = 'badge badge-danger';
          text.innerText = 'Emergency Stop Active';
          btnStop.style.display = 'none';
          btnResume.style.display = 'inline-flex';
        } else {
          pill.className = 'badge badge-success';
          text.innerText = 'System Operational';
          btnStop.style.display = 'inline-flex';
          btnResume.style.display = 'none';
        }
      } catch (e) {
        document.getElementById('runtime-safety').textContent = 'Unavailable';
        document.getElementById('global-status-text').textContent = 'API unavailable';
      }
    }

    function openModal(id) { document.getElementById(id).style.display = 'grid'; }
    function closeModal(id) { document.getElementById(id).style.display = 'none'; }

    async function confirmEmergencyStop() {
      const reason = document.getElementById('stop-reason').value;
      const op = document.getElementById('stop-operator').value;
      try {
        await requestJson('/api/safety/emergency-stop', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ reason: reason, operator: op })
        });
        closeModal('modal-stop');
        pollSafety();
      } catch (e) { alert(e.message); }
    }

    async function confirmResume() {
      const reason = document.getElementById('resume-reason').value;
      const op = document.getElementById('resume-operator').value;
      try {
        await requestJson('/api/safety/resume', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ reason: reason, operator: op })
        });
        closeModal('modal-resume');
        pollSafety();
      } catch (e) { alert(e.message); }
    }

    window.onload = function() {
      selectScenario('ddos');
      pollSafety();
      loadOverview();
      renderAcceptanceRows();
      setInterval(pollSafety, 4000);
    };
  