"""Dribbble-inspired, clean, human-designed SaaS dashboard for AAYVIR."""

def get_portal_html() -> str:
    return """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>AAYVIR · AI Cyber Defense Platform</title>
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600&display=swap" rel="stylesheet">
  <style>
    :root {
      --bg-page: #f8fafc;
      --bg-surface: #ffffff;
      --bg-subtle: #f1f5f9;
      --border-subtle: #e2e8f0;
      --border-strong: #cbd5e1;
      --text-primary: #0f172a;
      --text-secondary: #475569;
      --text-muted: #94a3b8;
      --brand: #2563eb;
      --brand-hover: #1d4ed8;
      --brand-subtle: #eff6ff;
      --success: #059669;
      --success-subtle: #ecfdf5;
      --danger: #dc2626;
      --danger-subtle: #fef2f2;
      --warning: #d97706;
      --warning-subtle: #fffbeb;
      --shadow-sm: 0 1px 2px 0 rgb(0 0 0 / 0.05);
      --shadow-md: 0 4px 6px -1px rgb(0 0 0 / 0.07), 0 2px 4px -2px rgb(0 0 0 / 0.05);
      --shadow-lg: 0 10px 15px -3px rgb(0 0 0 / 0.08), 0 4px 6px -4px rgb(0 0 0 / 0.04);
      --radius-sm: 6px;
      --radius-md: 10px;
      --radius-lg: 14px;
    }

    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      background-color: var(--bg-page);
      color: var(--text-primary);
      font-family: 'Plus Jakarta Sans', system-ui, -apple-system, sans-serif;
      min-height: 100vh;
      display: flex;
      overflow-x: hidden;
      -webkit-font-smoothing: antialiased;
    }

    /* Layout Structure */
    .app-sidebar {
      width: 260px;
      background: var(--bg-surface);
      border-right: 1px solid var(--border-subtle);
      display: flex;
      flex-direction: column;
      position: fixed;
      top: 0;
      bottom: 0;
      left: 0;
      z-index: 30;
    }

    .app-main {
      margin-left: 260px;
      flex: 1;
      display: flex;
      flex-direction: column;
      min-height: 100vh;
    }

    /* Sidebar Content */
    .sidebar-header {
      padding: 1.5rem 1.25rem 1.25rem;
      display: flex;
      align-items: center;
      gap: 0.75rem;
      border-bottom: 1px solid var(--border-subtle);
    }
    .logo-badge {
      width: 36px;
      height: 36px;
      background: linear-gradient(135deg, #1e3a8a, #2563eb);
      border-radius: var(--radius-md);
      display: grid;
      place-items: center;
      color: #fff;
    }
    .logo-text {
      font-size: 1.15rem;
      font-weight: 800;
      letter-spacing: -0.02em;
      color: var(--text-primary);
      line-height: 1.1;
    }
    .logo-sub {
      font-size: 0.72rem;
      color: var(--text-muted);
      font-weight: 600;
      letter-spacing: 0.03em;
      text-transform: uppercase;
    }

    .sidebar-nav {
      padding: 1.25rem 0.75rem;
      flex: 1;
      display: flex;
      flex-direction: column;
      gap: 0.35rem;
      overflow-y: auto;
    }
    .nav-label {
      font-size: 0.7rem;
      font-weight: 700;
      color: var(--text-muted);
      text-transform: uppercase;
      letter-spacing: 0.05em;
      padding: 0.5rem 0.65rem 0.25rem;
    }
    .nav-link {
      display: flex;
      align-items: center;
      gap: 0.75rem;
      padding: 0.65rem 0.85rem;
      border-radius: var(--radius-md);
      color: var(--text-secondary);
      font-size: 0.88rem;
      font-weight: 600;
      text-decoration: none;
      cursor: pointer;
      transition: all 0.15s ease;
      border: 1px solid transparent;
    }
    .nav-link:hover {
      background: var(--bg-subtle);
      color: var(--text-primary);
    }
    .nav-link.active {
      background: var(--brand-subtle);
      color: var(--brand);
      border-color: rgba(37, 99, 235, 0.15);
    }
    .nav-icon {
      width: 18px;
      height: 18px;
      display: inline-flex;
      align-items: center;
      justify-content: center;
    }

    .sidebar-footer {
      padding: 1.25rem;
      border-top: 1px solid var(--border-subtle);
      background: #fafafa;
    }
    .env-badge {
      display: flex;
      align-items: center;
      justify-content: space-between;
      font-size: 0.78rem;
      color: var(--text-secondary);
      font-weight: 600;
    }
    .status-dot {
      width: 8px;
      height: 8px;
      border-radius: 50%;
      background: var(--success);
      display: inline-block;
      box-shadow: 0 0 0 3px rgba(5, 150, 105, 0.2);
    }

    /* Top Bar */
    .topbar {
      height: 70px;
      background: var(--bg-surface);
      border-bottom: 1px solid var(--border-subtle);
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 0 2rem;
      position: sticky;
      top: 0;
      z-index: 20;
    }
    .topbar-left {
      display: flex;
      align-items: center;
      gap: 0.75rem;
    }
    .page-title {
      font-size: 1.15rem;
      font-weight: 700;
      color: var(--text-primary);
    }
    .page-desc {
      font-size: 0.82rem;
      color: var(--text-muted);
    }

    .topbar-actions {
      display: flex;
      align-items: center;
      gap: 0.85rem;
    }

    /* Button System */
    .btn {
      font-family: inherit;
      font-size: 0.85rem;
      font-weight: 600;
      padding: 0.55rem 1rem;
      border-radius: var(--radius-md);
      border: 1px solid transparent;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 0.5rem;
      transition: all 0.15s ease;
      text-decoration: none;
    }
    .btn:hover { transform: translateY(-1px); }
    .btn:active { transform: translateY(0); }
    .btn:disabled { opacity: 0.5; cursor: not-allowed; transform: none; }

    .btn-primary {
      background: var(--brand);
      color: #ffffff;
      box-shadow: 0 1px 2px rgba(37, 99, 235, 0.2);
    }
    .btn-primary:hover:not(:disabled) {
      background: var(--brand-hover);
      box-shadow: var(--shadow-sm);
    }
    .btn-secondary {
      background: var(--bg-surface);
      border-color: var(--border-strong);
      color: var(--text-secondary);
      box-shadow: var(--shadow-sm);
    }
    .btn-secondary:hover:not(:disabled) {
      background: var(--bg-subtle);
      color: var(--text-primary);
      border-color: #94a3b8;
    }
    .btn-danger {
      background: var(--danger-subtle);
      border-color: rgba(220, 38, 38, 0.2);
      color: var(--danger);
    }
    .btn-danger:hover:not(:disabled) {
      background: var(--danger);
      color: #ffffff;
    }
    .btn-success {
      background: var(--success-subtle);
      border-color: rgba(5, 150, 105, 0.2);
      color: var(--success);
    }
    .btn-success:hover:not(:disabled) {
      background: var(--success);
      color: #ffffff;
    }

    /* Badge Pills */
    .badge {
      font-size: 0.75rem;
      font-weight: 700;
      padding: 0.28rem 0.65rem;
      border-radius: 9999px;
      display: inline-flex;
      align-items: center;
      gap: 0.35rem;
      text-transform: uppercase;
      letter-spacing: 0.03em;
    }
    .badge-success { background: var(--success-subtle); color: var(--success); }
    .badge-danger { background: var(--danger-subtle); color: var(--danger); }
    .badge-warning { background: var(--warning-subtle); color: var(--warning); }
    .badge-brand { background: var(--brand-subtle); color: var(--brand); }
    .badge-neutral { background: var(--bg-subtle); color: var(--text-secondary); }

    /* Main Container Content */
    .content-area {
      padding: 2rem;
      max-width: 1320px;
      width: 100%;
      margin: 0 auto;
      flex: 1;
    }

    .view-pane {
      display: none;
      animation: fadeIn 0.18s ease-out;
    }
    .view-pane.active {
      display: block;
    }
    @keyframes fadeIn {
      from { opacity: 0; transform: translateY(3px); }
      to { opacity: 1; transform: translateY(0); }
    }

    /* Card System */
    .card {
      background: var(--bg-surface);
      border: 1px solid var(--border-subtle);
      border-radius: var(--radius-lg);
      padding: 1.5rem;
      box-shadow: var(--shadow-sm);
      margin-bottom: 1.5rem;
    }
    .card-header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      margin-bottom: 1.25rem;
    }
    .card-title {
      font-size: 1rem;
      font-weight: 700;
      color: var(--text-primary);
    }
    .card-subtitle {
      font-size: 0.82rem;
      color: var(--text-muted);
      margin-top: 0.15rem;
    }

    /* KPI Grid */
    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(4, 1fr);
      gap: 1.25rem;
      margin-bottom: 1.75rem;
    }
    @media (max-width: 1024px) {
      .kpi-grid { grid-template-columns: repeat(2, 1fr); }
    }
    .kpi-card {
      background: var(--bg-surface);
      border: 1px solid var(--border-subtle);
      border-radius: var(--radius-lg);
      padding: 1.25rem;
      box-shadow: var(--shadow-sm);
      display: flex;
      flex-direction: column;
      gap: 0.5rem;
    }
    .kpi-label {
      font-size: 0.78rem;
      font-weight: 600;
      color: var(--text-muted);
      text-transform: uppercase;
      letter-spacing: 0.04em;
    }
    .kpi-value {
      font-size: 1.6rem;
      font-weight: 800;
      color: var(--text-primary);
      letter-spacing: -0.02em;
    }
    .kpi-meta {
      font-size: 0.78rem;
      color: var(--text-secondary);
      display: flex;
      align-items: center;
      gap: 0.35rem;
    }

    /* Two Columns */
    .grid-2col {
      display: grid;
      grid-template-columns: 1.15fr 0.85fr;
      gap: 1.5rem;
    }
    @media (max-width: 960px) {
      .grid-2col { grid-template-columns: 1fr; }
    }

    /* Interactive Scenarios Selector */
    .scenario-picker {
      display: grid;
      grid-template-columns: repeat(2, 1fr);
      gap: 0.75rem;
      margin-bottom: 1.25rem;
    }
    .scenario-card {
      border: 1.5px solid var(--border-subtle);
      border-radius: var(--radius-md);
      padding: 1rem;
      cursor: pointer;
      background: var(--bg-surface);
      transition: all 0.15s ease;
      text-align: left;
    }
    .scenario-card:hover {
      border-color: var(--brand);
      background: var(--bg-subtle);
    }
    .scenario-card.active {
      border-color: var(--brand);
      background: var(--brand-subtle);
    }
    .scenario-card-title {
      font-size: 0.9rem;
      font-weight: 700;
      color: var(--text-primary);
      margin-bottom: 0.25rem;
    }
    .scenario-card-desc {
      font-size: 0.76rem;
      color: var(--text-secondary);
      line-height: 1.35;
    }

    .form-group {
      margin-bottom: 1.25rem;
    }
    .form-label {
      display: flex;
      justify-content: space-between;
      font-size: 0.82rem;
      font-weight: 600;
      color: var(--text-secondary);
      margin-bottom: 0.4rem;
    }
    .range-slider {
      width: 100%;
      accent-color: var(--brand);
      cursor: pointer;
    }

    /* Analysis Result Display */
    .result-panel {
      background: var(--bg-subtle);
      border: 1px solid var(--border-subtle);
      border-radius: var(--radius-lg);
      padding: 1.5rem;
      min-height: 380px;
      display: flex;
      flex-direction: column;
      justify-content: center;
    }
    .result-empty {
      text-align: center;
      color: var(--text-muted);
      padding: 2rem 1rem;
    }
    .result-empty svg {
      width: 48px;
      height: 48px;
      color: var(--border-strong);
      margin-bottom: 0.75rem;
    }

    .outcome-header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      margin-bottom: 1.25rem;
      padding-bottom: 1rem;
      border-bottom: 1px solid var(--border-subtle);
    }
    .outcome-pill {
      font-size: 0.95rem;
      font-weight: 800;
      padding: 0.45rem 1rem;
      border-radius: var(--radius-md);
      display: inline-flex;
      align-items: center;
      gap: 0.5rem;
      letter-spacing: -0.01em;
    }
    .outcome-blocked {
      background: var(--danger-subtle);
      color: var(--danger);
      border: 1px solid rgba(220, 38, 38, 0.2);
    }
    .outcome-allowed {
      background: var(--success-subtle);
      color: var(--success);
      border: 1px solid rgba(5, 150, 105, 0.2);
    }

    .metric-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 0.65rem 0;
      border-bottom: 1px solid rgba(226, 232, 240, 0.6);
      font-size: 0.88rem;
    }
    .metric-row:last-child { border-bottom: none; }
    .metric-label { color: var(--text-secondary); font-weight: 500; }
    .metric-value { font-weight: 700; color: var(--text-primary); font-family: 'JetBrains Mono', monospace; }

    .meter-bar {
      width: 100%;
      height: 6px;
      background: #e2e8f0;
      border-radius: 9999px;
      overflow: hidden;
      margin-top: 0.35rem;
    }
    .meter-fill {
      height: 100%;
      border-radius: 9999px;
      transition: width 0.4s ease;
    }

    /* Clean Data Table */
    .data-table-wrapper {
      border: 1px solid var(--border-subtle);
      border-radius: var(--radius-md);
      overflow-x: auto;
      background: var(--bg-surface);
    }
    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 0.85rem;
      text-align: left;
    }
    th {
      background: #f8fafc;
      color: var(--text-secondary);
      font-weight: 600;
      padding: 0.75rem 1rem;
      border-bottom: 1px solid var(--border-subtle);
      font-size: 0.76rem;
      text-transform: uppercase;
      letter-spacing: 0.04em;
    }
    td {
      padding: 0.85rem 1rem;
      border-bottom: 1px solid var(--border-subtle);
      color: var(--text-primary);
    }
    tr:last-child td { border-bottom: none; }
    tr:hover td { background: #fafafa; }

    /* Acceptance Checklist Cards */
    .test-list {
      display: flex;
      flex-direction: column;
      gap: 0.75rem;
    }
    .test-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 1rem 1.25rem;
      border: 1px solid var(--border-subtle);
      border-radius: var(--radius-md);
      background: var(--bg-surface);
      transition: border-color 0.15s ease;
    }
    .test-row:hover { border-color: var(--border-strong); }
    .test-info {
      display: flex;
      align-items: center;
      gap: 1rem;
    }
    .test-code {
      font-family: 'JetBrains Mono', monospace;
      font-weight: 700;
      font-size: 0.8rem;
      color: var(--brand);
      background: var(--brand-subtle);
      padding: 0.35rem 0.6rem;
      border-radius: var(--radius-sm);
      min-width: 48px;
      text-align: center;
    }
    .test-name {
      font-weight: 700;
      font-size: 0.9rem;
      color: var(--text-primary);
    }
    .test-desc {
      font-size: 0.78rem;
      color: var(--text-muted);
      margin-top: 0.15rem;
    }

    /* Modal Sheet */
    .modal-overlay {
      position: fixed;
      inset: 0;
      background: rgba(15, 23, 42, 0.5);
      backdrop-filter: blur(2px);
      display: none;
      place-items: center;
      z-index: 50;
    }
    .modal-content {
      background: var(--bg-surface);
      border-radius: var(--radius-lg);
      width: 90%;
      max-width: 480px;
      padding: 1.75rem;
      box-shadow: var(--shadow-lg);
    }

    .spinner {
      width: 14px;
      height: 14px;
      border: 2px solid rgba(255, 255, 255, 0.4);
      border-radius: 50%;
      border-top-color: #fff;
      animation: spin 0.7s linear infinite;
      display: inline-block;
    }
    @keyframes spin { to { transform: rotate(360deg); } }
  </style>
</head>
<body>

  <!-- Left Sidebar Navigation -->
  <aside class="app-sidebar">
    <div class="sidebar-header">
      <div class="logo-badge">
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
          <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
        </svg>
      </div>
      <div>
        <div class="logo-text">AAYVIR</div>
        <div class="logo-sub">Adaptive Defense Lab</div>
      </div>
    </div>

    <nav class="sidebar-nav">
      <div class="nav-label">Navigation</div>
      <a class="nav-link active" onclick="navigate('overview')">
        <span class="nav-icon">
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="14" y="14" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/></svg>
        </span>
        <span>Overview & Simulator</span>
      </a>
      <a class="nav-link" onclick="navigate('adaptive')">
        <span class="nav-icon">
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21.5 2v6h-6M21.34 15.57a10 10 0 1 1-.57-8.38l5.67-5.67"/></svg>
        </span>
        <span>Adaptive Defense</span>
      </a>
      <a class="nav-link" onclick="navigate('sandbox')">
        <span class="nav-icon">
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="2" width="20" height="8" rx="2" ry="2"/><rect x="2" y="14" width="20" height="8" rx="2" ry="2"/><line x1="6" y1="6" x2="6.01" y2="6"/><line x1="6" y1="18" x2="6.01" y2="18"/></svg>
        </span>
        <span>Virtual Lab Sandbox</span>
      </a>
      <a class="nav-link" onclick="navigate('benchmarks')">
        <span class="nav-icon">
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="20" x2="18" y2="10"/><line x1="12" y1="20" x2="12" y2="4"/><line x1="6" y1="20" x2="6" y2="14"/></svg>
        </span>
        <span>Model Governance</span>
      </a>
      <a class="nav-link" onclick="navigate('acceptance')">
        <span class="nav-icon">
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>
        </span>
        <span>Acceptance Audit (T1–T10)</span>
      </a>
      <a class="nav-link" onclick="navigate('incidents')">
        <span class="nav-icon">
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/><polyline points="10 9 9 9 8 9"/></svg>
        </span>
        <span>Incident Records</span>
      </a>
    </nav>

    <div class="sidebar-footer">
      <div class="env-badge">
        <span style="display:flex;align-items:center;gap:0.45rem;">
          <span class="status-dot"></span>
          <span>Simulation Active</span>
        </span>
        <span class="badge badge-neutral" style="font-size:0.68rem;">127.0.0.1</span>
      </div>
    </div>
  </aside>

  <!-- App Main Content Area -->
  <div class="app-main">
    <!-- Topbar -->
    <header class="topbar">
      <div class="topbar-left">
        <div>
          <div class="page-title" id="page-title">Security Operations & Threat Simulator</div>
          <div class="page-desc" id="page-desc">Interactive testing environment for evaluating adaptive defense mechanisms</div>
        </div>
      </div>

      <div class="topbar-actions">
        <span id="global-status-pill" class="badge badge-success">
          <span style="width:6px;height:6px;border-radius:50%;background:currentColor;"></span>
          <span id="global-status-text">System Operational</span>
        </span>
        <button id="btn-emergency-stop" class="btn btn-danger" onclick="openModal('modal-stop')">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><circle cx="12" cy="12" r="10"/><rect x="9" y="9" width="6" height="6"/></svg>
          <span>Emergency Stop</span>
        </button>
        <button id="btn-resume-ops" class="btn btn-success" style="display:none;" onclick="openModal('modal-resume')">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><polygon points="5 3 19 12 5 21 5 3"/></svg>
          <span>Resume Operations</span>
        </button>
      </div>
    </header>

    <!-- Main Content Body -->
    <main class="content-area">

      <!-- VIEW 1: OVERVIEW & SIMULATOR -->
      <section id="view-overview" class="view-pane active">
        <!-- 4 KPI Cards -->
        <div class="kpi-grid">
          <div class="kpi-card">
            <div class="kpi-label">Defense Engine State</div>
            <div class="kpi-value" style="color:var(--success);" id="runtime-safety">Checking...</div>
            <div class="kpi-meta">Isolated loopback virtual lab</div>
          </div>
          <div class="kpi-card">
            <div class="kpi-label">Active Threat Classifier</div>
            <div class="kpi-value" style="color:var(--brand);" id="runtime-models">Checking...</div>
            <div class="kpi-meta">Loaded development models</div>
          </div>
          <div class="kpi-card">
            <div class="kpi-label">Recent saved incidents</div>
            <div class="kpi-value" id="runtime-incidents">Checking...</div>
            <div class="kpi-meta">Up to 500 records</div>
          </div>
          <div class="kpi-card">
            <div class="kpi-label">Acceptance Criteria</div>
            <div class="kpi-value" id="runtime-acceptance">Pending</div>
            <div class="kpi-meta">Current session simulation checks</div>
          </div>
        </div>

        <div class="grid-2col">
          <!-- Simulation Controls -->
          <div class="card">
            <div class="card-header">
              <div>
                <div class="card-title">Run Test Traffic Simulation</div>
                <div class="card-subtitle">Choose a canonical traffic scenario and observe automated AI mitigation</div>
              </div>
            </div>

            <div class="scenario-picker">
              <div class="scenario-card active" id="scen-ddos" onclick="selectScenario('ddos')">
                <div class="scenario-card-title">High-Rate DDoS Attack</div>
                <div class="scenario-card-desc">309K pkts, 2,582 pps, syn-flood volume</div>
              </div>
              <div class="scenario-card" id="scen-syn" onclick="selectScenario('syn')">
                <div class="scenario-card-title">Reconnaissance Probe</div>
                <div class="scenario-card-desc">Rapid port scanning pattern</div>
              </div>
              <div class="scenario-card" id="scen-benign" onclick="selectScenario('benign')">
                <div class="scenario-card-title">Normal Web Traffic</div>
                <div class="scenario-card-desc">Low-rate standard HTTP session (24 pkts)</div>
              </div>
              <div class="scenario-card" id="scen-bypass" onclick="selectScenario('bypass')">
                <div class="scenario-card-title">Evasive Defense Bypass</div>
                <div class="scenario-card-desc">Triggers adaptive candidate generation</div>
              </div>
            </div>

            <div class="form-group">
              <div class="form-label">
                <span>Asset Criticality Level</span>
                <span id="crit-display" style="font-weight:700;color:var(--brand);">Tier 80 / 100</span>
              </div>
              <input type="range" class="range-slider" id="slider-crit" min="0" max="100" value="80" oninput="document.getElementById('crit-display').innerText='Tier '+this.value+' / 100'">
            </div>

            <div class="form-group">
              <div class="form-label">
                <span>Behavioral Indicators</span>
                <span id="ind-display" style="font-weight:700;color:var(--brand);">2 Indicators</span>
              </div>
              <input type="range" class="range-slider" id="slider-ind" min="0" max="20" value="2" oninput="document.getElementById('ind-display').innerText=this.value+' Indicators'">
            </div>

            <button id="btn-run-sim" class="btn btn-primary" style="width:100%;padding:0.75rem;" onclick="executeSimulation()">
              <span>Analyze & Mitigate Traffic</span>
            </button>
          </div>

          <!-- Real-Time Analysis Result Panel -->
          <div class="card">
            <div class="card-header">
              <div>
                <div class="card-title">Detection & Mitigation Result</div>
                <div class="card-subtitle">Real-time inference and applied defense policy</div>
              </div>
            </div>

            <div id="result-container" class="result-panel">
              <div class="result-empty">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>
                <div style="font-weight:600;font-size:0.9rem;color:var(--text-secondary);margin-bottom:0.25rem;">No Active Evaluation</div>
                <div style="font-size:0.8rem;">Select a scenario on the left and click <strong>Analyze & Mitigate</strong> to inspect results.</div>
              </div>
            </div>
          </div>
        </div>
      </section>

      <!-- VIEW 2: ADAPTIVE DEFENSE -->
      <section id="view-adaptive" class="view-pane">
        <div class="card">
          <div class="card-header">
            <div>
              <div class="card-title">Adaptive Feedback Loop & Zero False-Positive Validation</div>
              <div class="card-subtitle">Evasive flows trigger candidate policy generation, automated replay, and regression checks</div>
            </div>
            <button class="btn btn-secondary" onclick="triggerTestBypass()">
              <span>+ Generate Test Bypass</span>
            </button>
          </div>

          <div class="data-table-wrapper">
            <table>
              <thead>
                <tr>
                  <th>Case Ref</th>
                  <th>Incident</th>
                  <th>Family</th>
                  <th>Weakness</th>
                  <th>Proposed Policy</th>
                  <th>Status</th>
                  <th>Validation</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody id="tbody-learning-cases">
                <tr><td colspan="8" style="text-align:center;color:var(--text-muted);padding:1.5rem;">Loading learning cases...</td></tr>
              </tbody>
            </table>
          </div>
        </div>
      </section>

      <!-- VIEW 3: VIRTUAL LAB SANDBOX -->
      <section id="view-sandbox" class="view-pane">
        <div class="card">
          <div class="card-header">
            <div>
              <div class="card-title">Host-Only Virtual Defense Components</div>
              <div class="card-subtitle">Simulation checks exercise the configured allow-list and timeout.</div>
            </div>
          </div>

          <div style="display:grid;grid-template-columns:repeat(3, 1fr);gap:1.25rem;">
            <div style="background:#f8fafc;border:1px solid var(--border-subtle);border-radius:var(--radius-md);padding:1.25rem;">
              <div style="font-weight:700;font-size:0.95rem;margin-bottom:0.35rem;">Virtual Firewall</div>
              <div style="font-size:0.8rem;color:var(--text-muted);margin-bottom:1rem;">Inspects and isolates hostile traffic on allow-listed targets.</div>
              <button class="btn btn-secondary" style="width:100%;margin-bottom:0.5rem;" onclick="callLabAction('block_traffic', '127.0.0.1')">Simulate Loopback Block</button>
              <button class="btn btn-secondary" style="width:100%;" onclick="callLabAction('rate_limit', '127.0.0.1')">Apply Loopback Rate Limit</button>
            </div>

            <div style="background:#f8fafc;border:1px solid var(--border-subtle);border-radius:var(--radius-md);padding:1.25rem;">
              <div style="font-weight:700;font-size:0.95rem;margin-bottom:0.35rem;">Virtual Decoys (MTD)</div>
              <div style="font-size:0.8rem;color:var(--text-muted);margin-bottom:1rem;">Reroutes malicious traffic to isolated honeypot subnets.</div>
              <button class="btn btn-secondary" style="width:100%;margin-bottom:0.5rem;" onclick="callLabAction('redirect_to_decoy', '127.0.0.1')">Redirect to Decoy Zone</button>
              <button class="btn btn-secondary" style="width:100%;" onclick="rotateMtdAlias()">Rotate MTD External Alias</button>
            </div>

            <div style="background:#f8fafc;border:1px solid var(--border-subtle);border-radius:var(--radius-md);padding:1.25rem;">
              <div style="font-weight:700;font-size:0.95rem;margin-bottom:0.35rem;">Safety Boundaries</div>
              <div style="font-size:0.8rem;color:var(--text-muted);margin-bottom:1rem;">Verifies fail-closed rejection for invalid parameters.</div>
              <button class="btn btn-danger" style="width:100%;margin-bottom:0.5rem;" onclick="callLabAction('block_traffic', '192.0.2.1')">Test Disallowed External IP</button>
              <button class="btn btn-danger" style="width:100%;" onclick="callLabAction('rate_limit', '127.0.0.1', 45)">Test Exceeded Duration (>30s)</button>
            </div>
          </div>

          <div id="lab-log-box" style="margin-top:1.5rem;background:#0f172a;border-radius:var(--radius-md);padding:1rem;color:#38bdf8;font-family:'JetBrains Mono',monospace;font-size:0.8rem;min-height:100px;">
            <div>> Virtual Lab Sandbox initialized. Ready for operations.</div>
          </div>
        </div>
      </section>

      <!-- VIEW 4: MODEL GOVERNANCE -->
      <section id="view-benchmarks" class="view-pane">
        <div class="card">
          <div class="card-header">
            <div>
              <div class="card-title">Multi-Algorithm Benchmark & Safety Gating Matrix</div>
              <div class="card-subtitle">Candidate baseline suite: Logistic Regression, Decision Trees, and Random Forest evaluated across 8 families</div>
            </div>
          </div>

          <div class="data-table-wrapper">
            <table>
              <thead>
                <tr>
                  <th>Attack Family</th>
                  <th>Training Source</th>
                  <th>External Evaluation</th>
                  <th>Internal Test F1</th>
                  <th>External F1</th>
                  <th>Gate Status</th>
                  <th>Deployment Status</th>
                </tr>
              </thead>
              <tbody id="model-benchmark-body"></tbody>
            </table>
          </div>
        </div>
      </section>

      <!-- VIEW 5: ACCEPTANCE AUDIT (T1-T10) -->
      <section id="view-acceptance" class="view-pane">
        <div class="card">
          <div class="card-header">
            <div>
              <div class="card-title">System Specification Acceptance Audit (T1–T10)</div>
              <div class="card-subtitle">Executes all 10 industry criteria end-to-end and captures structured audit evidence</div>
            </div>
            <button id="btn-run-all-acceptance" class="btn btn-primary" onclick="runAcceptanceTests()">
              <span id="acceptance-spinner" class="spinner" style="display:none;"></span>
              <span id="acceptance-btn-label">Run Full Acceptance Audit</span>
            </button>
          </div>

          <div class="test-list" id="test-list-container">
            <!-- Dynamically populated rows -->
          </div>
        </div>
      </section>

      <!-- VIEW 6: INCIDENTS & RETENTION -->
      <section id="view-incidents" class="view-pane">
        <div class="card">
          <div class="card-header">
            <div>
              <div class="card-title">Persisted Incident Records</div>
              <div class="card-subtitle">Audit log of all detected and mitigated security events</div>
            </div>
            <button class="btn btn-secondary" onclick="loadIncidentsTable()">Refresh Records</button>
          </div>

          <div class="data-table-wrapper" style="margin-bottom:1.5rem;">
            <table>
              <thead>
                <tr>
                  <th>Incident Ref</th>
                  <th>Timestamp</th>
                  <th>Family</th>
                  <th>Confidence</th>
                  <th>Severity</th>
                  <th>Applied Policy</th>
                  <th>Outcome</th>
                </tr>
              </thead>
              <tbody id="tbody-incidents">
                <tr><td colspan="7" style="text-align:center;color:var(--text-muted);padding:1.5rem;">Loading incident records...</td></tr>
              </tbody>
            </table>
          </div>

          <div style="border-top:1px solid var(--border-subtle);padding-top:1.5rem;">
            <div style="font-weight:700;font-size:0.95rem;margin-bottom:0.25rem;">Safeguarded Retention Management</div>
            <div style="font-size:0.8rem;color:var(--text-muted);margin-bottom:1rem;">Preview candidates prior to executing confirmation-guarded purge.</div>

            <div style="display:flex;gap:1rem;align-items:flex-end;">
              <div style="flex:1;">
                <label style="font-size:0.78rem;font-weight:600;color:var(--text-secondary);display:block;margin-bottom:0.35rem;">Older than (days)</label>
                <input type="number" id="ret-days" style="width:100%;padding:0.55rem;border:1px solid var(--border-strong);border-radius:var(--radius-md);font-family:inherit;" value="30">
              </div>
              <div style="flex:2;">
                <label style="font-size:0.78rem;font-weight:600;color:var(--text-secondary);display:block;margin-bottom:0.35rem;">Confirmation code</label>
                <input type="text" id="ret-confirm" placeholder="Type CONFIRM_PRUNE_RECORDS" style="width:100%;padding:0.55rem;border:1px solid var(--border-strong);border-radius:var(--radius-md);font-family:inherit;">
              </div>
              <button class="btn btn-secondary" onclick="previewRetention()">Preview</button>
              <button class="btn btn-danger" onclick="executeRetentionPrune()">Prune Records</button>
            </div>
            <div id="retention-info-box" style="margin-top:0.75rem;font-size:0.8rem;display:none;padding:0.75rem;background:#f8fafc;border-radius:var(--radius-md);"></div>
          </div>
        </div>
      </section>

    </main>
  </div>

  <!-- Modal: Emergency Stop -->
  <div id="modal-stop" class="modal-overlay">
    <div class="modal-content">
      <div style="font-size:1.15rem;font-weight:800;color:var(--danger);margin-bottom:0.5rem;">Engage Global Emergency Stop</div>
      <p style="font-size:0.85rem;color:var(--text-secondary);margin-bottom:1.25rem;">Immediately suspends all threat scenario execution, lab actions, and automated defenses.</p>
      <div class="form-group">
        <label class="form-label">Operational Reason</label>
        <input type="text" id="stop-reason" value="Operator intervention from dashboard" style="width:100%;padding:0.6rem;border:1px solid var(--border-strong);border-radius:var(--radius-md);">
      </div>
      <div class="form-group">
        <label class="form-label">Operator ID</label>
        <input type="text" id="stop-operator" value="security_lead" style="width:100%;padding:0.6rem;border:1px solid var(--border-strong);border-radius:var(--radius-md);">
      </div>
      <div style="display:flex;justify-content:flex-end;gap:0.75rem;margin-top:1.5rem;">
        <button class="btn btn-secondary" onclick="closeModal('modal-stop')">Cancel</button>
        <button class="btn btn-danger" onclick="confirmEmergencyStop()">Confirm Halt</button>
      </div>
    </div>
  </div>

  <!-- Modal: Resume -->
  <div id="modal-resume" class="modal-overlay">
    <div class="modal-content">
      <div style="font-size:1.15rem;font-weight:800;color:var(--success);margin-bottom:0.5rem;">Resume Normal Operations</div>
      <p style="font-size:0.85rem;color:var(--text-secondary);margin-bottom:1.25rem;">Restores active protection and enables automated defense mitigation.</p>
      <div class="form-group">
        <label class="form-label">Authorization Reason</label>
        <input type="text" id="resume-reason" value="Verified safe condition restored" style="width:100%;padding:0.6rem;border:1px solid var(--border-strong);border-radius:var(--radius-md);">
      </div>
      <div class="form-group">
        <label class="form-label">Authorizing Officer</label>
        <input type="text" id="resume-operator" value="safety_officer" style="width:100%;padding:0.6rem;border:1px solid var(--border-strong);border-radius:var(--radius-md);">
      </div>
      <div style="display:flex;justify-content:flex-end;gap:0.75rem;margin-top:1.5rem;">
        <button class="btn btn-secondary" onclick="closeModal('modal-resume')">Cancel</button>
        <button class="btn btn-success" onclick="confirmResume()">Authorize Resumption</button>
      </div>
    </div>
  </div>

  <script>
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
                  ${isPassed && status !== 'active' ? `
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
        alert(`Validation Completed:\n- Bypass Blocked: ${data.validation.bypass_retest_blocked}\n- Benign Tested: ${data.validation.benign_cases_tested}\n- False Positives: ${data.validation.benign_false_positives}\nStatus: ${data.validation.status.toUpperCase()}`);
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
  </script>
</body>
</html>
"""
