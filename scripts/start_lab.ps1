# Start the local demonstration without changing existing project data.
$ErrorActionPreference = 'Stop'
$project = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$python = Join-Path $project '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $python)) { throw 'Create the virtual environment first. See README.md.' }
foreach ($port in 8000, 8501) {
    if ([Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners().Port -contains $port) {
        throw "Port $port is busy. Close the existing instance before restarting."
    }
}
$env:PYTHONPATH = Join-Path $project 'src'
$env:AAYVIR_STORAGE_DATABASE_URL = 'sqlite:///./aayvir-demo.db'
$env:AAYVIR_LAB_TRANSPORT = 'embedded'
$env:AAYVIR_APP_DEMO_MODE = 'true'
$env:AAYVIR_SAFETY_ALLOWED_TARGETS = '127.0.0.1,localhost'
$env:AAYVIR_AUTO_FETCH_MODELS = 'false'
$env:AAYVIR_API_URL = 'http://127.0.0.1:8000'
$env:OMP_NUM_THREADS = '2'
$logs = Join-Path $project 'logs'
New-Item -ItemType Directory -Path $logs -Force | Out-Null
$services = @{
    api = '-m uvicorn aayvir.api.main:app --host 127.0.0.1 --port 8000'
    dashboard = '-m streamlit run src/aayvir/dashboard/app.py --server.headless true --server.address 127.0.0.1 --server.port 8501 --browser.gatherUsageStats false'
}
foreach ($component in 'api', 'dashboard') {
    $proc = Start-Process -FilePath $python -WorkingDirectory $project -WindowStyle Hidden -PassThru `
        -ArgumentList $services[$component] -RedirectStandardOutput (Join-Path $logs "$component.out.log") `
        -RedirectStandardError (Join-Path $logs "$component.err.log")
    Write-Output "$component process $($proc.Id)"
}
Write-Output 'HTML report http://127.0.0.1:8000/   Operator portal http://127.0.0.1:8000/portal'
Write-Output 'Streamlit http://127.0.0.1:8501   API http://127.0.0.1:8000/docs'
