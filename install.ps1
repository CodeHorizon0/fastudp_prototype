$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    throw "Install Rust stable with rustup and restart PowerShell. See README.md."
}

python -c "import sys; sys.exit(0 if sys.version_info >= (3, 13) else 1)"
if ($LASTEXITCODE -ne 0) {
    throw "Python 3.13 or newer is required."
}

if (-not (Test-Path ".venv\Scripts\python.exe")) {
    python -m venv .venv
    if ($LASTEXITCODE -ne 0) { throw "Could not create the virtual environment." }
}

$ProjectPython = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
& $ProjectPython -m pip install --upgrade pip
if ($LASTEXITCODE -ne 0) { throw "Could not update pip." }

& $ProjectPython -m pip install --editable . --config-settings=build-args=--profile=release
if ($LASTEXITCODE -ne 0) { throw "Could not build or install FastUDP." }

& $ProjectPython -c "from fastudp import _native; print('FastUDP installed, udp-stream ' + _native.UDP_STREAM_VERSION + '; ' + _native.PQC_ALGORITHM)"
if ($LASTEXITCODE -ne 0) { throw "Rust transport import failed." }
