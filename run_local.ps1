# =========================================================================
# HONEYTRAP - LOCAL RUNNER SCRIPT (Windows PowerShell)
# =========================================================================

Write-Host "=========================================================" -ForegroundColor Cyan
Write-Host "    HONEYTRAP LAMBDA ARCHITECTURE - LOCAL RUNNER         " -ForegroundColor Cyan
Write-Host "=========================================================" -ForegroundColor Cyan
Write-Host "1. Run Quick Local Verification Test (No Docker needed)"
Write-Host "2. Start Full Platform via Docker Compose (Kafka, Postgres, Superset)"
Write-Host "3. Start Live Producer Locally (Python)"
Write-Host "4. Start Speed Stream Processor Locally (Python)"
Write-Host "5. Run Batch Recomputation Locally (Python)"
Write-Host "========================================================="
$choice = Read-Host "Enter your choice (1-5)"

$pythonExe = ".\.venv\Scripts\python.exe"
if (-not (Test-Path $pythonExe)) {
    $pythonExe = "python"
}

switch ($choice) {
    "1" {
        & $pythonExe test_pipeline_local.py
    }
    "2" {
        Write-Host "Starting Docker Compose services..." -ForegroundColor Green
        docker-compose up -d --build
        docker-compose ps
    }
    "3" {
        Write-Host "Starting live producer (50 eps, split-write enabled)..." -ForegroundColor Green
        & $pythonExe producer/kafka_producer.py --rate 50 --mode live --split-write
    }
    "4" {
        Write-Host "Starting speed layer streaming processor..." -ForegroundColor Green
        & $pythonExe streaming/streaming_processor.py
    }
    "5" {
        Write-Host "Running batch recomputation job..." -ForegroundColor Green
        & $pythonExe batch/batch_processor.py
    }
    Default {
        Write-Host "Invalid option selected." -ForegroundColor Red
    }
}
