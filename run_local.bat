@echo off
echo =========================================================
echo    HONEYTRAP LAMBDA ARCHITECTURE - LOCAL RUNNER
echo =========================================================
echo 1. Run Quick Local Verification Test (No Docker needed)
echo 2. Start Full Platform via Docker Compose (Kafka, Postgres, Superset)
echo 3. Start Live Producer Locally (Python)
echo 4. Start Speed Stream Processor Locally (Python)
echo 5. Run Batch Recomputation Locally (Python)
echo =========================================================
set /p choice="Enter your choice (1-5): "

set PYTHON_EXE=.\.venv\Scripts\python.exe
if not exist %PYTHON_EXE% (
    set PYTHON_EXE=python
)

if "%choice%"=="1" (
    %PYTHON_EXE% test_pipeline_local.py
    pause
    exit /b
)
if "%choice%"=="2" (
    docker-compose up -d --build
    docker-compose ps
    pause
    exit /b
)
if "%choice%"=="3" (
    %PYTHON_EXE% producer/kafka_producer.py --rate 50 --mode live --split-write
    pause
    exit /b
)
if "%choice%"=="4" (
    %PYTHON_EXE% streaming/streaming_processor.py
    pause
    exit /b
)
if "%choice%"=="5" (
    %PYTHON_EXE% batch/batch_processor.py
    pause
    exit /b
)
echo Invalid choice.
pause
