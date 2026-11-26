# =========================================================================
# HONEYTRAP - MANUAL LIVE ATTACK SIMULATOR (Web + API + SSH Decoys)
# Run this during your presentation to trigger real alerts in real time!
# =========================================================================

Write-Host "`n[1/3] Simulating Web Decoy Attacks (Port 8080: Brute Force + Admin/DB Probe)..." -ForegroundColor Yellow
1..6 | ForEach-Object {
    curl.exe -s -X POST http://localhost:8080/login | Out-Null
}
curl.exe -s http://localhost:8080/admin
Write-Host ""
curl.exe -s http://localhost:8080/database
Write-Host ""

Write-Host "`n[2/3] Simulating API Decoy Attacks (Port 8000: Endpoint Scanning + Secret Probe)..." -ForegroundColor Yellow
1..12 | ForEach-Object {
    curl.exe -s "http://localhost:8000/api/scan_endpoint_$_" | Out-Null
}
curl.exe -s http://localhost:8000/api/secret/config
Write-Host ""

Write-Host "`n[3/3] Simulating SSH Decoy Brute-Force (Port 2222: 6 Failed Login Attempts)..." -ForegroundColor Yellow
1..6 | ForEach-Object {
    $client = New-Object System.Net.Sockets.TcpClient("localhost", 2222)
    $stream = $client.GetStream()
    $buf = New-Object byte[] 128
    $null = $stream.Read($buf, 0, 128)
    $payload = [System.Text.Encoding]::ASCII.GetBytes("root:password123`r`n")
    $stream.Write($payload, 0, $payload.Length)
    $client.Close()
}
Write-Host "Sent 6 SSH brute-force connections to port 2222."

Write-Host "`nWaiting 11 seconds for Speed Layer flush to PostgreSQL..." -ForegroundColor Cyan
Start-Sleep -Seconds 11

docker exec honeytrap-platform-postgres-1 psql -U data_engineer -d analytics_db -c "SELECT alert_time, entity_key, threat_category, severity, source_type, description FROM speed_security_alerts WHERE entity_key = '172.20.0.1' ORDER BY alert_time DESC LIMIT 10;"
