# Starts the local Worker (wrangler dev) detached, logging to %TEMP%\warden-wrangler.log.
# Stop it with: Get-Process -Name workerd,node | Where-Object { $_.Path -like "*Warden*" } | Stop-Process
$env:WRANGLER_SEND_METRICS = "false"
$log = Join-Path $env:TEMP "warden-wrangler.log"
Remove-Item $log -ErrorAction SilentlyContinue
$p = Start-Process -FilePath "cmd.exe" -ArgumentList "/c npm run dev > `"$log`" 2>&1" `
    -WorkingDirectory $PSScriptRoot -WindowStyle Hidden -PassThru
Write-Output "wrangler dev launcher PID $($p.Id); log: $log"
