# Cyber Sentinel XDR — Manual capture startup
# Run as Administrator. The dashboard's "Start Monitoring" button does this automatically.

# Resolve the active network adapter GUID dynamically so this script works after
# switching from Ethernet to Wi-Fi, adding a NIC, or moving to a new machine.
# Falls back to the last-known-good Intel I219-LM Ethernet GUID if detection fails.
$FallbackGuid = "4D36FB8C-D175-4A23-9F74-28578AA4D1C5"

Write-Host "Detecting active network interface..." -ForegroundColor Cyan

$captureGuid = $null
try {
    # Prefer the adapter that owns the machine's outbound LAN IP
    $localIp = (
        [System.Net.Dns]::GetHostAddresses([System.Net.Dns]::GetHostName()) |
        Where-Object { $_.AddressFamily -eq 'InterNetwork' -and $_.IPAddressToString -notlike '127.*' } |
        Select-Object -First 1
    ).IPAddressToString

    if ($localIp) {
        $matchedAdapter = Get-NetIPAddress -AddressFamily IPv4 -IPAddress $localIp -ErrorAction Stop |
            ForEach-Object { Get-NetAdapter -InterfaceIndex $_.InterfaceIndex -ErrorAction Stop } |
            Where-Object { $_.Status -eq 'Up' } |
            Select-Object -First 1
        if ($matchedAdapter) {
            $captureGuid = $matchedAdapter.InterfaceGuid.Trim('{}')
            Write-Host ("Matched adapter by IP ({0}): {1}" -f $localIp, $matchedAdapter.Name) -ForegroundColor Green
        }
    }
} catch {
    Write-Host ("IP-match detection failed: {0}" -f $_) -ForegroundColor Yellow
}

if (-not $captureGuid) {
    # Priority fallback: prefer Ethernet, then Wi-Fi, then first UP adapter
    $adapter = $null
    $adapter = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $_.Name -match 'Ethernet' } | Select-Object -First 1
    if (-not $adapter) {
        $adapter = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $_.Name -match 'Wi-Fi|WiFi|Wireless' } | Select-Object -First 1
    }
    if (-not $adapter) {
        $adapter = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | Select-Object -First 1
    }

    if ($adapter) {
        $captureGuid = $adapter.InterfaceGuid.Trim('{}')
        Write-Host ("Using adapter via priority fallback: {0}" -f $adapter.Name) -ForegroundColor Green
    } else {
        $captureGuid = $FallbackGuid
        Write-Host ("No UP adapter found — using hardcoded fallback GUID: {0}" -f $captureGuid) -ForegroundColor Yellow
    }
}

$captureInterface = "\Device\NPF_{$captureGuid}"
Write-Host ("Suricata capture interface: {0}" -f $captureInterface) -ForegroundColor Cyan

Write-Host "Starting Suricata..." -ForegroundColor Cyan
Start-Process -FilePath "C:\Program Files\Suricata\suricata.exe" `
    -ArgumentList ('-c "C:\Program Files\Suricata\suricata.yaml" -i "{0}" -l "C:\SuricataLogs"' -f $captureInterface) `
    -Verb RunAs

Write-Host "Starting Winlogbeat..." -ForegroundColor Cyan
$winlogbeat = Join-Path $PSScriptRoot "User Behavior\winlogbeat-9.3.3-windows-x86_64\winlogbeat.exe"
$winlogbeatCfg = Join-Path $PSScriptRoot "User Behavior\winlogbeat-9.3.3-windows-x86_64\winlogbeat.yml"
Start-Process -FilePath $winlogbeat `
    -ArgumentList "-c `"$winlogbeatCfg`" -e" `
    -Verb RunAs

Write-Host "Both capture processes launched. Open http://localhost:8000/start-monitoring to begin ML monitoring." -ForegroundColor Green
