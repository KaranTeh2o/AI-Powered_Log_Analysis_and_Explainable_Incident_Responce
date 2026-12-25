# Project log directory
$logPath = "D:\COLLEGE\FINAL-YEAR-PROJECT\Implementation\Logs"

# Collect Windows Security Events
$events = Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    Id = 4624, 4625, 4688
} -MaxEvents 500

# Prepare structured event data
$logData = $events | ForEach-Object {
    [PSCustomObject]@{
        EventID         = $_.Id
        TimeCreated     = $_.TimeCreated.ToString("yyyy-MM-dd HH:mm:ss")
        Computer        = $_.MachineName
        Provider        = $_.ProviderName
        Level           = $_.LevelDisplayName
        Message         = $_.Message
        RawXML          = $_.ToXml()
    }
}

# Export JSON
$logData | ConvertTo-Json -Depth 5 |
Out-File "$logPath\windows_security_events.json" -Encoding utf8

# Export CSV
$logData |
Select-Object EventID, TimeCreated, Computer, Provider, Level, Message |
Export-Csv "$logPath\windows_security_events.csv" -NoTypeInformation -Encoding UTF8

# Display results
Write-Host "Log collection completed!" -ForegroundColor Green
Write-Host "Total events collected: $($logData.Count)"
Write-Host "JSON and CSV files saved successfully."
