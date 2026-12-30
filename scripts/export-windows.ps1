# Run on a Windows lab machine with permission to read the selected channels.
param([int]$Minutes = 30, [string]$Output = "local-events.jsonl", [int]$MaxPerChannel = 5000)
$ErrorActionPreference = "Stop"
$channels = @(
    @{Name="Security"; Source="security"},
    @{Name="Microsoft-Windows-Sysmon/Operational"; Source="sysmon"},
    @{Name="Microsoft-Windows-PowerShell/Operational"; Source="powershell"},
    @{Name="Windows PowerShell"; Source="powershell"}
)
$start=(Get-Date).AddMinutes(-$Minutes)
$rows = [System.Collections.Generic.List[string]]::new()
foreach ($channel in $channels) {
    try {
        $records = Get-WinEvent -FilterHashtable @{LogName=$channel.Name;StartTime=$start} -MaxEvents $MaxPerChannel
        foreach ($record in $records) {
            $xml=[xml]$record.ToXml()
            $fields=@{}
            foreach ($item in $xml.Event.EventData.Data) {
                if ($item.Name) {$fields[[string]$item.Name]=[string]$item.'#text'}
            }
            $source=$channel.Source
            if ($source -eq "sysmon" -and $record.Id -eq 22) {$source="dns"}
            $event=@{timestamp=$record.TimeCreated.ToUniversalTime().ToString("o");host=$record.MachineName;source=$source;event_id=$record.Id}
            if ($fields.ContainsKey("LogonType") -and $fields.LogonType -match '^\d+$') {$event.logon_type=[int]$fields.LogonType}
            if ($fields.ContainsKey("TargetSid")) {$event.group_sid=$fields.TargetSid}
            if ($fields.ContainsKey("Image")) {$event.image=$fields.Image}
            if ($fields.ContainsKey("DestinationPort") -and $fields.DestinationPort -match '^\d+$') {$event.destination_port=[int]$fields.DestinationPort}
            if ($fields.ContainsKey("State")) {$event.state=$fields.State}
            if ($fields.ContainsKey("TargetObject")) {$event.target_object=$fields.TargetObject.Replace('\','/')}
            if ($fields.ContainsKey("QueryName")) {$event.query_name=$fields.QueryName}
            $rows.Add(($event | ConvertTo-Json -Compress))
        }
    } catch { Write-Warning ("Channel {0}: {1}" -f $channel.Name,$_.Exception.Message) }
}
[System.IO.File]::WriteAllLines([System.IO.Path]::GetFullPath($Output),$rows,[System.Text.UTF8Encoding]::new($false))
Write-Host "Exported $($rows.Count) records to $Output. Keep real logs private."
