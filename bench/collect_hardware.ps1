param([Parameter(Mandatory=$true)][string]$Out)
$ErrorActionPreference = 'Stop'
if (Test-Path -LiteralPath $Out) { throw 'Refusing to overwrite an existing hardware record.' }
$cpu = Get-CimInstance Win32_Processor | Select-Object Name,NumberOfCores,NumberOfLogicalProcessors,MaxClockSpeed
$system = Get-CimInstance Win32_ComputerSystem | Select-Object TotalPhysicalMemory,SystemType
$capacity = (Get-CimInstance Win32_PhysicalMemory | Measure-Object -Property Capacity -Sum).Sum
$system | Add-Member -NotePropertyName InstalledMemoryBytes -NotePropertyValue ([uint64]$capacity)
$os = Get-CimInstance Win32_OperatingSystem | Select-Object Caption,Version,BuildNumber,OSArchitecture
$version = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' | Select-Object DisplayVersion,CurrentBuildNumber,UBR
$record = [pscustomobject]@{
    captured_at=(Get-Date).ToString('o')
    cpu=$cpu
    system=$system
    os=$os
    windows_release=$version
    timezone_id=(Get-TimeZone).Id
}
$destination = [System.IO.Path]::GetFullPath($Out)
[System.IO.Directory]::CreateDirectory([System.IO.Path]::GetDirectoryName($destination)) | Out-Null
[System.IO.File]::WriteAllText($destination, ($record | ConvertTo-Json -Depth 4), [System.Text.UTF8Encoding]::new($false))
