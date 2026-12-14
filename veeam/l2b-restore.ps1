# L2b - restore the application database files of VM2 from the latest Veeam restore point.
# Called by the decision engine (VM1) over WinRM HTTPS after administrator approval.
# The engine stops app_db before and starts it again after this script.
param([switch]$DryRun, [int]$Attempts = 2)
$ErrorActionPreference = 'Stop'
Import-Module Veeam.Backup.PowerShell -WarningAction SilentlyContinue

$JobName = 'VM2-App-Backup'
$Path    = '/var/lib/docker/volumes/app_db-data/_data'
$t0      = Get-Date

$rp = Get-VBRRestorePoint -Backup (Get-VBRBackup -Name $JobName) | Sort-Object CreationTime | Select-Object -Last 1
if (-not $rp) { throw "no restore point for $JobName" }
$cred = Get-VBRCredentials | Where-Object { $_.Name -eq 'sysadmin' } | Select-Object -First 1
if (-not $cred) { throw "Veeam credentials 'sysadmin' not found" }

$lastError = $null
for ($i = 1; $i -le $Attempts; $i++) {
    $s = Start-VBRLinuxFileRestore -RestorePoint $rp -MountToOriginalHost -Credentials $cred -Reason "self-healing L2b (attempt $i)"
    try {
        $item = Get-VBRLinuxGuestItem -LinuxFlrObject $s -Path $Path
        if (-not $item) { throw "$Path not found in the restore point" }
        if ($DryRun) { $result = 'dry-run (nothing restored)'; $lastError = $null; break }
        Start-VBRLinuxGuestItemRestore -LinuxFlrObject $s -Item $item -Overwrite -GuestCredentials $cred | Out-Null
        # the cmdlet does not throw when Veeam fails to copy files - check the session log instead
        $log = (Get-VBRRestoreSession | Sort-Object CreationTime | Select-Object -Last 1).Logger.GetLog().UpdatedRecords
        $failed = $log | Where-Object { $_.Status -eq 'EFailed' } | Select-Object -ExpandProperty Title
        if ($failed) { throw "attempt $i failed: $($failed -join ' | ')" }
        $restored = $log | Where-Object { $_.Title -like 'Restored files*' } | Select-Object -Last 1 -ExpandProperty Title
        $result = "restored in attempt $i ($restored)"
        $lastError = $null
        break
    } catch {
        $lastError = $_.Exception.Message
    } finally {
        $s | Stop-VBRLinuxFileRestore | Out-Null
    }
    Start-Sleep -Seconds 10   # let the agent release the old mount before a new session
}
if ($lastError) { throw $lastError }
$sec = [int]((Get-Date) - $t0).TotalSeconds
"OK restore_point=$($rp.CreationTime.ToString('yyyy-MM-dd HH:mm:ss')) path=$Path result=$result duration=${sec}s"
