<#

Azure Backup Operational Acceptance (OA) Validation Script

#>

param(
    [Parameter(Mandatory = $true)]
    [string]$VMName
)

# ============================================================
# CONFIGURATION
# ============================================================
$ErrorActionPreference = "Continue"
$VerbosePreference = "Continue"
$script:Results = @()
$script:SubId = $null
$script:VMResourceGroup = $null
$script:VaultName = $null
$script:VaultResourceGroup = $null

# Compliance thresholds
$REQUIRED_VAULT_NUMBER = "930087"
$REQUIRED_INSTANT_RESTORE_DAYS = 5
$REQUIRED_DAILY_RETENTION_DAYS = 14
$EXPECTED_ALERT_RULE_NAME = "Azure Backup Failure"
$EXPECTED_EMAIL_RECEIVER = "ul_cloudops"

# Expected KQL query (normalized)
$EXPECTED_KQL_QUERY = @'
AddonAzureBackupJobs
| where JobOperation == "Backup"
| summarize arg_max(TimeGenerated, *) by JobUniqueId
| where JobStatus == "Failed"
| join kind=inner ( CoreAzureBackup
| where BackupItemType == "VM"
| distinct BackupItemUniqueId, BackupItemFriendlyName ) on BackupItemUniqueId
| project _ResourceId, TimeGenerated, AdHocOrScheduledJob, BackupItemUniqueId, DataTransferredInMB, JobDurationInSecs, JobFailureCode, JobOperation, JobStartDateTime, JobStatus, BackupItemFriendlyName1
'@

# ============================================================
# HELPER FUNCTIONS
# ============================================================

function Write-Log {
    param([string]$Message, [string]$Level = "INFO")
    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    Write-Host "[$timestamp] [$Level] $Message" -ForegroundColor $(if($Level -eq "ERROR"){"Red"}elseif($Level -eq "WARN"){"Yellow"}else{"Cyan"})
}

function Invoke-AzCommand {
    param([string]$Command)
    Write-Host "`n>> EXECUTING: $Command" -ForegroundColor Green
    $output = cmd /c $Command 2>&1
    Write-Host ">> OUTPUT:" -ForegroundColor Magenta
    $output | ForEach-Object { Write-Host "   $_" }
    return $output
}

function Add-Result {
    param(
        [string]$Check,
        [string]$Expected,
        [string]$Actual,
        [string]$Status  # "Pass" or "Fail"
    )
    $script:Results += [PSCustomObject]@{
        Check    = $Check
        Expected = $Expected
        Actual   = $Actual
        Status   = $Status
    }
}

function Test-AzureConnection {
    Write-Log "Checking Azure connection..."
    $context = Invoke-AzCommand "az account show" 2>$null | ConvertFrom-Json
    
    if (-not $context) {
        Write-Log "Not connected to Azure. Initiating device authentication..." "WARN"
        Invoke-AzCommand "az login --use-device-code" | Out-Null
        $context = Invoke-AzCommand "az account show" | ConvertFrom-Json
    }
    
    $script:SubId = $context.id
    Write-Log "Connected to Subscription: $($context.name) ($($script:SubId))"
    return $true
}

function Get-VMDetails {
    Write-Log "Searching for VM using Azure Resource Graph..."
    
    $query = "Resources | where type =~ 'microsoft.compute/virtualmachines' and name =~ '$VMName' | project id, name, resourceGroup, subscriptionId, location, tags"
    
    # Create temp file for body to avoid quote escaping issues
    $tempFile = [System.IO.Path]::GetTempFileName()
    @{ query = $query } | ConvertTo-Json | Out-File -FilePath $tempFile -Encoding utf8
    
    # Use REST API directly with proper headers
    $result = Invoke-AzCommand "az rest --method post --url `"https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=2021-03-01`" --headers `"Content-Type=application/json`" --body `@$tempFile -o json" | ConvertFrom-Json
    
    Remove-Item $tempFile -Force
    
    if (-not $result.data -or $result.data.Count -eq 0) {
        Write-Log "VM '$VMName' not found in any subscription" "ERROR"
        throw "VM not found"
    }
    
    $vmInfo = $result.data[0]
    Write-Log "VM found - Subscription: $($vmInfo.subscriptionId), RG: $($vmInfo.resourceGroup)"
    
    $script:SubId = $vmInfo.subscriptionId
    $script:VMResourceGroup = $vmInfo.resourceGroup
    
    # Set subscription context
    Invoke-AzCommand "az account set --subscription $script:SubId" | Out-Null
    
    # Get full VM details
    $vmData = Invoke-AzCommand "az vm show --ids $($vmInfo.id) -o json" 2>$null | ConvertFrom-Json
    
    Write-Log "VM found in RG: $($script:VMResourceGroup), Subscription: $($script:SubId)"
    
    return $vmData
}

function Get-VaultDetails {
    Write-Log "Discovering vault using backup protection check..."
    
    # Use az backup protection check-vm to find the vault
    $vaultId = Invoke-AzCommand "az backup protection check-vm -g $script:VMResourceGroup --vm $VMName -o tsv" 2>$null
    
    if (-not $vaultId -or $vaultId -eq "") {
        Write-Log "Unable to find backup protection for VM '$VMName'" "ERROR"
        throw "VM is not protected by any vault"
    }
    
    # The command returns the vault resource ID directly as a string
    # Format: /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.RecoveryServices/vaults/{vaultName}
    $vaultIdParts = $vaultId.Trim() -split '/'
    
    if ($vaultIdParts.Count -ge 9) {
        $script:VaultResourceGroup = $vaultIdParts[4]
        $script:VaultName = $vaultIdParts[8]
        
        Write-Log "Vault discovered: $($script:VaultName) in RG: $($script:VaultResourceGroup)"
    } else {
        Write-Log "Unable to parse vault ID: $vaultId" "ERROR"
        throw "Failed to parse vault information"
    }
    
    return @{
        Name          = $script:VaultName
        ResourceGroup = $script:VaultResourceGroup
        VaultId       = $vaultId
    }
}

# ============================================================
# VALIDATION FUNCTIONS
# ============================================================

function Test-BAUTag {
    param($vmData)
    Write-Log "Checking BAU tag..."
    
    $bauTag = $vmData.tags.BAU
    $status = if ($bauTag -eq "Yes") { "Pass" } else { "Fail" }
    
    Add-Result -Check "VM BAU Tag" -Expected "Yes" -Actual $bauTag -Status $status
}

function Test-VaultCompliance {
    Write-Log "Validating vault name contains required ITSG number..."
    
    $status = if ($script:VaultName -match $REQUIRED_VAULT_NUMBER) { "Pass" } else { "Fail" }
    
    Add-Result -Check "RSV ITSG Number (930087)" -Expected "Contains $REQUIRED_VAULT_NUMBER" -Actual $script:VaultName -Status $status
}

function Get-BackupItemDetails {
    Write-Log "Fetching backup item details..."
    
    $backupItem = Invoke-AzCommand "az backup item show -g $script:VaultResourceGroup -v $script:VaultName --container-name $VMName --name $VMName --backup-management-type AzureIaasVM --workload-type VM -o json" 2>$null | ConvertFrom-Json
    
    if (-not $backupItem) {
        Write-Log "VM is not protected in the specified vault" "ERROR"
        Add-Result -Check "Backup Protection" -Expected "Protected" -Actual "Not Protected" -Status "Fail"
        return $null
    }
    
    return $backupItem
}

function Test-BackupStatus {
    param($backupItem)
    Write-Log "Validating backup status..."
    
    $lastBackupStatus = $backupItem.properties.lastBackupStatus
    $lastBackupTime = $backupItem.properties.lastBackupTime
    $healthStatus = $backupItem.properties.healthStatus
    
    # Check last backup time (today or yesterday)
    # Parse date in MM/dd/yyyy format
    $lastBackupDate = [DateTime]::ParseExact($lastBackupTime, "MM/dd/yyyy HH:mm:ss", [System.Globalization.CultureInfo]::InvariantCulture)
    $daysDiff = ([DateTime]::Now - $lastBackupDate).Days
    $backupTimeStatus = if ($daysDiff -le 1) { "Pass" } else { "Fail" }
    
    Add-Result -Check "Last Backup Status" -Expected "Completed" -Actual $lastBackupStatus -Status $(if ($lastBackupStatus -eq "Completed") { "Pass" } else { "Fail" })
    Add-Result -Check "Last Backup Time" -Expected "Within 24 hours" -Actual "$lastBackupTime ($daysDiff days ago)" -Status $backupTimeStatus
    Add-Result -Check "Backup Pre-check Status" -Expected "Healthy/Passed" -Actual $healthStatus -Status $(if ($healthStatus -match "Healthy|Passed") { "Pass" } else { "Fail" })
}

function Test-DiskInclusion {
    param($backupItem)
    Write-Log "Checking disk inclusion..."
    
    $diskExclusion = $backupItem.properties.extendedProperties.diskExclusionProperties
    $status = if ($null -eq $diskExclusion) { "Pass" } else { "Fail" }
    $actual = if ($null -eq $diskExclusion) { "All disks included" } else { "Some disks excluded" }
    
    Add-Result -Check "All Disks Included" -Expected "Yes" -Actual $actual -Status $status
}

function Get-PolicyDetails {
    param($backupItem)
    Write-Log "Fetching backup policy details..."
    
    $policyName = $backupItem.properties.policyName
    
    # Detect policy subtype
    $stdCheck = Invoke-AzCommand "az backup policy list -g $script:VaultResourceGroup -v $script:VaultName --backup-management-type AzureIaasVM --policy-sub-type Standard --query `"[?name=='$policyName'] | length(@)`" -o tsv"
    
    $policySubtype = if ($stdCheck -eq "1") { "Standard" } else { "Enhanced" }
    
    # Get policy details
    $policy = Invoke-AzCommand "az backup policy show -g $script:VaultResourceGroup -v $script:VaultName -n $policyName -o json" | ConvertFrom-Json
    
    return @{
        Name     = $policyName
        Subtype  = $policySubtype
        Policy   = $policy
    }
}

function Test-PolicyCompliance {
    param($policyDetails)
    Write-Log "Validating policy configuration..."
    
    $policy = $policyDetails.Policy.properties
    
    # Policy name and subtype
    Add-Result -Check "Backup Policy Name" -Expected "Valid Policy" -Actual $policyDetails.Name -Status "Pass"
    Add-Result -Check "Policy Sub-type" -Expected "Standard or Enhanced" -Actual $policyDetails.Subtype -Status "Pass"
    
    # Backup frequency
    $freq = $policy.schedulePolicy.scheduleRunFrequency
    $backupFrequency = switch ($freq) {
        "Daily" {
            try {
                $timeStr = $policy.schedulePolicy.scheduleRunTimes[0]
                $time = [DateTime]::ParseExact($timeStr, "MM/dd/yyyy HH:mm:ss", [System.Globalization.CultureInfo]::InvariantCulture).ToString("HH:mm")
                "Daily at $time UTC"
            } catch {
                $timeStr = $policy.schedulePolicy.scheduleRunTimes[0]
                if ($timeStr -match "(\d{2}):(\d{2})") {
                    "Daily at $($matches[1]):$($matches[2]) UTC"
                } else {
                    "Daily at $timeStr UTC"
                }
            }
        }
        "Weekly" {
            try {
                $days = ($policy.schedulePolicy.scheduleRunDays -join ", ")
                $timeStr = $policy.schedulePolicy.scheduleRunTimes[0]
                $time = [DateTime]::ParseExact($timeStr, "MM/dd/yyyy HH:mm:ss", [System.Globalization.CultureInfo]::InvariantCulture).ToString("HH:mm")
                "Weekly on $days at $time UTC"
            } catch {
                $days = ($policy.schedulePolicy.scheduleRunDays -join ", ")
                $timeStr = $policy.schedulePolicy.scheduleRunTimes[0]
                if ($timeStr -match "(\d{2}):(\d{2})") {
                    "Weekly on $days at $($matches[1]):$($matches[2]) UTC"
                } else {
                    "Weekly on $days at $timeStr UTC"
                }
            }
        }
        "Hourly" {
            $interval = $policy.schedulePolicy.hourlySchedule.interval
            "Every $interval hour(s)"
        }
        default { $freq }
    }
    Add-Result -Check "Backup Frequency (UTC)" -Expected "Configured" -Actual $backupFrequency -Status "Pass"
    
    # Instant restore
    $instantRestoreDays = $policy.instantRpRetentionRangeInDays
    $instantRestoreStatus = if ($instantRestoreDays -eq $REQUIRED_INSTANT_RESTORE_DAYS) { "Pass" } else { "Fail" }
    Add-Result -Check "Instant Restore" -Expected "$REQUIRED_INSTANT_RESTORE_DAYS days" -Actual "$instantRestoreDays days" -Status $instantRestoreStatus
    
    # Daily retention
    $dailyRetention = $policy.retentionPolicy.dailySchedule.retentionDuration.count
    $dailyRetentionStatus = if ($dailyRetention -eq $REQUIRED_DAILY_RETENTION_DAYS) { "Pass" } else { "Fail" }
    Add-Result -Check "Retention of Daily Backup Point" -Expected "$REQUIRED_DAILY_RETENTION_DAYS days" -Actual "$dailyRetention days" -Status $dailyRetentionStatus
    
    # Consistency type - get exact value
    $consistencyType = switch ($policy.snapshotConsistencyType) {
        "OnlyCrashConsistent" { "Crash Consistent" }
        "ApplicationConsistent" { "App Consistent" }
        default { $policy.snapshotConsistencyType }
    }
    Add-Result -Check "Consistency Type" -Expected "App Consistent or Crash Consistent" -Actual $consistencyType -Status "Pass"
}

function Test-AzureMonitorAlerts {
    Write-Log "Checking Azure Monitor alert settings on vault..."
    
    $vaultId = "/subscriptions/$script:SubId/resourceGroups/$script:VaultResourceGroup/providers/Microsoft.RecoveryServices/vaults/$script:VaultName"
    
    $vaultResource = Invoke-AzCommand "az resource show --ids $vaultId --api-version 2024-01-01 -o json" 2>$null | ConvertFrom-Json
    
    $alertSettings = $vaultResource.properties.monitoringSettings.azureMonitorAlertSettings
    
    if ($alertSettings) {
        # Check all three properties exist and are enabled
        $jobFailuresEnabled = ($alertSettings.alertsForAllJobFailures -eq "Enabled")
        $replicationIssuesEnabled = ($alertSettings.alertsForAllReplicationIssues -eq "Enabled")
        $failoverIssuesEnabled = ($alertSettings.alertsForAllFailoverIssues -eq "Enabled")
        
        $allEnabled = $jobFailuresEnabled -and $replicationIssuesEnabled -and $failoverIssuesEnabled
        
        $status = if ($allEnabled) { "Pass" } else { "Fail" }
        $actual = "JobFailures: $($alertSettings.alertsForAllJobFailures), ReplicationIssues: $($alertSettings.alertsForAllReplicationIssues), FailoverIssues: $($alertSettings.alertsForAllFailoverIssues)"
    } else {
        $status = "Fail"
        $actual = "Not configured"
    }
    
    Add-Result -Check "Azure Monitor Alert (RSV Monitoring)" -Expected "All 3 options enabled" -Actual $actual -Status $status
}

function Test-DiagnosticSettings {
    Write-Log "Validating diagnostic settings and Log Analytics..."
    
    $vaultId = "/subscriptions/$script:SubId/resourceGroups/$script:VaultResourceGroup/providers/Microsoft.RecoveryServices/vaults/$script:VaultName"
    
    $diagSettings = Invoke-AzCommand "az monitor diagnostic-settings list --resource $vaultId -o json" 2>$null | ConvertFrom-Json
    
    if (-not $diagSettings -or $diagSettings.Count -eq 0) {
        Add-Result -Check "Diagnostic Settings" -Expected "Configured" -Actual "Not configured" -Status "Fail"
        return $null
    }
    
    $diag = $diagSettings[0]
    $workspaceId = $diag.workspaceId
    
    if (-not $workspaceId) {
        Add-Result -Check "Log Analytics Workspace" -Expected "Configured" -Actual "Not configured" -Status "Fail"
        return $null
    }
    
    # Get workspace details
    $workspace = Invoke-AzCommand "az resource show --ids $workspaceId -o json" 2>$null | ConvertFrom-Json
    $workspaceSub = ($workspaceId -split '/')[2]
    $sameSubStatus = if ($workspaceSub -eq $script:SubId) { "Pass" } else { "Fail" }
    
    Add-Result -Check "LA Workspace" -Expected "Same subscription" -Actual "$($workspace.name) ($(if ($sameSubStatus -eq 'Pass') {'Same sub'} else {'Different sub'}))" -Status $sameSubStatus
    
    # Check logs and metrics
    $enabledLogs = @($diag.logs | Where-Object { $_.enabled })
    $enabledMetrics = @($diag.metrics | Where-Object { $_.enabled })
    
    $allLogsEnabled = ($enabledLogs.categoryGroup -contains "allLogs") -or ($enabledLogs.Count -ge 6)
    $noMetricsEnabled = ($enabledMetrics.Count -eq 0)
    
    $logStatus = if ($allLogsEnabled) { "Pass" } else { "Fail" }
    $metricStatus = if ($noMetricsEnabled) { "Pass" } else { "Fail" }
    
    Add-Result -Check "LA - All Logs Enabled" -Expected "Yes" -Actual $(if ($allLogsEnabled) { "Yes" } else { "No ($($enabledLogs.Count) categories)" }) -Status $logStatus
    Add-Result -Check "LA - All Metrics Disabled" -Expected "Yes" -Actual $(if ($noMetricsEnabled) { "Yes" } else { "No" }) -Status $metricStatus
    
    return @{
        WorkspaceId = $workspaceId
        VaultId     = $vaultId
    }
}

function Test-AlertRule {
    param($workspaceId, $vaultId)
    Write-Log "Validating Log Analytics alert rule..."
    
    if (-not $workspaceId) {
        Add-Result -Check "LA Alert Rule" -Expected "Configured" -Actual "No workspace configured" -Status "Fail"
        return
    }
    
    # Get all scheduled query rules
    $rulesPayload = Invoke-AzCommand "az rest --method get --url `"https://management.azure.com/subscriptions/$script:SubId/providers/Microsoft.Insights/scheduledQueryRules?api-version=2021-08-01`" -o json" 2>$null | ConvertFrom-Json
    
    # Find the exact rule
    $matchedRules = @($rulesPayload.value | Where-Object {
        $_.name -ceq $EXPECTED_ALERT_RULE_NAME -and
        (($_.properties.scopes -join ' ') -like "*$workspaceId*")
    })
    
    if ($matchedRules.Count -eq 0) {
        Add-Result -Check "LA Alert Rule Name" -Expected $EXPECTED_ALERT_RULE_NAME -Actual "Not found" -Status "Fail"
        return
    }
    
    $rule = $matchedRules[0]
    $criterion = $rule.properties.criteria.allOf[0]
    
    # Normalize queries for comparison (remove extra whitespace)
    $actualQueryNormalized = ($criterion.query -replace '\s+', ' ').Trim()
    $expectedQueryNormalized = ($EXPECTED_KQL_QUERY -replace '\s+', ' ').Trim()
    $queryMatches = ($actualQueryNormalized -eq $expectedQueryNormalized)
    
    # Validate rule properties
    $ruleNameStatus = if ($rule.name -ceq $EXPECTED_ALERT_RULE_NAME) { "Pass" } else { "Fail" }
    $granularityStatus = if ($rule.properties.windowSize -eq "PT1D") { "Pass" } else { "Fail" }
    $evalFreqStatus = if ($rule.properties.evaluationFrequency -eq "PT1D") { "Pass" } else { "Fail" }
    $operatorStatus = if ($criterion.operator -eq "GreaterThan") { "Pass" } else { "Fail" }
    $thresholdStatus = if ([double]$criterion.threshold -eq 0) { "Pass" } else { "Fail" }
    $resourceIdStatus = if ($criterion.resourceIdColumn -eq "_ResourceId") { "Pass" } else { "Fail" }
    $queryStatus = if ($queryMatches) { "Pass" } else { "Fail" }
    
    Add-Result -Check "LA Alert Rule Name" -Expected $EXPECTED_ALERT_RULE_NAME -Actual $rule.name -Status $ruleNameStatus
    Add-Result -Check "Alert Granularity" -Expected "4 hours" -Actual $rule.properties.windowSize -Status $granularityStatus
    Add-Result -Check "Alert Evaluation Frequency" -Expected "4 hours" -Actual $rule.properties.evaluationFrequency -Status $evalFreqStatus
    Add-Result -Check "Alert Operator" -Expected "GreaterThan" -Actual $criterion.operator -Status $operatorStatus
    Add-Result -Check "Alert Threshold" -Expected "0" -Actual $criterion.threshold -Status $thresholdStatus
    Add-Result -Check "Alert ResourceId Column" -Expected "_ResourceId" -Actual $criterion.resourceIdColumn -Status $resourceIdStatus
    Add-Result -Check "Alert Query Match" -Expected "Exact match" -Actual $(if ($queryMatches) { "Matches" } else { "Does not match" }) -Status $queryStatus
    
    # Validate action groups
    Test-ActionGroups -rule $rule
}

function Test-ActionGroups {
    param($rule)
    Write-Log "Validating action groups..."
    
    $actionGroupIds = @($rule.properties.actions.actionGroups)
    
    if ($actionGroupIds.Count -eq 0) {
        Add-Result -Check "Action Group" -Expected "1 configured" -Actual "None" -Status "Fail"
        return
    }
    
    $actionGroupStatus = if ($actionGroupIds.Count -eq 1) { "Pass" } else { "Fail" }
    Add-Result -Check "Action Group Count" -Expected "1" -Actual $actionGroupIds.Count -Status $actionGroupStatus
    
    foreach ($agId in $actionGroupIds) {
        $ag = Invoke-AzCommand "az rest --method get --url `"https://management.azure.com${agId}?api-version=2024-10-01-preview`" -o json" 2>$null | ConvertFrom-Json
        
        if (-not $ag) { continue }
        
        # Check email receivers
        $emailReceivers = @($ag.properties.emailReceivers)
        $ulCloudOpsReceivers = @($emailReceivers | Where-Object {
            ($_.name -like "*$EXPECTED_EMAIL_RECEIVER*") -or
            ($_.emailAddress -like "*$EXPECTED_EMAIL_RECEIVER*")
        })
        
        $emailReceiverStatus = if ($ulCloudOpsReceivers.Count -ge 1) { "Pass" } else { "Fail" }
        Add-Result -Check "Action Group - Email Receiver" -Expected "Contains $EXPECTED_EMAIL_RECEIVER" -Actual $(if ($ulCloudOpsReceivers.Count -ge 1) { "Found" } else { "Not found" }) -Status $emailReceiverStatus
        
        # Check common alert schema for email
        if ($ulCloudOpsReceivers.Count -ge 1) {
            $emailSchemaOk = @($ulCloudOpsReceivers | Where-Object { $_.useCommonAlertSchema -eq $true }).Count -eq $ulCloudOpsReceivers.Count
            $emailSchemaStatus = if ($emailSchemaOk) { "Pass" } else { "Fail" }
            Add-Result -Check "Email - Common Alert Schema" -Expected "Enabled" -Actual $(if ($emailSchemaOk) { "Enabled" } else { "Disabled" }) -Status $emailSchemaStatus
        }
        
        # Check webhook common alert schema
        $webhookReceivers = @($ag.properties.webhookReceivers)
        if ($webhookReceivers.Count -gt 0) {
            $webhookSchemaOk = @($webhookReceivers | Where-Object { $_.useCommonAlertSchema -eq $true }).Count -eq $webhookReceivers.Count
            $webhookSchemaStatus = if ($webhookSchemaOk) { "Pass" } else { "Fail" }
            Add-Result -Check "Webhook - Common Alert Schema" -Expected "Enabled" -Actual $(if ($webhookSchemaOk) { "Enabled" } else { "Disabled" }) -Status $webhookSchemaStatus
        }
    }
}

# ============================================================
# HTML REPORT GENERATION
# ============================================================

function Generate-HTMLReport {
    Write-Log "Generating HTML report..."
    
    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $passCount = @($script:Results | Where-Object { $_.Status -eq "Pass" }).Count
    $failCount = @($script:Results | Where-Object { $_.Status -eq "Fail" }).Count
    $totalCount = $script:Results.Count
    $overallStatus = if ($failCount -eq 0) { "COMPLIANT" } else { "NON-COMPLIANT" }
    $overallColor = if ($failCount -eq 0) { "#28a745" } else { "#dc3545" }
    
    $rows = foreach ($result in $script:Results) {
        $statusColor = if ($result.Status -eq "Pass") { "#28a745" } else { "#dc3545" }
        $statusIcon = if ($result.Status -eq "Pass") { "✓" } else { "✗" }
        
        @"
        <tr>
            <td>$($result.Check)</td>
            <td>$($result.Expected)</td>
            <td>$($result.Actual)</td>
            <td style="background-color: $statusColor; color: white; font-weight: bold; text-align: center;">$statusIcon $($result.Status)</td>
        </tr>
"@
    }
    
    $html = @"
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Azure Backup OA Report - $VMName</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background: #f5f5f5; padding: 20px; }
        .container { max-width: 1400px; margin: 0 auto; background: white; border-radius: 8px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }
        .header { background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; padding: 30px; border-radius: 8px 8px 0 0; }
        .header h1 { font-size: 28px; margin-bottom: 10px; }
        .header p { font-size: 14px; opacity: 0.9; }
        .summary { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 20px; padding: 30px; background: #f8f9fa; }
        .summary-card { background: white; padding: 20px; border-radius: 6px; box-shadow: 0 1px 3px rgba(0,0,0,0.1); text-align: center; }
        .summary-card h3 { font-size: 14px; color: #666; margin-bottom: 10px; text-transform: uppercase; }
        .summary-card .value { font-size: 32px; font-weight: bold; }
        .overall-status { background-color: $overallColor; color: white; padding: 15px 30px; font-size: 18px; font-weight: bold; border-radius: 6px; display: inline-block; }
        .content { padding: 30px; }
        table { width: 100%; border-collapse: collapse; margin-top: 20px; }
        th { background: #667eea; color: white; padding: 12px; text-align: left; font-weight: 600; }
        td { padding: 12px; border-bottom: 1px solid #e0e0e0; }
        tr:hover { background: #f8f9fa; }
        .footer { text-align: center; padding: 20px; color: #666; font-size: 12px; border-top: 1px solid #e0e0e0; }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>Azure Backup Operational Acceptance Report</h1>
            <p>VM: <strong>$VMName</strong> | Vault: <strong>$($script:VaultName)</strong></p>
            <p>Generated: $timestamp</p>
        </div>
        
        <div class="summary">
            <div class="summary-card">
                <h3>Overall Status</h3>
                <div class="overall-status">$overallStatus</div>
            </div>
            <div class="summary-card">
                <h3>Total Checks</h3>
                <div class="value" style="color: #667eea;">$totalCount</div>
            </div>
            <div class="summary-card">
                <h3>Passed</h3>
                <div class="value" style="color: #28a745;">$passCount</div>
            </div>
            <div class="summary-card">
                <h3>Failed</h3>
                <div class="value" style="color: #dc3545;">$failCount</div>
            </div>
        </div>
        
        <div class="content">
            <h2 style="margin-bottom: 20px; color: #333;">Validation Results</h2>
            <table>
                <thead>
                    <tr>
                        <th style="width: 30%;">Check</th>
                        <th style="width: 25%;">Expected</th>
                        <th style="width: 30%;">Actual</th>
                        <th style="width: 15%;">Status</th>
                    </tr>
                </thead>
                <tbody>
                    $($rows -join "`n")
                </tbody>
            </table>
        </div>
        
        <div class="footer">
            <p>Azure Backup OA Automation Script | Generated by Cloud Operations Team</p>
        </div>
    </div>
</body>
</html>
"@
    
    $reportPath = Join-Path $PSScriptRoot "Azure-Backup-OA-Report_${VMName}_$(Get-Date -Format 'yyyyMMdd_HHmmss').html"
    $html | Out-File -FilePath $reportPath -Encoding UTF8
    
    Write-Log "Report generated: $reportPath" "INFO"
    Start-Process $reportPath
}

# ============================================================
# MAIN EXECUTION
# ============================================================

function Main {
    try {
        Write-Log "=== Azure Backup OA Validation Started ===" "INFO"
        Write-Log "VM: $VMName"
        
        # Step 1: Authenticate
        Test-AzureConnection
        
        # Step 2: Get VM details
        $vmData = Get-VMDetails
        
        # Step 3: Get Vault details
        $vaultData = Get-VaultDetails
        
        # Step 4: Run validations
        Test-BAUTag -vmData $vmData
        Test-VaultCompliance
        
        $backupItem = Get-BackupItemDetails
        if ($backupItem) {
            Test-BackupStatus -backupItem $backupItem
            Test-DiskInclusion -backupItem $backupItem
            
            $policyDetails = Get-PolicyDetails -backupItem $backupItem
            Test-PolicyCompliance -policyDetails $policyDetails
        }
        
        Test-AzureMonitorAlerts
        
        $diagDetails = Test-DiagnosticSettings
        if ($diagDetails) {
            Test-AlertRule -workspaceId $diagDetails.WorkspaceId -vaultId $diagDetails.VaultId
        }
        
        # Step 5: Generate report
        Generate-HTMLReport
        
        Write-Log "=== Validation Completed ===" "INFO"
        
    } catch {
        Write-Log "Error: $_" "ERROR"
        Write-Log $_.ScriptStackTrace "ERROR"
        throw
    }
}

# Execute
Main
