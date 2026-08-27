<#
.SYNOPSIS
    PaperCut IoC Threat Hunting Script (with Auto-IP Discovery)
.DESCRIPTION
    Audits running PaperCut processes, child process trees, temp file locations,
    active network connections, resolves external IPs, and scans log files.
#>

# --- CONFIGURATION ---
$PaperCutLogPaths = @(
    "C:\Program Files\PaperCut MF\server\logs",
    "C:\Program Files\PaperCut NG\server\logs"
)
$SuspiciousChildProcesses = @("cmd.exe", "powershell.exe", "pwsh.exe", "certutil.exe", "wscript.exe", "cscript.exe", "bitsadmin.exe")
$DaysToLookBack = 14
$CutoffDate = (Get-Date).AddDays(-$DaysToLookBack)

Write-Host "=== Starting PaperCut Threat & IoC Audit ===" -ForegroundColor Cyan

# 1. CHECK FOR SUSPICIOUS CHILD PROCESSES
Write-Host "`n[1/4] Checking process tree for shell spawning..." -ForegroundColor Yellow
$PaperCutProcs = Get-CimInstance Win32_Process | Where-Object { $_.Name -match "pc-app|java" -and $_.ExecutablePath -match "PaperCut" }

if ($PaperCutProcs) {
    foreach ($proc in $PaperCutProcs) {
        $parentPid = $proc.ProcessId
        $children = Get-CimInstance Win32_Process | Where-Object { $_.ParentProcessId -eq $parentPid }
        
        foreach ($child in $children) {
            if ($SuspiciousChildProcesses -contains $child.Name) {
                Write-Host "  [ALERT] Suspicious child process detected under PaperCut!" -ForegroundColor Red
                Write-Host "    Parent PID: $parentPid ($($proc.Name))" -ForegroundColor Red
                Write-Host "    Child:      $($child.Name) (PID: $($child.ProcessId))" -ForegroundColor Red
                Write-Host "    Command:    $($child.CommandLine)" -ForegroundColor Red
            } else {
                Write-Host "  [OK] Normal child process: $($child.Name) (PID: $($child.ProcessId))" -ForegroundColor Gray
            }
        }
    }
} else {
    Write-Host "  [INFO] No active PaperCut server processes found running." -ForegroundColor Gray
}

# 2. AUDIT TEMP DIRECTORIES FOR RECENT EXECUTABLES
Write-Host "`n[2/4] Auditing Temp directories for newly created files (Last $DaysToLookBack days)..." -ForegroundColor Yellow
$TempDirs = @("C:\Windows\Temp", "$env:LOCALAPPDATA\Temp")

foreach ($dir in $TempDirs) {
    if (Test-Path $dir) {
        $flaggedFiles = Get-ChildItem -Path $dir -Recurse -ErrorAction SilentlyContinue | 
            Where-Object { $_.CreationTime -ge $CutoffDate -and $_.Extension -match "\.(exe|dll|bat|ps1|vbs|js)$" }
        
        if ($flaggedFiles) {
            foreach ($file in $flaggedFiles) {
                Write-Host "  [WARNING] Suspicious executable created recently: $($file.FullName) ($($file.CreationTime))" -ForegroundColor Magenta
            }
        } else {
            Write-Host "  [OK] No recent suspicious executables in $dir" -ForegroundColor Green
        }
    }
}

# 3. CHECK OUTBOUND NETWORK CONNECTIONS & AUTO-DISCOVER IPS
Write-Host "`n[3/4] Inspecting active sockets & discovering external IP owners..." -ForegroundColor Yellow
if ($PaperCutProcs) {
    $pcPids = $PaperCutProcs.ProcessId
    $connections = Get-NetTCPConnection -ErrorAction SilentlyContinue | Where-Object { $pcPids -contains $_.OwningProcess -and $_.State -eq 'Established' }
    
    $externalCount = 0
    foreach ($conn in $connections) {
        $remoteIp = $conn.RemoteAddress
        # Filter out local loopback and standard RFC 1918 internal subnets
        if ($remoteIp -notmatch "^(127\.|10\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|192\.168\.|0\.0\.0\.0|::1|fe80)") {
            $externalCount++
            
            # Perform Auto-Discovery / Reverse DNS Lookup
            $resolvedHost = "Unresolved / Unknown PTR"
            try {
                $dnsResult = Resolve-DnsName -IPAddress $remoteIp -QuickTimeout -ErrorAction Stop
                $resolvedHost = ($dnsResult.NameHost | Select-Object -First 1)
            } catch {
                try {
                    $resolvedHost = ([System.Net.Dns]::GetHostEntry($remoteIp)).HostName
                } catch {
                    $resolvedHost = "No PTR Record Found"
                }
            }

            # Check for known legitimate vendors (Google, Microsoft, AWS, Cloudflare, PaperCut)
            if ($resolvedHost -match "1e100|google|microsoft|azure|amazonaws|aws|cloudflare|papercut") {
                Write-Host "  [INFO - Known Service] Active connection to verified cloud provider:" -ForegroundColor Cyan
                Write-Host "    Remote IP: $remoteIp : Port $($conn.RemotePort) (PID: $($conn.OwningProcess))" -ForegroundColor Cyan
                Write-Host "    Resolved:  $resolvedHost" -ForegroundColor Gray
            } else {
                Write-Host "  [ALERT] External outbound connection to unknown host!" -ForegroundColor Red
                Write-Host "    Remote IP: $remoteIp : Port $($conn.RemotePort) (PID: $($conn.OwningProcess))" -ForegroundColor Red
                Write-Host "    Resolved:  $resolvedHost" -ForegroundColor Red
            }
        }
    }
    if ($externalCount -eq 0) {
        Write-Host "  [OK] No suspicious external connections established." -ForegroundColor Green
    }
}

# 4. SCAN LOG FILES FOR KEYWORDS
Write-Host "`n[4/4] Scanning PaperCut log files for exploit patterns..." -ForegroundColor Yellow
$LogFound = $false
foreach ($path in $PaperCutLogPaths) {
    if (Test-Path $path) {
        $LogFound = $true
        $recentLogs = Get-ChildItem -Path $path -Filter "*.log" -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $CutoffDate }
        
        foreach ($log in $recentLogs) {
            $matches = Select-String -Path $log.FullName -Pattern "cmd.exe", "powershell", "Runtime.getRuntime", "ProcessBuilder" -ErrorAction SilentlyContinue
            if ($matches) {
                Write-Host "  [WARNING] Suspicious execution strings found in $($log.Name) ($($matches.Count) match(es))" -ForegroundColor Yellow
            }
        }
    }
}
if (-not $LogFound) {
    Write-Host "  [INFO] Default log paths not found. Update `$PaperCutLogPaths if installed on a non-standard drive." -ForegroundColor Gray
}

Write-Host "`n=== Scan Complete ===" -ForegroundColor Cyan

# PAUSE AT THE END TO PREVENT AUTOMATIC CLOSING
Read-Host -Prompt "`nPress Enter to exit..."
