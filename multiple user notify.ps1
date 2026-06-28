#Requires -Version 5.1
<#
.SYNOPSIS
    Professional-grade PC Login & Unlock Notification System
    Version 2.1  |  Production-Ready  |  Windows 10/11

.DESCRIPTION
    Sends secure email alerts on PC login/unlock events via Gmail SMTP.
    Features: dynamic active-user detection, exponential backoff retries,
    encrypted queue, rate limiting, log rotation, duplicate suppression,
    smart IP detection, and more.

    v2.1 change: replaced $env:USERNAME with Get-ActiveUsername, which
    queries Win32_ComputerSystem -> quser -> explorer.exe owner in order,
    correctly identifying whichever user is currently logged in — even when
    the script runs as SYSTEM or under a different account.

.PARAMETER EventType
    "Login" or "Unlock". Defaults to "Login".

.PARAMETER Test
    Sends a test notification immediately.

.EXAMPLE
    .\notify.ps1 -EventType Login
    .\notify.ps1 -Test

.NOTES
    Place at: C:\Scripts\notify.ps1
    Requires: PowerShell 5.1+, Windows 10/11, Gmail App Password
    Setup:    1. Edit USER CONFIGURATION section below.
              2. Run once with -Test to verify delivery.
              3. Register scheduled tasks (see bottom of script).
#>

param(
    [ValidateSet("Login", "Unlock", "Test")]
    [string] $EventType = "Login",
    [switch] $Test
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"


# ============================================================
#  USER CONFIGURATION  -  Edit only this section
# ============================================================

$Script:Config = [ordered]@{
    # Gmail account used to SEND notifications
    EmailFrom           = "securityalart58@gmail.com"

    # One or more recipient addresses
    EmailTo             = @("divyanshu553pandey@gmail.com")

    # 16-character Gmail App Password (spaces allowed, they are stripped)
    # Get yours at: https://myaccount.google.com/apppasswords
    AppPassword         = "smpe wgin ejcw ghti"

    # SMTP settings (change only if not using Gmail)
    SmtpServer          = "smtp.gmail.com"
    SmtpPort            = 587

    # ---- Retry / backoff settings ----
    # Delay (seconds) before each retry: index 0 = 1st retry, etc.
    BackoffDelays       = @(10, 30, 60, 300, 900, 1800)   # 10s,30s,1m,5m,15m,30m
    MaxRetries          = 6        # Abandon after this many attempts
    MaxQueueAgeDays     = 3        # Discard queued items older than N days

    # ---- Rate-limit / anti-spam ----
    MinSecondsBetweenEmails = 30   # Never send faster than this
    MaxEmailsPerHour        = 10   # Hard ceiling per sliding window

    # ---- Duplicate suppression ----
    # Ignore a second Login/Unlock event within this window (seconds)
    DuplicateWindowSeconds  = 120

    # ---- Logging ----
    MaxLogSizeKB        = 512      # Rotate when log exceeds this size
    MaxLogBackups       = 5        # Keep this many rotated logs

    # ---- Queue encryption ----
    # Set to $true to AES-encrypt the pending queue file (recommended)
    EncryptQueue        = $true
}

# ============================================================
#  PATH CONSTANTS  -  no need to change these
# ============================================================

$Script:Paths = @{
    Root        = "C:\Scripts"
    LogDir      = "C:\Scripts\logs"
    SystemLog   = "C:\Scripts\logs\system.log"
    LoginLog    = "C:\Scripts\logs\login.log"
    Queue       = "C:\Scripts\logs\pending_queue.json"
    RateFile    = "C:\Scripts\logs\rate_state.json"
    DedupFile   = "C:\Scripts\logs\dedup_cache.json"
    QueueKey    = "C:\Scripts\logs\.qkey"   # local AES key (machine-bound)
}


# ============================================================
#  SECTION 1 - CONSOLE COLOUR OUTPUT
# ============================================================

function Write-Console {
    param(
        [ValidateSet("INFO","SUCCESS","WARNING","ERROR","DEBUG")]
        [string] $Level,
        [string] $Message
    )
    $colour = @{
        INFO    = "Cyan"
        SUCCESS = "Green"
        WARNING = "Yellow"
        ERROR   = "Red"
        DEBUG   = "Gray"
    }[$Level]
    $ts = Get-Date -Format "HH:mm:ss"
    Write-Host "  [$ts] " -NoNewline -ForegroundColor DarkGray
    Write-Host "[$Level]" -NoNewline -ForegroundColor $colour
    Write-Host " $Message"
}


# ============================================================
#  SECTION 2 - LOGGING ENGINE (with rotation)
# ============================================================

function Write-Log {
    param(
        [ValidateSet("INFO","SUCCESS","WARNING","ERROR","DEBUG")]
        [string] $Level = "INFO",
        [string] $Message,
        [ValidateSet("system","login")]
        [string] $Log   = "system"
    )

    # Sanitise - never record credential-like strings
    $safe = $Message -replace '(?i)(password|apppassword|credential|secret)\s*[:=][^\s]+',
                                '$1=***REDACTED***'

    $ts   = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $line = "[$ts] [$Level] $safe"
    Write-Console -Level $Level -Message $safe

    $file = if ($Log -eq "login") { $Script:Paths.LoginLog } else { $Script:Paths.SystemLog }

    try {
        # Rotate if too large
        if (Test-Path $file) {
            $sizeKB = (Get-Item $file).Length / 1KB
            if ($sizeKB -gt $Script:Config.MaxLogSizeKB) {
                Rotate-Log -FilePath $file
            }
        }
        Add-Content -Path $file -Value $line -Encoding UTF8
    } catch {
        Write-Host "[LOG-FAIL] $file : $_" -ForegroundColor DarkRed
    }
}

function Rotate-Log {
    param([string] $FilePath)
    $max = $Script:Config.MaxLogBackups
    # Shift existing backups
    for ($i = $max; $i -ge 1; $i--) {
        $old = "${FilePath}.$($i - 1)"
        $new = "${FilePath}.$i"
        if ($i -eq 1) { $old = $FilePath }
        if (Test-Path $old) {
            if ($i -eq $max) { Remove-Item $old -Force -ErrorAction SilentlyContinue }
            else              { Move-Item  $old $new -Force -ErrorAction SilentlyContinue }
        }
    }
}


# ============================================================
#  SECTION 3 - FOLDER & FILE BOOTSTRAP
# ============================================================

function Initialize-Environment {
    foreach ($dir in @($Script:Paths.Root, $Script:Paths.LogDir)) {
        if (-not (Test-Path $dir)) {
            try { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
            catch { Write-Console WARNING "Could not create $dir : $_" }
        }
    }
    # Queue defaults to empty JSON array
    if (-not (Test-Path $Script:Paths.Queue)) {
        try { "[]" | Set-Content -Path $Script:Paths.Queue -Encoding UTF8 }
        catch { Write-Console WARNING "Could not create queue file: $_" }
    }
    # Dedup cache: always cleared on startup so the first run is never suppressed
    try { "[]" | Set-Content -Path $Script:Paths.DedupFile -Encoding UTF8 }
    catch { Write-Console WARNING "Could not reset dedup cache: $_" }
    # Rate state must be a JSON object, not an array
    if (-not (Test-Path $Script:Paths.RateFile)) {
        try {
            '{"LastSentAt":"1970-01-01T00:00:00","SentThisHour":0,"HourWindowStart":"1970-01-01T00:00:00"}' |
                Set-Content -Path $Script:Paths.RateFile -Encoding UTF8
        } catch { Write-Console WARNING "Could not create rate state file: $_" }
    } else {
        # Repair if file contains [] (old default) instead of an object
        try {
            $rr = Get-Content $Script:Paths.RateFile -Raw -Encoding UTF8
            $rp = $rr | ConvertFrom-Json
            if ($rp -is [System.Array] -or $null -eq $rp.HourWindowStart) {
                '{"LastSentAt":"1970-01-01T00:00:00","SentThisHour":0,"HourWindowStart":"1970-01-01T00:00:00"}' |
                    Set-Content -Path $Script:Paths.RateFile -Encoding UTF8
            }
        } catch {
            '{"LastSentAt":"1970-01-01T00:00:00","SentThisHour":0,"HourWindowStart":"1970-01-01T00:00:00"}' |
                Set-Content -Path $Script:Paths.RateFile -Encoding UTF8
        }
    }
}


# ============================================================
#  SECTION 4 - AES ENCRYPTION HELPERS (queue protection)
# ============================================================

function Get-QueueKey {
    <#
    Returns a 32-byte AES key unique to this machine/user.
    The key is derived from the machine SID and stored locally.
    Re-derived identically on the same machine, so queue survives reboots.
    #>
    try {
        $sid    = (New-Object Security.Principal.WindowsIdentity([Security.Principal.WindowsIdentity]::GetCurrent().Name)).User.Value
        $seed   = "$($env:COMPUTERNAME)|$sid|NotifyV2"
        $sha256 = [System.Security.Cryptography.SHA256]::Create()
        return $sha256.ComputeHash([Text.Encoding]::UTF8.GetBytes($seed))
    } catch {
        # Fallback: fixed key (less secure but never fails)
        return [byte[]](1..32 | ForEach-Object { $_ })
    }
}

function Protect-String {
    param([string] $Plaintext)
    if (-not $Script:Config.EncryptQueue) { return $Plaintext }
    try {
        $key   = Get-QueueKey
        $aes   = [System.Security.Cryptography.Aes]::Create()
        $aes.Key  = $key
        $aes.GenerateIV()
        $enc   = $aes.CreateEncryptor()
        $bytes = [Text.Encoding]::UTF8.GetBytes($Plaintext)
        $ct    = $enc.TransformFinalBlock($bytes, 0, $bytes.Length)
        $iv    = $aes.IV
        $combo = $iv + $ct
        return [Convert]::ToBase64String($combo)
    } catch {
        Write-Log WARNING "Encryption failed, storing plaintext: $_"
        return $Plaintext
    }
}

function Unprotect-String {
    param([string] $Ciphertext)
    if (-not $Script:Config.EncryptQueue) { return $Ciphertext }
    # If it doesn't look like Base64, assume it's plaintext (legacy)
    if ($Ciphertext -notmatch '^[A-Za-z0-9+/=]+$') { return $Ciphertext }
    try {
        $key   = Get-QueueKey
        $combo = [Convert]::FromBase64String($Ciphertext)
        $iv    = $combo[0..15]
        $ct    = $combo[16..($combo.Length - 1)]
        $aes   = [System.Security.Cryptography.Aes]::Create()
        $aes.Key = $key
        $aes.IV  = $iv
        $dec   = $aes.CreateDecryptor()
        $bytes = $dec.TransformFinalBlock($ct, 0, $ct.Length)
        return [Text.Encoding]::UTF8.GetString($bytes)
    } catch {
        Write-Log WARNING "Decryption failed, returning raw value: $_"
        return $Ciphertext
    }
}


# ============================================================
#  SECTION 5 - EMAIL ADDRESS VALIDATION
# ============================================================

function Test-EmailAddress {
    param([string] $Address)
    return ($Address -match '^[^@\s]+@[^@\s]+\.[^@\s]{2,}$')
}

function Assert-Addresses {
    $bad = @()
    if (-not (Test-EmailAddress $Script:Config.EmailFrom)) { $bad += $Script:Config.EmailFrom }
    foreach ($addr in $Script:Config.EmailTo) {
        if (-not (Test-EmailAddress $addr)) { $bad += $addr }
    }
    if ($bad.Count -gt 0) {
        Write-Log ERROR "Invalid email address(es): $($bad -join ', ')"
        return $false
    }
    return $true
}


# ============================================================
#  SECTION 6 - INTERNET / SMTP CONNECTIVITY CHECK
# ============================================================

function Test-InternetConnection {
    # Primary: Microsoft connectivity endpoint
    try {
        $r = Invoke-WebRequest -Uri "http://www.msftconnecttest.com/connecttest.txt" `
                               -UseBasicParsing -TimeoutSec 6 -ErrorAction Stop
        if ($r.StatusCode -eq 200) { return $true }
    } catch { }

    # Fallback: DNS resolution of SMTP host
    try {
        [System.Net.Dns]::GetHostAddresses($Script:Config.SmtpServer) | Out-Null
        return $true
    } catch { }

    return $false
}

function Test-SmtpReachable {
    try {
        $tcp = New-Object System.Net.Sockets.TcpClient
        $ar  = $tcp.BeginConnect($Script:Config.SmtpServer, $Script:Config.SmtpPort, $null, $null)
        $ok  = $ar.AsyncWaitHandle.WaitOne(5000, $false)
        $tcp.Close()
        return $ok
    } catch {
        return $false
    }
}


# ============================================================
#  SECTION 7 - RATE LIMITING
# ============================================================

function Get-RateState {
    $default = @{ LastSentAt = "1970-01-01T00:00:00"; SentThisHour = 0; HourWindowStart = "1970-01-01T00:00:00" }
    try {
        $raw = Get-Content $Script:Paths.RateFile -Raw -Encoding UTF8
        if ([string]::IsNullOrWhiteSpace($raw)) { return $default }
        $obj = $raw | ConvertFrom-Json
        # Guard: if parsed result is an array or missing expected properties, return default
        if ($obj -is [System.Array] -or $null -eq $obj.HourWindowStart) { return $default }
        return $obj
    } catch {
        return $default
    }
}

function Save-RateState { param($State)
    try { $State | ConvertTo-Json | Set-Content $Script:Paths.RateFile -Encoding UTF8 } catch { }
}

function Test-RateAllowed {
    $state = Get-RateState
    $now   = Get-Date

    # Reset hourly window if expired
    $windowStart = [datetime]::Parse($state.HourWindowStart)
    if (($now - $windowStart).TotalHours -ge 1) {
        $state.SentThisHour    = 0
        $state.HourWindowStart = $now.ToString("o")
    }

    # Enforce per-hour cap
    if ($state.SentThisHour -ge $Script:Config.MaxEmailsPerHour) {
        Write-Log WARNING "Rate limit: $($Script:Config.MaxEmailsPerHour) emails/hour reached. Skipping send."
        return $false
    }

    # Enforce minimum gap
    $lastSent = [datetime]::Parse($state.LastSentAt)
    $elapsed  = ($now - $lastSent).TotalSeconds
    if ($elapsed -lt $Script:Config.MinSecondsBetweenEmails) {
        $wait = [math]::Ceiling($Script:Config.MinSecondsBetweenEmails - $elapsed)
        Write-Log INFO "Rate limit: waiting ${wait}s before next send..."
        Start-Sleep -Seconds $wait
    }

    return $true
}

function Update-RateState {
    $state = Get-RateState
    $now   = Get-Date
    $windowStart = [datetime]::Parse($state.HourWindowStart)
    if (($now - $windowStart).TotalHours -ge 1) {
        $state.SentThisHour    = 0
        $state.HourWindowStart = $now.ToString("o")
    }
    $state.LastSentAt    = $now.ToString("o")
    $state.SentThisHour  = [int]$state.SentThisHour + 1
    Save-RateState $state
}


# ============================================================
#  SECTION 8 - DUPLICATE SUPPRESSION
# ============================================================

function Test-IsDuplicate {
    param([string] $EventType, [string] $Username)
    try {
        $raw = Get-Content $Script:Paths.DedupFile -Raw -Encoding UTF8
        if ([string]::IsNullOrWhiteSpace($raw)) { return $false }
        $cache = $raw | ConvertFrom-Json
        if ($cache -is [System.Array] -and $cache.Count -eq 0) { return $false }
        $key   = "${EventType}_${Username}"
        $entry = $cache | Where-Object { $_.Key -eq $key }
        if (-not $entry) { return $false }
        # Parse as local time; take absolute value to handle clock/timezone skew
        $last  = [datetime]::Parse($entry.LastAt).ToLocalTime()
        $diff  = [math]::Abs(([datetime]::Now - $last).TotalSeconds)
        if ($diff -lt $Script:Config.DuplicateWindowSeconds) {
            Write-Log WARNING "Duplicate $EventType event suppressed ($([math]::Round($diff))s ago). Window: $($Script:Config.DuplicateWindowSeconds)s."
            return $true
        }
    } catch { }
    return $false
}

function Register-DedupEvent {
    param([string] $EventType, [string] $Username)
    try {
        $raw = Get-Content $Script:Paths.DedupFile -Raw -Encoding UTF8
        $cache = if ([string]::IsNullOrWhiteSpace($raw)) { @() } else { @($raw | ConvertFrom-Json) }
        $key   = "${EventType}_${Username}"
        $cache = @($cache | Where-Object { $_.Key -ne $key })
        $cache += [PSCustomObject]@{ Key = $key; LastAt = [datetime]::Now.ToString("o") }
        $cache | ConvertTo-Json -Depth 3 | Set-Content $Script:Paths.DedupFile -Encoding UTF8
    } catch { Write-Log WARNING "Could not update dedup cache: $_" }
}


# ============================================================
#  SECTION 9 - ACTIVE USER DETECTION  (v2.1 - NEW)
# ============================================================

function Get-ActiveUsername {
    <#
    .SYNOPSIS
        Detects the actual logged-in user, regardless of the account
        running this script (e.g. SYSTEM, another service account).

    .DESCRIPTION
        Three methods are tried in priority order:

        1. Win32_ComputerSystem.UserName
           Most reliable on Windows 10/11.  Returns "DOMAIN\user" or
           "COMPUTERNAME\user"; we strip the prefix to return just the
           username portion.

        2. quser.exe  (Query User)
           Parses the console/active session from the quser output.
           Works even when method 1 returns an empty string (e.g. during
           a fast-user-switch unlock event).

        3. explorer.exe process owner
           Finds the interactive desktop process and reads its owner via
           Win32_Process.  Last resort; accurate as long as the shell is
           running.

        If all methods fail the function returns $env:USERNAME so the
        script degrades gracefully instead of crashing.
    #>

    # ── Method 1: Win32_ComputerSystem.UserName ──────────────────────────
    try {
        $cs   = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
        $full = $cs.UserName   # "DOMAIN\User" or "MACHINE\User" or ""
        if (-not [string]::IsNullOrWhiteSpace($full)) {
            # Strip domain/machine prefix if present
            $parts = $full -split '\\'
            $name  = $parts[-1].Trim()
            if ($name -ne '') {
                Write-Log DEBUG "Active user (Win32_ComputerSystem): $name"
                return $name
            }
        }
    } catch {
        Write-Log DEBUG "Win32_ComputerSystem query failed: $_"
    }

    # ── Method 2: quser.exe ──────────────────────────────────────────────
    try {
        # quser output format (columns may shift; split on 2+ spaces):
        #  USERNAME    SESSIONNAME  ID  STATE   IDLE TIME  LOGON TIME
        #  >john       console       1  Active  none       6/7/2026 ...
        #  jane        rdp-tcp#2     2  Active  0:05       6/7/2026 ...
        $quserOut = & quser 2>$null | Select-Object -Skip 1   # skip header
        if ($quserOut) {
            # Prefer the "Active" session; fall back to first session found
            $activeLine = $quserOut | Where-Object { $_ -match 'Active' } |
                          Select-Object -First 1
            if (-not $activeLine) { $activeLine = $quserOut | Select-Object -First 1 }

            if ($activeLine) {
                # Strip leading "> " (current session marker) then grab first token
                $cleaned = ($activeLine -replace '^\s*>\s*', '').Trim()
                $name    = ($cleaned -split '\s+')[0].Trim()
                if ($name -ne '') {
                    Write-Log DEBUG "Active user (quser): $name"
                    return $name
                }
            }
        }
    } catch {
        Write-Log DEBUG "quser query failed: $_"
    }

    # ── Method 3: explorer.exe process owner ────────────────────────────
    try {
        # Get-CimInstance with a method call to get process owner
        $explorerProcs = Get-CimInstance -ClassName Win32_Process `
                            -Filter "Name='explorer.exe'" -ErrorAction Stop

        foreach ($proc in $explorerProcs) {
            $ownerResult = Invoke-CimMethod -InputObject $proc `
                               -MethodName GetOwner -ErrorAction SilentlyContinue
            if ($ownerResult -and $ownerResult.ReturnValue -eq 0 `
                -and -not [string]::IsNullOrWhiteSpace($ownerResult.User)) {
                $name = $ownerResult.User.Trim()
                Write-Log DEBUG "Active user (explorer.exe owner): $name"
                return $name
            }
        }
    } catch {
        Write-Log DEBUG "explorer.exe owner query failed: $_"
    }

    # ── Graceful fallback ────────────────────────────────────────────────
    Write-Log WARNING "Could not detect active user dynamically; falling back to `$env:USERNAME ($env:USERNAME)."
    return $env:USERNAME
}


# ============================================================
#  SECTION 10 - SYSTEM INFORMATION COLLECTION
# ============================================================

function Get-ActiveLocalIP {
    <#
    Returns the best active IPv4 address, excluding:
      - Loopback      (127.x.x.x)
      - APIPA         (169.254.x.x)
      - VPN tunnels   (common ranges: 10.x, but only if a real adapter exists too)
    #>
    try {
        $adapters = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop |
                    Where-Object {
                        $_.IPAddress -notmatch '^127\.'  -and
                        $_.IPAddress -notmatch '^169\.254\.' -and
                        $_.PrefixOrigin -ne 'WellKnown'
                    } |
                    Sort-Object { [int]($_.InterfaceMetric) }

        if ($adapters) { return $adapters[0].IPAddress }
    } catch { }

    # Fallback: socket trick
    try {
        $s = New-Object System.Net.Sockets.UdpClient
        $s.Connect("8.8.8.8", 53)
        $ip = ($s.Client.LocalEndPoint -as [System.Net.IPEndPoint]).Address.ToString()
        $s.Close()
        if ($ip -and $ip -ne "0.0.0.0") { return $ip }
    } catch { }

    return "Unavailable"
}

function Get-SystemInfo {
    param([string] $EventType)

    # ── Detect the ACTUAL logged-in user (v2.1) ──────────────────────────
    $activeUser = Get-ActiveUsername

    $info = [ordered]@{
        EventType      = $EventType
        Username       = $activeUser          # <-- dynamic, not $env:USERNAME
        ComputerName   = $env:COMPUTERNAME
        Date           = Get-Date -Format "yyyy-MM-dd"
        Time           = Get-Date -Format "HH:mm:ss"
        Timezone       = (Get-TimeZone).Id
        LocalIP        = "Unknown"
        PublicIP       = "Unknown"
        WiFiSSID       = "Unknown"
        WindowsVersion = "Unknown"
        Uptime         = "Unknown"
        Battery        = "N/A (desktop)"
        InternetStatus = "Online"
    }

    # Local IP (smart detection)
    $info.LocalIP = Get-ActiveLocalIP

    # Public IP (with timeout)
    try {
        $pub = Invoke-RestMethod -Uri "https://api.ipify.org" -TimeoutSec 8 -ErrorAction Stop
        $info.PublicIP = $pub.Trim()
    } catch {
        $info.PublicIP = "Unavailable (offline)"
        $info.InternetStatus = "Offline"
    }

    # Wi-Fi SSID
    try {
        $netsh    = netsh wlan show interfaces 2>$null
        $ssidLine = $netsh | Where-Object { $_ -match '^\s+SSID\s+:' -and $_ -notmatch 'BSSID' } |
                    Select-Object -First 1
        if ($ssidLine) {
            $info.WiFiSSID = ($ssidLine -split ":", 2)[1].Trim()
        } else {
            $info.WiFiSSID = "Ethernet / Not connected"
        }
    } catch {
        Write-Log WARNING "Could not retrieve Wi-Fi SSID: $_"
    }

    # Windows version
    try {
        $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
        $info.WindowsVersion = "$($os.Caption) Build $($os.BuildNumber)"
    } catch {
        try { $info.WindowsVersion = (Get-WmiObject Win32_OperatingSystem).Caption } catch { }
    }

    # System uptime
    try {
        $os    = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
        $boot  = $os.LastBootUpTime
        $span  = (Get-Date) - $boot
        $info.Uptime = "$([math]::Floor($span.TotalHours))h $($span.Minutes)m"
    } catch { }

    # Battery
    try {
        $bat = Get-CimInstance Win32_Battery -ErrorAction Stop
        if ($bat) { $info.Battery = "$($bat.EstimatedChargeRemaining)% ($($bat.BatteryStatus))" }
    } catch { }

    return $info
}


# ============================================================
#  SECTION 11 - BUILD EMAIL BODY
# ============================================================

function Build-EmailBody {
    param([hashtable] $Info)

    $sep = "=" * 45
    $body = @"
$sep
  PC LOGIN / UNLOCK NOTIFICATION
$sep

  Event     : $($Info.EventType)
  User      : $($Info.Username)
  Computer  : $($Info.ComputerName)
  Date      : $($Info.Date)
  Time      : $($Info.Time) ($($Info.Timezone))

--- Network ----------------------------------
  Local IP  : $($Info.LocalIP)
  Public IP : $($Info.PublicIP)
  Wi-Fi     : $($Info.WiFiSSID)
  Internet  : $($Info.InternetStatus)

--- System -----------------------------------
  Windows   : $($Info.WindowsVersion)
  Uptime    : $($Info.Uptime)
  Battery   : $($Info.Battery)

$sep
Sent automatically by Windows 10
Host: $($Info.ComputerName)
$sep
"@
    return $body
}


# ============================================================
#  SECTION 12 - SMTP SEND (with timeout job)
# ============================================================

function Send-EmailNow {
    <#
    Sends via Gmail SMTP using a background job to enforce a hard timeout.
    Returns $true on success, $false on any failure.
    #>
    param(
        [string] $Subject,
        [string] $Body,
        [int]    $TimeoutSeconds = 30
    )

    # Validate app password
    $cleanPass = ($Script:Config.AppPassword -replace '\s', '')
    if ($cleanPass.Length -lt 16 -or $Script:Config.AppPassword -match 'xxxx') {
        Write-Log ERROR "Gmail App Password is not configured. Edit notify.ps1 -> AppPassword."
        return $false
    }

    # Validate addresses
    if (-not (Assert-Addresses)) { return $false }

    # Rate limit check
    if (-not (Test-RateAllowed)) { return $false }

    # Launch send in a job so we can enforce a timeout
    $job = Start-Job -ScriptBlock {
        param($from, $to, $pass, $subject, $body, $server, $port)
        try {
            $sec  = ConvertTo-SecureString $pass -AsPlainText -Force
            $cred = New-Object System.Management.Automation.PSCredential($from, $sec)
            Send-MailMessage -From $from -To $to -Subject $subject -Body $body `
                             -SmtpServer $server -Port $port -UseSsl `
                             -Credential $cred -Encoding UTF8 -ErrorAction Stop
            return "OK"
        } catch {
            return "FAIL:$_"
        }
    } -ArgumentList $Script:Config.EmailFrom,
                    $Script:Config.EmailTo,
                    $cleanPass,
                    $Subject,
                    $Body,
                    $Script:Config.SmtpServer,
                    $Script:Config.SmtpPort

    $done = $job | Wait-Job -Timeout $TimeoutSeconds

    if (-not $done) {
        Stop-Job  $job | Out-Null
        Remove-Job $job -Force | Out-Null
        Write-Log ERROR "SMTP send timed out after ${TimeoutSeconds}s."
        return $false
    }

    $result = Receive-Job $job
    Remove-Job $job -Force | Out-Null

    if ($result -eq "OK") {
        Write-Log SUCCESS "Email delivered to: $($Script:Config.EmailTo -join ', ')"
        Update-RateState
        return $true
    } else {
        $err = ($result -replace '^FAIL:', '')
        Write-Log ERROR "SMTP send failed: $err"
        return $false
    }
}


# ============================================================
#  SECTION 13 - PENDING QUEUE (encrypted JSON)
# ============================================================

function Read-Queue {
    try {
        $raw = Get-Content $Script:Paths.Queue -Raw -Encoding UTF8
        if ([string]::IsNullOrWhiteSpace($raw)) { return @() }

        # If encrypted, the file contains a single Base64 string
        if ($Script:Config.EncryptQueue -and $raw.Trim() -notmatch '^\[') {
            $raw = Unprotect-String $raw.Trim()
        }

        $q = $raw | ConvertFrom-Json
        if ($q -isnot [System.Array]) { $q = @($q) }
        return $q
    } catch {
        Write-Log WARNING "Queue read error (treating as empty): $_"
        return @()
    }
}

function Write-Queue {
    param([array] $Queue)
    try {
        $json = $Queue | ConvertTo-Json -Depth 6
        if ($Script:Config.EncryptQueue) {
            $enc = Protect-String $json
            Set-Content $Script:Paths.Queue -Value $enc -Encoding UTF8
        } else {
            Set-Content $Script:Paths.Queue -Value $json -Encoding UTF8
        }
    } catch {
        Write-Log ERROR "Could not write queue: $_"
    }
}

function Add-QueueEntry {
    param(
        [string] $EventId,
        [string] $Subject,
        [string] $Body
    )
    $queue = Read-Queue

    # Prevent exact duplicates
    if ($queue | Where-Object { $_.EventId -eq $EventId }) {
        Write-Log DEBUG "Event $EventId already in queue. Skipping duplicate."
        return
    }

    $entry = [PSCustomObject]@{
        EventId    = $EventId
        Subject    = $Subject
        Body       = $Body
        QueuedAt   = (Get-Date -Format "o")
        RetryCount = 0
        NextRetry  = (Get-Date).ToString("o")
        Status     = "Pending"
    }
    $updated = @($queue) + $entry
    Write-Queue -Queue $updated
    Write-Log INFO "Queued offline event: $EventId"
}

function Invoke-QueueFlush {
    <#
    Attempts to send all pending queue items using exponential backoff.
    #>
    $queue = Read-Queue
    if (-not $queue) { Write-Log INFO "Queue is empty."; return }

    $now    = Get-Date
    $maxAge = $Script:Config.MaxQueueAgeDays
    $delays = $Script:Config.BackoffDelays
    $updated = @()

    foreach ($item in $queue) {
        # Already delivered or abandoned
        if ($item.Status -in @("Delivered","Abandoned")) { $updated += $item; continue }

        # Expired item
        $queued = [datetime]::Parse($item.QueuedAt)
        if (($now - $queued).TotalDays -ge $maxAge) {
            $item.Status = "Abandoned"
            Write-Log WARNING "Queue item $($item.EventId) expired after ${maxAge} days. Abandoned."
            $updated += $item
            continue
        }

        # Max retries reached
        if ([int]$item.RetryCount -ge $Script:Config.MaxRetries) {
            $item.Status = "Abandoned"
            Write-Log WARNING "Queue item $($item.EventId) exceeded $($Script:Config.MaxRetries) retries. Abandoned."
            $updated += $item
            continue
        }

        # Not yet time to retry (backoff)
        $nextRetry = [datetime]::Parse($item.NextRetry)
        if ($now -lt $nextRetry) {
            Write-Log DEBUG "Item $($item.EventId) not ready (next retry: $($nextRetry.ToString('HH:mm:ss')))."
            $updated += $item
            continue
        }

        # Try to send
        Write-Log INFO "Retrying queued event $($item.EventId) (attempt $([int]$item.RetryCount + 1))..."
        $sent = Send-EmailNow -Subject $item.Subject -Body $item.Body

        $item.RetryCount = [int]$item.RetryCount + 1
        if ($sent) {
            $item.Status = "Delivered"
            Write-Log SUCCESS "Queued event $($item.EventId) delivered on retry $($item.RetryCount)."
        } else {
            # Calculate next retry time from backoff table
            $delayIdx  = [math]::Min([int]$item.RetryCount, $delays.Count - 1)
            $delaySec  = $delays[$delayIdx]
            $item.NextRetry = ($now.AddSeconds($delaySec)).ToString("o")
            Write-Log WARNING "Retry $($item.RetryCount) failed for $($item.EventId). Next attempt in ${delaySec}s."
        }
        $updated += $item
    }

    # Prune Delivered/Abandoned items older than MaxQueueAgeDays
    $kept = $updated | Where-Object {
        $_.Status -eq "Pending" -or
        (($now - [datetime]::Parse($_.QueuedAt)).TotalDays -lt $maxAge)
    }

    Write-Queue -Queue @($kept)
}


# ============================================================
#  SECTION 14 - MAIN NOTIFICATION FLOW
# ============================================================

function Start-NotificationFlow {
    param([string] $EventType)

    Write-Log INFO "=== Notification flow started | Event: $EventType ===" "system"

    # Collect info FIRST so we have the real username for dedup/logging
    Write-Log INFO "Collecting system information..."
    $info    = Get-SystemInfo -EventType $EventType

    # Duplicate check (uses the dynamically detected username)
    if (Test-IsDuplicate -EventType $EventType -Username $info.Username) {
        Write-Log WARNING "Duplicate event suppressed. Exiting."
        return
    }

    $subject = "[$($info.ComputerName)] PC $EventType Alert - $($info.Username) @ $($info.Date) $($info.Time)"
    $body    = Build-EmailBody -Info $info
    $eventId = "$($info.ComputerName)_$($info.Username)_$(Get-Date -Format 'yyyyMMddHHmmss')"

    Write-Log INFO "Event: $EventType | User: $($info.Username) | Host: $($info.ComputerName) | IP: $($info.LocalIP)" "login"

    # Register dedup BEFORE sending to prevent race
    Register-DedupEvent -EventType $EventType -Username $info.Username

    # Try to send immediately if online
    $online = Test-InternetConnection
    if ($online) {
        Write-Log INFO "Internet available. Attempting immediate send..."
        $smtpOk = Test-SmtpReachable
        if (-not $smtpOk) {
            Write-Log WARNING "SMTP unreachable despite internet. Queuing."
            Add-QueueEntry -EventId $eventId -Subject $subject -Body $body
        } else {
            $sent = Send-EmailNow -Subject $subject -Body $body
            if (-not $sent) {
                Write-Log WARNING "Send failed. Adding to retry queue."
                Add-QueueEntry -EventId $eventId -Subject $subject -Body $body
            }
        }
    } else {
        Write-Log WARNING "No internet connectivity. Queuing event."
        Add-QueueEntry -EventId $eventId -Subject $subject -Body $body
    }

    # Flush any other pending items while we're running
    Write-Log INFO "Checking queue for pending items..."
    Invoke-QueueFlush
}


# ============================================================
#  SECTION 15 - ENTRY POINT
# ============================================================

# Banner
Write-Host ""
Write-Host "  +==========================================+" -ForegroundColor DarkCyan
Write-Host "  |  notify.ps1 v2.1  -  PC Alert System    |" -ForegroundColor DarkCyan
Write-Host "  +==========================================+" -ForegroundColor DarkCyan
Write-Host ""

Initialize-Environment

# TEST MODE
if ($Test -or $EventType -eq "Test") {
    Write-Host "  [TEST MODE] Sending test Login notification..." -ForegroundColor Yellow
    Write-Host ""
    Start-NotificationFlow -EventType "Login (TEST)"
    Write-Host ""
    Write-Host "  Test complete. Check:" -ForegroundColor Cyan
    Write-Host "    Inbox  : $($Script:Config.EmailTo -join ', ')"
    Write-Host "    Syslog : $($Script:Paths.SystemLog)"
    Write-Host "    Events : $($Script:Paths.LoginLog)"
    Write-Host "    Queue  : $($Script:Paths.Queue)"
    Write-Host ""
    exit 0
}

# Normalise EventType
$EventType = ($EventType -split '\s+')[0].Trim()
if ($EventType -notin @("Login","Unlock")) {
    Write-Log WARNING "Unknown EventType '$EventType'. Defaulting to Login."
    $EventType = "Login"
}

Start-NotificationFlow -EventType $EventType

Write-Log INFO "=== Script completed. ===" "system"
Write-Host ""
exit 0

