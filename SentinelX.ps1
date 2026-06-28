#Requires -Version 5.1

param(
    [ValidateSet("Login","Unlock","Test","FailedLogin","USBInserted","USBRemoved","NetworkChange")]
    [string] $EventType = "Login",
    [switch] $Test,
    [switch] $FlushQueue,
    [switch] $TestFailedLogin   # Diagnostic: threshold=1, window=24h, full verbose output
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"


# ============================================================
#  USER CONFIGURATION  -  Edit only this section
# ============================================================

$Script:Config = [ordered]@{
    # ---- Email ----
    EmailFrom               = "securityalart58@gmail.com"
    EmailTo                 = @("divyanshu8pandey@gmail.com")
    # 16-character Gmail App Password (spaces are stripped automatically)
    AppPassword             = "smpe wgin ejcw ghti"
    SmtpServer              = "smtp.gmail.com"
    SmtpPort                = 587

    # ---- Retry / backoff (seconds between each retry) ----
    BackoffDelays           = @(60, 300, 900, 1800, 3600, 3600)  # 1m,5m,15m,30m,1h,1h
    MaxRetries              = 6
    MaxQueueAgeDays         = 3

    # ---- Rate limiting ----
    MinSecondsBetweenEmails = 30
    MaxEmailsPerHour        = 20

    # ---- Duplicate suppression ----
    # Suppress a second identical event within this window (seconds)
    DuplicateWindowSeconds  = 120

    # ---- Failed-login thresholds ----
    # Alert when this many failures occur within FailedLoginWindowMinutes.
    # 1440 = 24 hours. Set lower (e.g. 60) once Task Scheduler runs this
    # every few minutes so events are never older than the window.
    FailedLoginThreshold    = 3
    FailedLoginWindowMinutes = 1440

    # ---- Logging ----
    MaxLogSizeKB            = 512
    MaxLogBackups           = 5

    # ---- Queue encryption ----
    EncryptQueue            = $true

    # ---- Screenshot ----
    CaptureScreenshot       = $true     # Take desktop screenshot on login

    # ---- Webcam Snapshot (login only) ----
    # Set EnableWebcamSnapshot = $true to activate; $false = disabled (default)
    EnableWebcamSnapshot    = $true     # $true = enabled | $false = disabled
    WebcamTimeoutSeconds    = 45        # Hard timeout for the capture job (seconds)
    # Filename prefix stored in C:\Scripts\temp  e.g. webcam_jdoe_20250627094122.jpg
    WebcamFilenamePrefix    = "webcam"
    # Keep temp file while queued; delete only after confirmed delivery
    WebcamDeleteAfterSend   = $true
    # Log webcam events to the system log
    WebcamLogging           = $true
}


# ============================================================
#  PATH CONSTANTS
# ============================================================

$Script:Paths = @{
    Root            = "C:\Scripts"
    LogDir          = "C:\Scripts\logs"
    TempDir         = "C:\Scripts\temp"
    SystemLog       = "C:\Scripts\logs\system.log"
    LoginLog        = "C:\Scripts\logs\login.log"
    FailedLoginLog  = "C:\Scripts\logs\failed_login.log"
    UsbLog          = "C:\Scripts\logs\usb.log"
    NetworkLog      = "C:\Scripts\logs\network.log"
    Queue           = "C:\Scripts\logs\pending_queue.json"
    RateFile        = "C:\Scripts\logs\rate_state.json"
    DedupFile       = "C:\Scripts\logs\dedup_cache.json"
    NetworkState    = "C:\Scripts\logs\network_state.json"  # persists last known network config
    FailedLogins    = "C:\Scripts\logs\failed_login_cache.json"  # rolling window cache
    FailedLoginLastRun = "C:\Scripts\logs\failed_login_lastrun.json"  # last-run timestamp
    WebcamLog       = "C:\Scripts\logs\webcam.log"               # dedicated webcam event log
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
    <#
    Writes a timestamped log line to the appropriate file and the console.
    Automatically rotates the target file when it exceeds MaxLogSizeKB.
    Strips credential-like strings to prevent accidental secret leakage.
    #>
    param(
        [ValidateSet("INFO","SUCCESS","WARNING","ERROR","DEBUG")]
        [string] $Level = "INFO",
        [string] $Message,
        [ValidateSet("system","login","failed_login","usb","network","webcam")]
        [string] $Log   = "system"
    )

    # Redact anything that looks like a credential value
    $safe = $Message -replace '(?i)(password|apppassword|credential|secret)\s*[:=][^\s]+',
                               '$1=***REDACTED***'

    $ts   = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $line = "[$ts] [$Level] $safe"
    Write-Console -Level $Level -Message $safe

    $file = switch ($Log) {
        "login"        { $Script:Paths.LoginLog }
        "failed_login" { $Script:Paths.FailedLoginLog }
        "usb"          { $Script:Paths.UsbLog }
        "network"      { $Script:Paths.NetworkLog }
        "webcam"       { $Script:Paths.WebcamLog }
        default        { $Script:Paths.SystemLog }
    }

    try {
        if (Test-Path $file) {
            $sizeKB = (Get-Item $file).Length / 1KB
            if ($sizeKB -gt $Script:Config.MaxLogSizeKB) {
                Invoke-LogRotation -FilePath $file
            }
        }
        Add-Content -Path $file -Value $line -Encoding UTF8
    } catch {
        Write-Host "[LOG-FAIL] $file : $_" -ForegroundColor DarkRed
    }
}

function Invoke-LogRotation {
    <#
    Rotates a log file by shifting numbered backups, then renaming the
    current file to .1. Keeps MaxLogBackups copies.
    #>
    param([string] $FilePath)
    $max = $Script:Config.MaxLogBackups
    for ($i = $max; $i -ge 1; $i--) {
        $src = if ($i -eq 1) { $FilePath } else { "$FilePath.$($i-1)" }
        $dst = "$FilePath.$i"
        if (Test-Path $src) {
            if ($i -eq $max) { Remove-Item $src -Force -ErrorAction SilentlyContinue }
            else              { Move-Item   $src $dst  -Force -ErrorAction SilentlyContinue }
        }
    }
}


# ============================================================
#  SECTION 3 - FOLDER & FILE BOOTSTRAP
# ============================================================

function Initialize-Environment {
    # Ensure HtmlEncode is available (System.Net.WebUtility is in .NET 4.5+/PS5.1)
    Add-Type -AssemblyName System.Net.Http -ErrorAction SilentlyContinue

    <#
    Creates required directories and initialises state files if they are
    absent or corrupt. Called once at startup before anything else.
    #>
    foreach ($dir in @($Script:Paths.Root, $Script:Paths.LogDir, $Script:Paths.TempDir)) {
        if (-not (Test-Path $dir)) {
            try { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
            catch { Write-Console WARNING "Could not create $dir : $_" }
        }
    }

    # Empty queue
    if (-not (Test-Path $Script:Paths.Queue)) {
        try { "[]" | Set-Content -Path $Script:Paths.Queue -Encoding UTF8 }
        catch { Write-Console WARNING "Could not create queue file: $_" }
    }

    # Dedup cache: always reset on startup so the first event of a session is never suppressed
    try { "[]" | Set-Content -Path $Script:Paths.DedupFile -Encoding UTF8 }
    catch { Write-Console WARNING "Could not reset dedup cache: $_" }

    # Rate-limit state: a JSON object (repair if corrupted to [])
    $rateDefault = '{"LastSentAt":"1970-01-01T00:00:00","SentThisHour":0,"HourWindowStart":"1970-01-01T00:00:00"}'
    if (-not (Test-Path $Script:Paths.RateFile)) {
        try { $rateDefault | Set-Content -Path $Script:Paths.RateFile -Encoding UTF8 }
        catch { Write-Console WARNING "Could not create rate state file: $_" }
    } else {
        try {
            $rr = Get-Content $Script:Paths.RateFile -Raw -Encoding UTF8
            $rp = $rr | ConvertFrom-Json
            if ($rp -is [System.Array] -or $null -eq $rp.HourWindowStart) {
                $rateDefault | Set-Content -Path $Script:Paths.RateFile -Encoding UTF8
            }
        } catch {
            $rateDefault | Set-Content -Path $Script:Paths.RateFile -Encoding UTF8
        }
    }

    # Failed-login rolling window cache
    if (-not (Test-Path $Script:Paths.FailedLogins)) {
        try { "[]" | Set-Content -Path $Script:Paths.FailedLogins -Encoding UTF8 }
        catch { Write-Console WARNING "Could not create failed-login cache: $_" }
    }

    # Failed-login last-run timestamp (created on first run if absent)
    # No pre-creation needed — Invoke-FailedLoginCheck writes it on first run.
}


# ============================================================
#  SECTION 4 - AES ENCRYPTION HELPERS (queue protection)
# ============================================================

function Get-QueueKey {
    <#
    Derives a 32-byte AES key from the machine SID and a fixed salt.
    The key is stable across reboots on the same machine, so the encrypted
    queue can be read after a restart.
    Falls back to a deterministic byte array if SID lookup fails.
    #>
    try {
        $sid    = ([Security.Principal.WindowsIdentity]::GetCurrent()).User.Value
        $seed   = "$($env:COMPUTERNAME)|$sid|NotifyV3"
        $sha256 = [System.Security.Cryptography.SHA256]::Create()
        return $sha256.ComputeHash([Text.Encoding]::UTF8.GetBytes($seed))
    } catch {
        return [byte[]](1..32 | ForEach-Object { $_ })
    }
}

function Protect-String {
    param([string] $Plaintext)
    if (-not $Script:Config.EncryptQueue) { return $Plaintext }
    try {
        $key = Get-QueueKey
        $aes = [System.Security.Cryptography.Aes]::Create()
        $aes.Key = $key
        $aes.GenerateIV()
        $enc   = $aes.CreateEncryptor()
        $bytes = [Text.Encoding]::UTF8.GetBytes($Plaintext)
        $ct    = $enc.TransformFinalBlock($bytes, 0, $bytes.Length)
        $combo = $aes.IV + $ct
        return [Convert]::ToBase64String($combo)
    } catch {
        Write-Log WARNING "Encryption failed; storing plaintext: $_"
        return $Plaintext
    }
}

function Unprotect-String {
    param([string] $Ciphertext)
    if (-not $Script:Config.EncryptQueue) { return $Ciphertext }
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
        Write-Log WARNING "Decryption failed; returning raw value: $_"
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
    <#
    Returns $true when the machine can reach the internet.
    Uses the Microsoft connectivity check endpoint first, then falls back
    to a DNS lookup of the SMTP server.
    #>
    try {
        $r = Invoke-WebRequest -Uri "http://www.msftconnecttest.com/connecttest.txt" `
                               -UseBasicParsing -TimeoutSec 6 -ErrorAction Stop
        if ($r.StatusCode -eq 200) { return $true }
    } catch { }
    try {
        [System.Net.Dns]::GetHostAddresses($Script:Config.SmtpServer) | Out-Null
        return $true
    } catch { }
    return $false
}

function Test-SmtpReachable {
    <#
    Returns $true when the SMTP server's TCP port responds within 5 seconds.
    #>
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
    $default = @{
        LastSentAt      = "1970-01-01T00:00:00"
        SentThisHour    = 0
        HourWindowStart = "1970-01-01T00:00:00"
    }
    try {
        $raw = Get-Content $Script:Paths.RateFile -Raw -Encoding UTF8
        if ([string]::IsNullOrWhiteSpace($raw)) { return $default }
        $obj = $raw | ConvertFrom-Json
        if ($obj -is [System.Array] -or $null -eq $obj.HourWindowStart) { return $default }
        return $obj
    } catch {
        return $default
    }
}

function Save-RateState {
    param($State)
    try { $State | ConvertTo-Json | Set-Content $Script:Paths.RateFile -Encoding UTF8 } catch { }
}

function Test-RateAllowed {
    $state = Get-RateState
    $now   = Get-Date

    # Reset counter when the hourly window has expired
    $windowStart = [datetime]::Parse($state.HourWindowStart)
    if (($now - $windowStart).TotalHours -ge 1) {
        $state.SentThisHour    = 0
        $state.HourWindowStart = $now.ToString("o")
    }

    if ($state.SentThisHour -ge $Script:Config.MaxEmailsPerHour) {
        Write-Log WARNING "Rate limit: $($Script:Config.MaxEmailsPerHour) emails/hour reached."
        return $false
    }

    # Enforce minimum inter-email gap by sleeping (rather than dropping)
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
    $state.LastSentAt   = $now.ToString("o")
    $state.SentThisHour = [int]$state.SentThisHour + 1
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
        $last = [datetime]::Parse($entry.LastAt).ToLocalTime()
        $diff = [math]::Abs(([datetime]::Now - $last).TotalSeconds)
        if ($diff -lt $Script:Config.DuplicateWindowSeconds) {
            Write-Log WARNING "Duplicate $EventType suppressed ($([math]::Round($diff))s ago)."
            return $true
        }
    } catch { }
    return $false
}

function Register-DedupEvent {
    param([string] $EventType, [string] $Username)
    try {
        $raw   = Get-Content $Script:Paths.DedupFile -Raw -Encoding UTF8
        $cache = if ([string]::IsNullOrWhiteSpace($raw)) { @() } else { @($raw | ConvertFrom-Json) }
        $key   = "${EventType}_${Username}"
        $cache = @($cache | Where-Object { $_.Key -ne $key })
        $cache += [PSCustomObject]@{ Key = $key; LastAt = [datetime]::Now.ToString("o") }
        $cache | ConvertTo-Json -Depth 3 | Set-Content $Script:Paths.DedupFile -Encoding UTF8
    } catch {
        Write-Log WARNING "Could not update dedup cache: $_"
    }
}


# ============================================================
#  SECTION 9 - ACTIVE USER DETECTION
# ============================================================

function Get-ActiveUsername {
    <#
    Detects the real interactive user even when the script runs as SYSTEM.

    Priority:
      1. Win32_ComputerSystem.UserName  (most reliable on Win10/11)
      2. quser.exe                      (handles fast-user-switch unlocks)
      3. explorer.exe process owner     (last resort)
      4. $env:USERNAME                  (graceful fallback)
    #>

    # Method 1: Win32_ComputerSystem
    try {
        $cs   = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
        $full = $cs.UserName
        if (-not [string]::IsNullOrWhiteSpace($full)) {
            $name = ($full -split '\\')[-1].Trim()
            if ($name -ne '') {
                Write-Log DEBUG "Active user (Win32_ComputerSystem): $name"
                return $name
            }
        }
    } catch {
        Write-Log DEBUG "Win32_ComputerSystem query failed: $_"
    }

    # Method 2: quser.exe
    try {
        $quserOut   = & quser 2>$null | Select-Object -Skip 1
        $activeLine = $quserOut | Where-Object { $_ -match 'Active' } | Select-Object -First 1
        if (-not $activeLine) { $activeLine = $quserOut | Select-Object -First 1 }
        if ($activeLine) {
            $cleaned = ($activeLine -replace '^\s*>\s*', '').Trim()
            $name    = ($cleaned -split '\s+')[0].Trim()
            if ($name -ne '') {
                Write-Log DEBUG "Active user (quser): $name"
                return $name
            }
        }
    } catch {
        Write-Log DEBUG "quser query failed: $_"
    }

    # Method 3: explorer.exe process owner
    try {
        $procs = Get-CimInstance -ClassName Win32_Process -Filter "Name='explorer.exe'" -ErrorAction Stop
        foreach ($proc in $procs) {
            $owner = Invoke-CimMethod -InputObject $proc -MethodName GetOwner -ErrorAction SilentlyContinue
            if ($owner -and $owner.ReturnValue -eq 0 -and -not [string]::IsNullOrWhiteSpace($owner.User)) {
                $name = $owner.User.Trim()
                Write-Log DEBUG "Active user (explorer.exe): $name"
                return $name
            }
        }
    } catch {
        Write-Log DEBUG "explorer.exe owner query failed: $_"
    }

    Write-Log WARNING "Dynamic user detection failed; falling back to `$env:USERNAME."
    return $env:USERNAME
}


# ============================================================
#  SECTION 10 - SYSTEM INFORMATION COLLECTION
# ============================================================

function Get-ActiveLocalIP {
    <#
    Returns the best active IPv4 address, excluding loopback (127.x),
    APIPA (169.254.x), and well-known reserved addresses.
    Falls back to a UDP socket trick, then "Unavailable".
    #>
    try {
        $adapters = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop |
                    Where-Object {
                        $_.IPAddress -notmatch '^127\.'      -and
                        $_.IPAddress -notmatch '^169\.254\.' -and
                        $_.PrefixOrigin -ne 'WellKnown'
                    } |
                    Sort-Object { [int]($_.InterfaceMetric) }
        if ($adapters) { return $adapters[0].IPAddress }
    } catch { }

    try {
        $s = New-Object System.Net.Sockets.UdpClient
        $s.Connect("8.8.8.8", 53)
        $ip = ($s.Client.LocalEndPoint -as [System.Net.IPEndPoint]).Address.ToString()
        $s.Close()
        if ($ip -and $ip -ne "0.0.0.0") { return $ip }
    } catch { }

    return "Unavailable"
}

function Get-PublicIP {
    <#
    Fetches the machine's public IP from ipify.org.
    Returns "Unavailable (offline)" if the request fails.
    #>
    try {
        $pub = Invoke-RestMethod -Uri "https://api.ipify.org" -TimeoutSec 8 -ErrorAction Stop
        return $pub.Trim()
    } catch {
        return "Unavailable (offline)"
    }
}

function Get-SystemInfo {
    param([string] $EventType)

    $activeUser = Get-ActiveUsername

    $info = [ordered]@{
        EventType      = $EventType
        Username       = $activeUser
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
        SessionId      = "Unknown"
        LogonType      = "Unknown"
        Hostname       = $env:COMPUTERNAME
    }

    $info.LocalIP  = Get-ActiveLocalIP
    $pubip = Get-PublicIP
    $info.PublicIP = $pubip
    if ($pubip -match 'Unavailable') { $info.InternetStatus = "Offline" }

    # Resolve hostname to FQDN if possible
    try {
        $fqdn = [System.Net.Dns]::GetHostEntry($env:COMPUTERNAME).HostName
        if ($fqdn) { $info.Hostname = $fqdn }
    } catch { }

    # Wi-Fi SSID
    try {
        $netsh    = netsh wlan show interfaces 2>$null
        $ssidLine = $netsh | Where-Object { $_ -match '^\s+SSID\s+:' -and $_ -notmatch 'BSSID' } |
                    Select-Object -First 1
        $info.WiFiSSID = if ($ssidLine) { ($ssidLine -split ":", 2)[1].Trim() }
                         else            { "Ethernet / Not connected" }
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
        $os   = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
        $span = (Get-Date) - $os.LastBootUpTime
        $info.Uptime = "$([math]::Floor($span.TotalHours))h $($span.Minutes)m"
    } catch { }

    # Battery status
    try {
        $bat = Get-CimInstance Win32_Battery -ErrorAction Stop
        if ($bat) { $info.Battery = "$($bat.EstimatedChargeRemaining)% (Status: $($bat.BatteryStatus))" }
    } catch { }

    # Session ID for the active user (from quser)
    try {
        $quserOut = & quser 2>$null | Select-Object -Skip 1
        $sessLine = $quserOut | Where-Object { $_ -match [regex]::Escape($info.Username) } |
                    Select-Object -First 1
        if ($sessLine) {
            $parts = ($sessLine -replace '^\s*>\s*', '') -split '\s+'
            if ($parts.Count -ge 3) { $info.SessionId = $parts[2] }
        }
    } catch { }

    # Logon type from last Security event for this user.
    # For Login events: read 4624 (Successful Logon) — LogonType is at Properties[8].
    # For Unlock events: read 4801 (Workstation Unlocked); no LogonType field, so use Type 7.
    # We use Properties[] indexes (reliable per Windows schema) rather than parsing message text,
    # which can match the Subject's logon type (often Batch/Service) instead of the actual logon.
    $logonTypeNames = @{
        2  = 'Interactive'
        3  = 'Network'
        4  = 'Batch'
        5  = 'Service'
        7  = 'Unlock'
        8  = 'Network Cleartext'
        9  = 'New Credentials'
        10 = 'Remote Interactive'
        11 = 'Cached Interactive'
        12 = 'Cached Remote Interactive'
        13 = 'Cached Unlock'
    }

    try {
        if ($EventType -eq 'Unlock') {
            # Event 4801 = Workstation Unlocked; the logon type is always Unlock (7)
            $unlockEvts = Get-WinEvent -FilterHashtable @{
                LogName   = 'Security'
                Id        = 4801
                StartTime = (Get-Date).AddMinutes(-5)
            } -MaxEvents 10 -ErrorAction SilentlyContinue |
            Where-Object {
                $_.Properties.Count -ge 2 -and
                ($_.Properties[1].Value -eq $info.Username -or $_.Properties[2].Value -eq $info.Username)
            } | Select-Object -First 1

            if ($unlockEvts) {
                $info.LogonType = 'Unlock (Type 7)'
            } else {
                $info.LogonType = 'Unlock (Type 7)'
            }
        } else {
            # Event 4624 = Successful Logon; LogonType is Properties[8]
            # Filter to interactive-class types (2, 10, 11) to avoid picking up
            # background service/batch logons that fire around the same time.
            $loginEvts = Get-WinEvent -FilterHashtable @{
                LogName   = 'Security'
                Id        = 4624
                StartTime = (Get-Date).AddMinutes(-5)
            } -MaxEvents 50 -ErrorAction Stop

            # First pass: prefer events matching the active username AND an interactive type
            $interactiveTypes = @(2, 10, 11)
            $evt = $loginEvts | Where-Object {
                $_.Properties.Count -ge 9 -and
                $_.Properties[5].Value -eq $info.Username -and
                $interactiveTypes -contains [int]$_.Properties[8].Value
            } | Select-Object -First 1

            # Second pass: any logon for this user (could be network, RDP, etc.)
            if (-not $evt) {
                $evt = $loginEvts | Where-Object {
                    $_.Properties.Count -ge 9 -and
                    $_.Properties[5].Value -eq $info.Username -and
                    [int]$_.Properties[8].Value -notin @(0, 4, 5)   # exclude Batch/Service/Unknown
                } | Select-Object -First 1
            }

            # Final fallback: any 4624 for this user
            if (-not $evt) {
                $evt = $loginEvts | Where-Object {
                    $_.Properties.Count -ge 9 -and
                    $_.Properties[5].Value -eq $info.Username
                } | Select-Object -First 1
            }

            if ($evt -and $evt.Properties.Count -ge 9) {
                $typeNum  = [int]$evt.Properties[8].Value
                $typeName = if ($logonTypeNames.ContainsKey($typeNum)) { $logonTypeNames[$typeNum] } else { 'Unknown' }
                $info.LogonType = "$typeName (Type $typeNum)"
            }
        }
    } catch {
        Write-Log DEBUG "Logon type detection failed: $_"
    }

    return $info
}


# ============================================================
#  SECTION 11 - SCREENSHOT CAPTURE
# ============================================================

function Invoke-ScreenshotCapture {
    <#
    Captures the primary display and saves it as a PNG in the temp folder.
    Returns the file path on success, or $null on failure.
    If CaptureScreenshot is disabled in config, returns $null immediately.
    #>
    if (-not $Script:Config.CaptureScreenshot) { return $null }

    $outPath = Join-Path $Script:Paths.TempDir "screenshot_$(Get-Date -Format 'yyyyMMddHHmmss').png"
    try {
        Add-Type -AssemblyName System.Windows.Forms, System.Drawing -ErrorAction Stop

        $screen  = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
        $bitmap  = New-Object System.Drawing.Bitmap($screen.Width, $screen.Height)
        $graphic = [System.Drawing.Graphics]::FromImage($bitmap)
        $graphic.CopyFromScreen($screen.Location, [System.Drawing.Point]::Empty, $screen.Size)
        $bitmap.Save($outPath, [System.Drawing.Imaging.ImageFormat]::Png)
        $graphic.Dispose()
        $bitmap.Dispose()

        Write-Log SUCCESS "Screenshot saved: $outPath" "system"
        return $outPath
    } catch {
        Write-Log WARNING "Screenshot capture failed: $_" "system"
        return $null
    }
}


# ============================================================
#  SECTION 12 - WEBCAM SNAPSHOT (optional)
# ============================================================

function Test-WebcamPresent {
    <#
    Quickly checks whether at least one imaging device (webcam / camera) is
    reported by Win32_PnPEntity.  Returns $true / $false.
    Does NOT initialise or open the device.
    #>
    try {
        $cams = @(Get-CimInstance -ClassName Win32_PnPEntity -ErrorAction Stop |
                  Where-Object {
                      $_.PNPClass -eq 'Camera' -or
                      $_.PNPClass -eq 'Image'  -or
                      ($_.Name -match 'webcam|camera|video capture|imaging' -and
                       $_.Status -eq 'OK')
                  })
        if ($cams.Count -gt 0) {
            Write-Log INFO "Webcam detected: $($cams[0].Name)" "webcam"
            return $true
        }
        Write-Log INFO "No webcam/imaging device found via Win32_PnPEntity." "webcam"
        return $false
    } catch {
        Write-Log WARNING "Webcam presence check failed: $_" "webcam"
        return $false
    }
}

function Invoke-WebcamCapture {
    <#
    .SYNOPSIS
        Captures one still image from the first available webcam and returns
        the saved file path on success, or $null on any failure.

    .DESCRIPTION
        Controlled entirely by $Script:Config.EnableWebcamSnapshot.
        When $false (the default), the function returns $null immediately
        without touching any hardware.

        When $true the function:
          1. Confirms a webcam is present via Win32_PnPEntity (fast, no device open).
          2. Runs the actual capture inside a background job with a hard timeout
             so a frozen / busy device cannot hang the main script.
          3. Tries THREE independent capture methods in priority order:
               Method A - DirectShow via OpenCvSharp (if DLL present in C:\Scripts\lib)
               Method B - Windows.Media.Capture WinRT (Windows 10/11, reflection-based)
               Method C - Windows.Graphics.Capture / DXGI snapshot fallback
             The job returns the first method that succeeds.
          4. Verifies the output file is non-empty before returning its path.
          5. Logs every outcome (detected / captured / failed / denied / timeout)
             to the dedicated webcam log ($Script:Paths.WebcamLog) as well as the
             system log.

        All webcam resources (COM objects, streams, capture handles) are
        released inside the job before it exits so the camera is never left
        open after the function returns.

    .OUTPUTS
        [string] Absolute path to the JPEG, or $null.

    .NOTES
        Requires: Windows 10/11, PowerShell 5.1+
        The file is NOT deleted here; caller (Start-LoginNotificationFlow) owns
        the lifecycle and removes the file only after confirmed delivery.
    #>

    # ---- Guard: feature disabled ----
    if (-not $Script:Config.EnableWebcamSnapshot) {
        Write-Log INFO "Webcam snapshot is disabled (EnableWebcamSnapshot = false)." "webcam"
        return $null
    }

    # ---- Guard: no hardware ----
    if (-not (Test-WebcamPresent)) {
        Write-Log WARNING "Webcam snapshot skipped: no imaging device detected." "webcam"
        return $null
    }

    # Build a unique filename: webcam_<username>_<timestamp>.jpg
    $safeUser = ($env:USERNAME -replace '[^A-Za-z0-9_-]', '_')
    $stamp    = Get-Date -Format 'yyyyMMddHHmmss'
    $prefix   = $Script:Config.WebcamFilenamePrefix
    $outPath  = Join-Path $Script:Paths.TempDir "${prefix}_${safeUser}_${stamp}.jpg"
    $timeout  = $Script:Config.WebcamTimeoutSeconds

    Write-Log INFO "Webcam capture starting (timeout=${timeout}s, output=$outPath)..." "webcam"

    # ---- Write capture helper script to disk and run as subprocess ----------
    #
    # ROOT CAUSE OF Start-Job FAILURES:
    #   Background jobs have no interactive user session, no STA COM apartment,
    #   and no video device access (Session 0 isolation). DirectShow, WinRT
    #   MediaCapture, and OpenCV all need the calling process to be in the
    #   interactive user session. Fix: write the capture logic to a temp .ps1
    #   and run it via Start-Process (direct) or a one-shot scheduled task
    #   (when running as SYSTEM) so it runs in the user's real session.
    # -------------------------------------------------------------------------

    $resultFile   = Join-Path $Script:Paths.TempDir "wc_result_${stamp}.txt"
    $helperScript = Join-Path $Script:Paths.TempDir "wc_helper_${stamp}.ps1"

    # Build helper script via here-string (avoids quote-nesting hell in string arrays)
    # $outPath and $resultFile are baked in at runtime via -replace on the template.
    $helperTemplate = @'
$outPath    = 'PLACEHOLDER_OUT'
$resultFile = 'PLACEHOLDER_RES'

function Write-Result { param($s) $s | Set-Content $resultFile -Encoding UTF8 -Force }

# ============================================================
# METHOD 1: FFmpeg (fastest, if available)
# ============================================================
function TryFFmpeg { param($p)
    try {
        $ff = $null
        $ffCmd = Get-Command 'ffmpeg' -ErrorAction SilentlyContinue
        $candidates = @(
            $(if ($ffCmd) { $ffCmd.Source }),
            'C:\Scripts\lib\ffmpeg\bin\ffmpeg.exe',
            'C:\ffmpeg\bin\ffmpeg.exe',
            "$env:ProgramFiles\ffmpeg\bin\ffmpeg.exe",
            "$env:LOCALAPPDATA\Microsoft\WinGet\Links\ffmpeg.exe"
        )
        Get-ChildItem "$env:LOCALAPPDATA\Microsoft\WinGet\Packages" -Recurse -Filter ffmpeg.exe -EA SilentlyContinue |
            ForEach-Object { $candidates += $_.FullName }
        foreach ($c in $candidates) { if ($c -and (Test-Path $c -EA SilentlyContinue)) { $ff = $c; break } }
        if (-not $ff) { return 'SKIP:FFmpeg:ffmpeg.exe not found' }
        $errF = "$env:TEMP\wc_ff_$PID.txt"
        foreach ($args in @(
            "-y -f dshow -i video=0 -vframes 1 -q:v 2 `"$p`"",
            "-y -f msmf -i 0 -vframes 1 -q:v 2 `"$p`"",
            "-y -f vfwcap -i 0 -vframes 1 -q:v 2 `"$p`""
        )) {
            $pr = Start-Process $ff $args -NoNewWindow -PassThru -RedirectStandardError $errF -Wait -EA SilentlyContinue
            if ($pr -and $pr.ExitCode -eq 0 -and (Test-Path $p) -and (Get-Item $p).Length -gt 0) {
                Remove-Item $errF -Force -EA 0; return "OK:FFmpeg:$p"
            }
        }
        Remove-Item $errF -Force -EA 0
        return 'FAIL:FFmpeg:All backends failed'
    } catch { return "FAIL:FFmpeg:$_" }
}

# ============================================================
# METHOD 2: C# DirectShow via AVI capture (no WinMD needed)
# ============================================================
function TryDirectShowCS { param($p)
    try {
        $src = @"
using System;
using System.Drawing;
using System.Drawing.Imaging;
using System.Runtime.InteropServices;
using System.Threading;

public static class DsCap {
    [ComImport, Guid("5B6D099B-F83D-4B47-813F-BC6E3D6778DB"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface ICreateDevEnum { int CreateClassEnumerator([In] ref Guid clsidDeviceClass, out IEnumMoniker ppEnumMoniker, int dwFlags); }
    [ComImport, Guid("55272A00-42CB-11CE-8135-00AA004BB851"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface IEnumMoniker { int Next(int celt, [Out, MarshalAs(UnmanagedType.LPArray, SizeParamIndex=0)] IMoniker[] rgelt, IntPtr pceltFetched); int Skip(int celt); int Reset(); int Clone(out IEnumMoniker ppenum); }
    [ComImport, Guid("0000000F-0000-0000-C000-000000000046"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface IMoniker { void a(); void b(); void c(); void d(); void e(); void f(); void g(); void h(); void i(); void j(); void k();
        void BindToObject([In] IntPtr pbc, [In] IMoniker pmkToLeft, [In] ref Guid riidResult, [Out, MarshalAs(UnmanagedType.IUnknown)] out object ppvResult);
        void l(); }

    [DllImport("ole32.dll")] static extern int CoCreateInstance([In] ref Guid rclsid,[MarshalAs(UnmanagedType.IUnknown)] object pUnkOuter,int dwClsContext,[In] ref Guid riid,[MarshalAs(UnmanagedType.IUnknown)] out object ppv);

    public static string Capture(string outPath) {
        try {
            // Use WIA COM as a simpler path
            Type wiaType = Type.GetTypeFromProgID("WIA.DeviceManager");
            if (wiaType == null) return "SKIP:DirectShowCS:WIA not available";
            dynamic wia = Activator.CreateInstance(wiaType);
            dynamic infos = wia.DeviceInfos;
            if (infos.Count == 0) return "SKIP:DirectShowCS:No WIA devices";
            dynamic devInfo = null;
            for (int i = 1; i <= infos.Count; i++) {
                dynamic di = infos.Item(i);
                if ((int)di.Type == 2) { devInfo = di; break; }
            }
            if (devInfo == null) devInfo = infos.Item(1);
            dynamic device = devInfo.Connect();
            if (device.Items.Count == 0) return "FAIL:DirectShowCS:WIA device has no items";
            string jpegFmtId = "{B96B3CAE-0728-11D3-9D7B-0000F81EF32E}";
            dynamic img = device.Items.Item(1).Transfer(jpegFmtId);
            img.SaveFile(outPath);
            System.IO.FileInfo fi = new System.IO.FileInfo(outPath);
            if (fi.Exists && fi.Length > 0) return "OK:DirectShowCS(WIA):" + outPath;
            return "FAIL:DirectShowCS:WIA saved empty file";
        } catch (Exception ex) { return "FAIL:DirectShowCS:" + ex.Message; }
    }
}
"@
        Add-Type -TypeDefinition $src -ReferencedAssemblies @('System.Drawing','System.Runtime.InteropServices') -Language CSharp -ErrorAction Stop
        return [DsCap]::Capture($p)
    } catch { return "FAIL:DirectShowCS:$_" }
}

# ============================================================
# METHOD 3: PowerShell + Windows.Media.Capture via reflection
# (avoids loading .winmd files directly)
# ============================================================
function TryWinRTReflection { param($p)
    try {
        # Load WinRT interop without referencing .winmd directly
        [Windows.Media.Capture.MediaCapture, Windows.Media.Capture, ContentType=WindowsRuntime] | Out-Null
        $mc = [Windows.Media.Capture.MediaCapture]::new()

        # Use a job to avoid blocking and to get STA context
        $job = Start-Job -ScriptBlock {
            param($outPath)
            try {
                Add-Type -AssemblyName System.Runtime.WindowsRuntime -EA Stop
                [Windows.Media.Capture.MediaCapture, Windows.Media.Capture, ContentType=WindowsRuntime] | Out-Null
                $mc = [Windows.Media.Capture.MediaCapture]::new()
                $initTask = $mc.InitializeAsync()
                $initTask.AsTask().Wait(5000)
                [Windows.Media.MediaProperties.ImageEncodingProperties, Windows.Media.MediaProperties, ContentType=WindowsRuntime] | Out-Null
                $enc = [Windows.Media.MediaProperties.ImageEncodingProperties]::CreateJpeg()
                $llTask = $mc.PrepareLowLagPhotoCaptureAsync($enc)
                $llTask.AsTask().Wait(5000)
                $ll = $llTask.AsTask().Result
                $phTask = $ll.CaptureAsync()
                $phTask.AsTask().Wait(5000)
                $ph = $phTask.AsTask().Result
                $st = $ph.Frame.CloneStream()
                if ($st.Size -eq 0) { return "FAIL:WinRTReflection:Empty frame" }
                $buf = New-Object byte[] $st.Size
                $dr = [Windows.Storage.Streams.DataReader, Windows.Storage.Streams, ContentType=WindowsRuntime]::new($st)
                $dr.LoadAsync([uint32]$st.Size).AsTask().Wait(3000)
                $dr.ReadBytes($buf)
                [System.IO.File]::WriteAllBytes($outPath, $buf)
                $ll.FinishAsync().AsTask().Wait(2000)
                return "OK:WinRTReflection:$outPath"
            } catch { return "FAIL:WinRTReflection:$_" }
        } -ArgumentList $p
        $done = Wait-Job $job -Timeout 25
        $result = if ($done) { Receive-Job $job } else { "FAIL:WinRTReflection:Job timed out" }
        Remove-Job $job -Force -EA 0
        return $result
    } catch { return "FAIL:WinRTReflection:$_" }
}

# ============================================================
# METHOD 4: Python + OpenCV
# ============================================================
function TryPythonOpenCV { param($p)
    try {
        $py = $null
        foreach ($c in @('python','python3','py')) {
            $cmd = Get-Command $c -EA SilentlyContinue
            if ($cmd) { $py = $cmd.Source; break }
        }
        if (-not $py) { return 'SKIP:PythonOpenCV:python not found' }
        $chk = & $py -c "import cv2; print('OK')" 2>&1
        if ($LASTEXITCODE -ne 0) { return 'SKIP:PythonOpenCV:cv2 not installed' }
        # Write python script to temp file - avoids all escaping issues
        $tmp = "$env:TEMP\wc_cv2_$PID.py"
        $pyCode = @"
import cv2, sys, time
for idx in range(4):
    try:
        cap = cv2.VideoCapture(idx, cv2.CAP_DSHOW)
        if not cap.isOpened():
            cap.release()
            continue
        for _ in range(5):
            ret, frame = cap.read()
            if ret and frame is not None:
                break
            time.sleep(0.1)
        cap.release()
        if ret and frame is not None:
            cv2.imwrite(sys.argv[1], frame)
            print('OK')
            sys.exit(0)
    except Exception as e:
        pass
print('FAIL:no working camera')
sys.exit(1)
"@
        [IO.File]::WriteAllText($tmp, $pyCode, [Text.Encoding]::UTF8)
        $out = & $py $tmp $p 2>&1
        Remove-Item $tmp -Force -EA 0
        $s = ($out | Out-String).Trim()
        if ($s -like '*OK*' -and (Test-Path $p) -and (Get-Item $p).Length -gt 0) { return "OK:PythonOpenCV:$p" }
        return "FAIL:PythonOpenCV:$s"
    } catch { return "FAIL:PythonOpenCV:$_" }
}

# ============================================================
# METHOD 5: AForge.NET (DLLs in C:\Scripts\lib)
# ============================================================
function TryAForge { param($p)
    try {
        $d1 = 'C:\Scripts\lib\AForge.Video.dll'
        $d2 = 'C:\Scripts\lib\AForge.Video.DirectShow.dll'
        if (-not (Test-Path $d1) -or -not (Test-Path $d2)) { return 'SKIP:AForge:DLLs not in C:\Scripts\lib' }
        Add-Type -Path $d1 -EA Stop; Add-Type -Path $d2 -EA Stop
        Add-Type -AssemblyName System.Drawing
        $devs = [AForge.Video.DirectShow.FilterInfoCollection]::new([AForge.Video.DirectShow.FilterCategory]::VideoInputDevice)
        if ($devs.Count -eq 0) { return 'SKIP:AForge:No DirectShow devices' }
        $script:af_got = $false; $script:af_bmp = $null
        $src = [AForge.Video.DirectShow.VideoCaptureDevice]::new($devs[0].MonikerString)
        $h = [AForge.Video.NewFrameEventHandler]{ param($s,$e)
            if (-not $script:af_got) { $script:af_bmp = $e.Frame.Clone(); $script:af_got = $true; $s.SignalToStop() } }
        $src.add_NewFrame($h); $src.Start()
        $w = 0; while (-not $script:af_got -and $w -lt 8000) { Start-Sleep -Milliseconds 100; $w += 100 }
        $src.SignalToStop(); $src.WaitForStop(); $src.remove_NewFrame($h)
        if ($script:af_bmp) {
            $script:af_bmp.Save($p, [System.Drawing.Imaging.ImageFormat]::Jpeg)
            $script:af_bmp.Dispose(); return "OK:AForge:$p"
        }
        return 'FAIL:AForge:No frame in 8s'
    } catch { return "FAIL:AForge:$_" }
}

# ---- Dispatcher ----
$attempts = [Collections.Generic.List[string]]::new()
foreach ($fn in @('TryFFmpeg','TryDirectShowCS','TryWinRTReflection','TryPythonOpenCV','TryAForge')) {
    try { $r = & $fn -p $outPath } catch { $r = "FAIL:${fn}:$_" }
    $attempts.Add($r) | Out-Null
    if ($r -like 'OK:*')     { Write-Result $r; exit 0 }
    if ($r -like 'DENIED:*') { Write-Result $r; exit 2 }
}
Write-Result "FAIL:AllMethodsFailed:[$($attempts -join ' | ')]"
exit 1
'@

    # Substitute the actual runtime paths into the template (single-quoted here-string
    # means NO variable expansion occurred above — we do it safely here via -replace)
    $helperContent = $helperTemplate `
        -replace 'PLACEHOLDER_OUT', ($outPath    -replace "'", "''") `
        -replace 'PLACEHOLDER_RES', ($resultFile -replace "'", "''")

    try {
        [System.IO.File]::WriteAllText($helperScript, $helperContent, [System.Text.Encoding]::UTF8)
    } catch {
        Write-Log WARNING "Could not write webcam helper script: $_" "webcam"
        return $null
    }


    # ---- Determine execution context: direct vs scheduled task (SYSTEM) -----
    $currentSid   = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $systemSid    = 'S-1-5-18'
    $isSYSTEM     = ($currentSid -eq $systemSid)
    $activeUser   = Get-ActiveUsername
    $taskName     = "WcCap_$stamp"
    $procToWait   = $null
    $usedTask     = $false

    if ($isSYSTEM) {
        Write-Log INFO "Running as SYSTEM — launching webcam helper via scheduled task (user=$activeUser)." "webcam"
        try {
            $action  = New-ScheduledTaskAction -Execute 'powershell.exe' `
                           -Argument "-NonInteractive -ExecutionPolicy Bypass -File `"$helperScript`""
            $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddSeconds(3)
            $prin    = New-ScheduledTaskPrincipal -UserId $activeUser -LogonType Interactive -RunLevel Limited
            Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger `
                                   -Principal $prin -Force -ErrorAction Stop | Out-Null
            Start-ScheduledTask -TaskName $taskName -ErrorAction Stop
            $usedTask = $true
            Write-Log INFO "Scheduled task '$taskName' started for user '$activeUser'." "webcam"
        } catch {
            Write-Log WARNING "Scheduled task launch failed: $_ — falling back to direct Start-Process." "webcam"
        }
    }

    if (-not $usedTask) {
        Write-Log INFO "Launching webcam helper as current user." "webcam"
        try {
            $procToWait = Start-Process -FilePath 'powershell.exe' `
                -ArgumentList "-NonInteractive -ExecutionPolicy Bypass -File `"$helperScript`"" `
                -NoNewWindow -PassThru -ErrorAction Stop
        } catch {
            Write-Log WARNING "Failed to start webcam helper process: $_" "webcam"
            Remove-Item $helperScript -Force -ErrorAction SilentlyContinue
            return $null
        }
    }

    # ---- Poll for result file ------------------------------------------------
    $deadline = (Get-Date).AddSeconds($timeout)
    $result   = $null
    while ((Get-Date) -lt $deadline) {
        if (Test-Path $resultFile) {
            Start-Sleep -Milliseconds 200   # let the file fully flush
            $result = (Get-Content $resultFile -Raw -Encoding UTF8 -ErrorAction SilentlyContinue)
            if ($result) { $result = $result.Trim() }
            if (-not [string]::IsNullOrWhiteSpace($result)) { break }
        }
        Start-Sleep -Milliseconds 500
    }

    # ---- Cleanup --------------------------------------------------------------
    if ($usedTask) {
        try { Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue } catch { }
    }
    if ($procToWait -and -not $procToWait.HasExited) {
        try { $procToWait.Kill() } catch { }
    }
    Remove-Item $helperScript -Force -ErrorAction SilentlyContinue
    Remove-Item $resultFile   -Force -ErrorAction SilentlyContinue

    if ([string]::IsNullOrWhiteSpace($result)) {
        $result = "FAIL:Timeout:No result produced within ${timeout}s"
    }

    # $result now holds the same OK:/FAIL:/DENIED:/SKIP: string the old job produced


    # ---- Interpret result -------------------------------------------------
    if ([string]::IsNullOrWhiteSpace($result)) {
        Write-Log WARNING "Webcam job returned no output." "webcam"
        return $null
    }

    if ($result -like 'OK:*') {
        # Extract path (last colon-delimited segment)
        $path = ($result -split ':')[-1]
        # Re-assemble if the path contained colons (drive letter)
        if ($path.Length -le 3) {
            $parts = $result -split ':'
            $path  = ($parts[-2] + ':' + $parts[-1])
        }
        if (Test-Path $path) {
            $sizeB = (Get-Item $path).Length
            if ($sizeB -gt 0) {
                $method = ($result -replace '^OK:', '') -replace ":$([regex]::Escape($path))$", ''
                Write-Log SUCCESS "Webcam image captured via $method (${sizeB} bytes): $path" "webcam"
                return $path
            }
            # Empty file - treat as failure
            Remove-Item $path -Force -ErrorAction SilentlyContinue
            Write-Log WARNING "Webcam image was empty (0 bytes). Capture failed." "webcam"
            return $null
        }
        Write-Log WARNING "Webcam job reported success but file not found: $path" "webcam"
        return $null
    }

    if ($result -like 'DENIED:*') {
        Write-Log WARNING "Webcam access denied: $($result -replace '^DENIED:','')" "webcam"
        Write-Log INFO "Tip: Enable camera access in Settings > Privacy > Camera." "webcam"
        return $null
    }

    if ($result -like 'SKIP:*') {
        Write-Log INFO "Webcam capture skipped: $($result -replace '^SKIP:','')" "webcam"
        return $null
    }

    Write-Log WARNING "Webcam capture failed: $result" "webcam"
    return $null
}

function Remove-WebcamFile {
    <#
    Securely removes a webcam temp file.
    Overwrites with zeros before deleting to prevent trivial file-recovery.
    Silently succeeds if the file does not exist.
    #>
    param([string] $Path)
    if (-not $Path -or -not (Test-Path $Path)) { return }
    try {
        # Overwrite with zeros (single pass - sufficient for non-classified data)
        $len   = (Get-Item $Path).Length
        $zeros = New-Object byte[] ([math]::Min($len, 1MB))
        $fs    = [System.IO.File]::OpenWrite($Path)
        $written = 0
        while ($written -lt $len) {
            $chunk = [math]::Min($zeros.Length, $len - $written)
            $fs.Write($zeros, 0, $chunk)
            $written += $chunk
        }
        $fs.Close()
        Remove-Item $Path -Force -ErrorAction Stop
        Write-Log INFO "Webcam temp file securely deleted: $Path" "webcam"
    } catch {
        Write-Log WARNING "Could not delete webcam temp file $Path : $_" "webcam"
    }
}

# ============================================================
#  SECTION 13 - HTML EMAIL TEMPLATES
# ============================================================

function Get-HtmlEmailShell {
    <#
    Returns the outer HTML shell (doctype, head with CSS, header banner, footer).
    Parameters:
      $Title      - text shown in the coloured header banner
      $AccentHex  - 6-digit hex colour for the banner and accents (no #)
      $IconChar   - a simple ASCII/HTML entity icon shown in the banner
      $InnerHtml  - the pre-built card rows to inject into the body
    #>
    param(
        [string] $Title,
        [string] $AccentHex,
        [string] $IconChar,
        [string] $InnerHtml,
        [string] $FooterHost,
        [string] $FooterDate
    )

    return @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>$Title</title>
<style>
  /* ---- Reset ---- */
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    font-family: 'Segoe UI', Arial, sans-serif;
    background: #f0f2f5;
    color: #1a1a2e;
    padding: 32px 16px;
  }
  /* ---- Outer wrapper ---- */
  .wrapper {
    max-width: 640px;
    margin: 0 auto;
  }
  /* ---- Header banner ---- */
  .banner {
    background: linear-gradient(135deg, #$AccentHex 0%, #1a1a2e 100%);
    border-radius: 12px 12px 0 0;
    padding: 32px 28px 24px;
    text-align: center;
    color: #ffffff;
  }
  .banner-icon {
    font-size: 44px;
    line-height: 1;
    margin-bottom: 10px;
  }
  .banner-title {
    font-size: 22px;
    font-weight: 700;
    letter-spacing: 0.5px;
    text-transform: uppercase;
    margin-bottom: 4px;
  }
  .banner-sub {
    font-size: 12px;
    opacity: 0.75;
    letter-spacing: 1.5px;
    text-transform: uppercase;
  }
  /* ---- Card body ---- */
  .card {
    background: #ffffff;
    padding: 28px 28px 20px;
    border-left: 1px solid #e2e8f0;
    border-right: 1px solid #e2e8f0;
  }
  /* ---- Section heading ---- */
  .section-heading {
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 2px;
    text-transform: uppercase;
    color: #$AccentHex;
    padding: 20px 0 8px;
    border-bottom: 2px solid #$AccentHex;
    margin-bottom: 14px;
    margin-top: 4px;
  }
  .section-heading:first-child { padding-top: 4px; }
  /* ---- Key-value rows ---- */
  .kv-table {
    width: 100%;
    border-collapse: collapse;
    margin-bottom: 6px;
  }
  .kv-table tr { border-bottom: 1px solid #f1f5f9; }
  .kv-table tr:last-child { border-bottom: none; }
  .kv-table td {
    padding: 9px 6px;
    font-size: 13.5px;
    vertical-align: top;
    line-height: 1.4;
  }
  .kv-label {
    color: #64748b;
    font-weight: 600;
    width: 38%;
    white-space: nowrap;
  }
  .kv-value {
    color: #1e293b;
    word-break: break-all;
  }
  /* ---- Status badge ---- */
  .badge {
    display: inline-block;
    padding: 3px 10px;
    border-radius: 20px;
    font-size: 11px;
    font-weight: 700;
    letter-spacing: 0.5px;
    text-transform: uppercase;
  }
  .badge-green  { background: #dcfce7; color: #166534; }
  .badge-red    { background: #fee2e2; color: #991b1b; }
  .badge-orange { background: #ffedd5; color: #9a3412; }
  .badge-blue   { background: #dbeafe; color: #1e40af; }
  .badge-purple { background: #ede9fe; color: #6d28d9; }
  /* ---- Change list ---- */
  .change-list {
    list-style: none;
    padding: 0;
    margin: 0 0 6px;
  }
  .change-list li {
    padding: 8px 12px;
    font-size: 13px;
    border-left: 3px solid #$AccentHex;
    background: #f8fafc;
    margin-bottom: 6px;
    border-radius: 0 6px 6px 0;
    color: #1e293b;
  }
  /* ---- Footer ---- */
  .footer {
    background: #1a1a2e;
    border-radius: 0 0 12px 12px;
    padding: 16px 28px;
    text-align: center;
    color: #94a3b8;
    font-size: 11px;
    letter-spacing: 0.3px;
    line-height: 1.8;
  }
  .footer a { color: #7dd3fc; text-decoration: none; }
  /* ---- Divider ---- */
  .divider {
    height: 1px;
    background: #e2e8f0;
    margin: 6px 0 18px;
  }
  /* ---- Timestamp chip ---- */
  .timestamp {
    display: inline-block;
    background: #f1f5f9;
    border: 1px solid #e2e8f0;
    border-radius: 6px;
    padding: 5px 14px;
    font-size: 12px;
    color: #475569;
    margin-top: 18px;
    margin-bottom: 4px;
  }
  /* ---- Webcam snapshot card ---- */
  .webcam-card {
    margin: 18px 0 6px;
    border-radius: 10px;
    overflow: hidden;
    border: 2px solid #e2e8f0;
    background: #f8fafc;
  }
  .webcam-header {
    background: #1e293b;
    padding: 8px 14px;
    display: flex;
    align-items: center;
    gap: 8px;
  }
  .webcam-header-dot {
    width: 10px; height: 10px;
    border-radius: 50%;
    background: #22c55e;
    display: inline-block;
    box-shadow: 0 0 0 2px #16a34a44;
  }
  .webcam-header-label {
    font-size: 11px;
    font-weight: 700;
    color: #94a3b8;
    letter-spacing: 1.5px;
    text-transform: uppercase;
  }
  .webcam-header-time {
    font-size: 10px;
    color: #64748b;
    margin-left: auto;
  }
  .webcam-img-wrap {
    text-align: center;
    padding: 12px;
    background: #0f172a;
  }
  .webcam-img-wrap img {
    max-width: 100%;
    max-height: 260px;
    border-radius: 6px;
    border: 1px solid #334155;
    display: block;
    margin: 0 auto;
    object-fit: cover;
  }
  .webcam-meta {
    padding: 10px 14px;
    font-size: 11.5px;
    color: #475569;
    border-top: 1px solid #e2e8f0;
    display: flex;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 4px;
  }
  .webcam-meta span { white-space: nowrap; }
  /* unavailable state */
  .webcam-unavail {
    margin: 18px 0 6px;
    border: 1px dashed #cbd5e1;
    border-radius: 10px;
    padding: 18px;
    text-align: center;
    background: #f8fafc;
    color: #94a3b8;
    font-size: 13px;
  }
  .webcam-unavail .wu-icon { font-size: 30px; margin-bottom: 6px; }
  .webcam-unavail .wu-title { font-weight: 700; color: #64748b; margin-bottom: 4px; }
  .webcam-unavail .wu-detail { font-size: 12px; color: #94a3b8; }
</style>
</head>
<body>
<div class="wrapper">

  <!-- Banner -->
  <div class="banner">
    <div class="banner-icon">$IconChar</div>
    <div class="banner-title">$Title</div>
    <div class="banner-sub">Windows Security Monitor &bull; SentinelGuard </div>
  </div>

  <!-- Card -->
  <div class="card">
$InnerHtml
    <div class="timestamp">&#128336; Generated: $FooterDate</div>
  </div>

  <!-- Footer -->
  <div class="footer">
    Automated alert from <strong>$FooterHost</strong> &mdash; SentinelGuard <br>
    This message was generated by your Windows Security Monitor.<br>
    Do not reply to this email.
  </div>

</div>
</body>
</html>
"@
}

# Helper: emit a single section heading
function Get-HtmlSectionHeading { param([string]$Text)
    return "    <div class=`"section-heading`">$Text</div>`n"
}

# Helper: emit a key-value table from an ordered list of label/value pairs
function Get-HtmlKvTable {
    param([System.Collections.Specialized.OrderedDictionary] $Rows)
    $html  = "    <table class=`"kv-table`">`n"
    foreach ($key in $Rows.Keys) {
        $val  = if ($null -eq $Rows[$key] -or $Rows[$key] -eq '') { '<span style="color:#94a3b8">N/A</span>' } else { [System.Net.WebUtility]::HtmlEncode($Rows[$key]) }
        $html += "      <tr><td class=`"kv-label`">$key</td><td class=`"kv-value`">$val</td></tr>`n"
    }
    $html += "    </table>`n"
    return $html
}

# Helper: badge
function Get-HtmlBadge { param([string]$Text, [string]$Class = 'badge-blue')
    return "<span class=`"badge $Class`">$Text</span>"
}

# Helper: convert an image file to a Base64 data-URI string
# Returns $null silently if the file is missing or unreadable.
function Convert-ImageToBase64 {
    param(
        [string] $FilePath,
        [string] $MimeType = 'image/jpeg'
    )
    try {
        if (-not $FilePath -or -not (Test-Path $FilePath)) { return $null }
        $bytes  = [System.IO.File]::ReadAllBytes($FilePath)
        if ($bytes.Length -eq 0)                           { return $null }
        $b64    = [Convert]::ToBase64String($bytes)
        return "data:$MimeType;base64,$b64"
    } catch {
        Write-Log WARNING "Base64 conversion failed for ${FilePath}: $_" "webcam"
        return $null
    }
}

# ============================================================
#  Build-LoginEmailBody  (HTML)
# ============================================================

function Build-LoginEmailBody {
    param(
        [hashtable] $Info,
        [hashtable] $WebcamInfo      = $null,   # Optional: webcam capture metadata
        [string]    $WebcamImagePath = $null    # Path to webcam JPEG - embedded inline as Base64
    )

    $isUnlock   = ($Info.EventType -eq 'Unlock')
    $accent     = if ($isUnlock) { '0ea5e9' } else { '16a34a' }
    $icon       = if ($isUnlock) { '&#128275;' } else { '&#128994;' }   # lock-open / green circle
    $title      = if ($isUnlock) { 'Workstation Unlocked' } else { 'Successful Login' }
    $statusBadge = Get-HtmlBadge -Text 'Authenticated' -Class 'badge-green'

    $loginRows = [ordered]@{
        'User'         = $Info.Username
        'Computer'     = $Info.ComputerName
        'Hostname'     = $Info.Hostname
        'Session ID'   = $Info.SessionId
        'Logon Type'   = $Info.LogonType
        'Status'       = '__STATUS_BADGE__'
        'Date'         = $Info.Date
        'Time'         = "$($Info.Time) ($($Info.Timezone))"
    }

    $systemRows = [ordered]@{
        'Windows'  = $Info.WindowsVersion
        'Uptime'   = $Info.Uptime
        'Battery'  = $Info.Battery
    }

    $networkRows = [ordered]@{
        'Local IP'    = $Info.LocalIP
        'Public IP'   = $Info.PublicIP
        'Wi-Fi SSID'  = $Info.WiFiSSID
        'Internet'    = $Info.InternetStatus
    }

    # ---- Build inline webcam HTML block ----
    $webcamHtml = ''
    if ($null -ne $WebcamInfo) {
        $wStatus = $WebcamInfo.Status
        $capTime = if ($WebcamInfo.CaptureTime) { $WebcamInfo.CaptureTime } else { 'N/A' }
        $wUser   = if ($WebcamInfo.Username)    { $WebcamInfo.Username }    else { 'N/A' }
        $wComp   = if ($WebcamInfo.ComputerName){ $WebcamInfo.ComputerName} else { 'N/A' }
        $wFile   = if ($WebcamInfo.FileName)    { $WebcamInfo.FileName }    else { 'None' }
        $wDetail = if ($WebcamInfo.Detail)      { [System.Net.WebUtility]::HtmlEncode($WebcamInfo.Detail) } else { '' }

        if ($wStatus -eq 'Captured' -and $WebcamImagePath) {
            # Try to embed the image as Base64 data-URI directly in the HTML
            $dataUri = Convert-ImageToBase64 -FilePath $WebcamImagePath -MimeType 'image/jpeg'
            if ($dataUri) {
                $imgTag = "<img src=`"$dataUri`" alt=`"Webcam snapshot - $wUser `@ $wComp`" />"
            } else {
                # Fallback: no inline image but still show the card
                $imgTag = "<p style='color:#64748b;font-size:12px;padding:10px 0;'>Image available as attachment.</p>"
            }
            $webcamHtml = @"
    <div class="section-heading">Webcam Snapshot</div>
    <div class="webcam-card">
      <div class="webcam-header">
        <span class="webcam-header-dot"></span>
        <span class="webcam-header-label">Live Capture</span>
        <span class="webcam-header-time">$capTime</span>
      </div>
      <div class="webcam-img-wrap">$imgTag</div>
      <div class="webcam-meta">
        <span>&#128100; $wUser</span>
        <span>&#128187; $wComp</span>
        <span>&#128206; $wFile</span>
      </div>
    </div>
"@
        } else {
            # No image captured - show the status card
            $wIconNum = switch ($wStatus) {
                'Disabled'     { '128683' }  # no-entry
                'Denied'       { '128274' }  # lock
                'Not Available'{ '128247' }  # camera
                'Timeout'      { '9201'   }  # alarm
                default        { '9888'   }  # warning
            }
            $wDetailLine = if ($wDetail) { "<div class='wu-detail'>$wDetail</div>" } else { '' }
            $webcamHtml = @"
    <div class="section-heading">Webcam Snapshot</div>
    <div class="webcam-unavail">
      <div class="wu-icon">&#$wIconNum;</div>
      <div class="wu-title">$wStatus</div>
      $wDetailLine
    </div>
"@
        }
    }

    $inner  = Get-HtmlSectionHeading 'Login Information'
    $inner += (Get-HtmlKvTable -Rows $loginRows) -replace '__STATUS_BADGE__', $statusBadge
    $inner += Get-HtmlSectionHeading 'System Information'
    $inner += Get-HtmlKvTable -Rows $systemRows
    $inner += Get-HtmlSectionHeading 'Network Information'
    $inner += Get-HtmlKvTable -Rows $networkRows

    # Inject webcam block (heading already embedded inside $webcamHtml)
    if ($webcamHtml) { $inner += $webcamHtml }

    return Get-HtmlEmailShell `
        -Title      $title `
        -AccentHex  $accent `
        -IconChar   $icon `
        -InnerHtml  $inner `
        -FooterHost $Info.ComputerName `
        -FooterDate "$($Info.Date) $($Info.Time)"
}

# ============================================================
#  Build-FailedLoginEmailBody  (HTML)
# ============================================================

function Build-FailedLoginEmailBody {
    param(
        [PSCustomObject] $Record,
        [int]            $AttemptCount,
        [bool]           $IsLockout
    )

    if ($IsLockout) {
        $title  = 'Account Locked Out'
        $accent = 'dc2626'
        $icon   = '&#128274;'
        $badge  = Get-HtmlBadge -Text 'LOCKED' -Class 'badge-red'
    } elseif ($AttemptCount -ge $Script:Config.FailedLoginThreshold) {
        $title  = 'Brute-Force Alert'
        $accent = 'ea580c'
        $icon   = '&#9888;'
        $badge  = Get-HtmlBadge -Text "BRUTE FORCE ($AttemptCount attempts)" -Class 'badge-orange'
    } else {
        $title  = 'Failed Login Attempt'
        $accent = 'dc2626'
        $icon   = '&#9888;'
        $badge  = Get-HtmlBadge -Text 'FAILED' -Class 'badge-red'
    }

    $attemptsText = if ($AttemptCount -gt 0) { "$AttemptCount" } else { 'N/A (Lockout Event)' }

    $eventRows = [ordered]@{
        'Event ID'       = "$($Record.EventId)"
        'Record ID'      = "$($Record.EventRecordId)"
        'Status'         = '__STATUS_BADGE__'
        'Attempts'       = $attemptsText
        'Failure Reason' = if ($Record.PSObject.Properties['FailureReason']) { $Record.FailureReason } else { 'Unknown' }
        'Status Code'    = if ($Record.PSObject.Properties['Status'])        { $Record.Status }        else { 'Unknown' }
        'Sub Status'     = if ($Record.PSObject.Properties['SubStatus'])     { $Record.SubStatus }     else { 'Unknown' }
    }
    $accountRows = [ordered]@{
        'Username'       = $Record.Username
        'Domain'         = $Record.Domain
        'Logon Type'     = $Record.LogonType
        'Auth Package'   = if ($Record.PSObject.Properties['AuthPackage'])   { $Record.AuthPackage }   else { 'Unknown' }
    }
    $sourceRows = [ordered]@{
        'Source IP'      = $Record.SourceIP
        'Workstation'    = $Record.SourceWS
    }
    $sysRows = [ordered]@{
        'Computer'       = if ($Record.PSObject.Properties['ComputerName'] -and $Record.ComputerName) { $Record.ComputerName } else { $env:COMPUTERNAME }
        'Date/Time'      = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
    }

    $inner  = Get-HtmlSectionHeading 'Event Details'
    $inner += (Get-HtmlKvTable -Rows $eventRows) -replace '__STATUS_BADGE__', $badge
    $inner += Get-HtmlSectionHeading 'Account Information'
    $inner += Get-HtmlKvTable -Rows $accountRows
    $inner += Get-HtmlSectionHeading 'Source Information'
    $inner += Get-HtmlKvTable -Rows $sourceRows
    $inner += Get-HtmlSectionHeading 'System Information'
    $inner += Get-HtmlKvTable -Rows $sysRows

    return Get-HtmlEmailShell `
        -Title      $title `
        -AccentHex  $accent `
        -IconChar   $icon `
        -InnerHtml  $inner `
        -FooterHost $env:COMPUTERNAME `
        -FooterDate (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
}

# ============================================================
#  Build-UsbEmailBody  (HTML)
# ============================================================

function Build-UsbEmailBody {
    param([PSCustomObject] $Device)

    $inserted = ($Device.ChangeType -eq 'USBInserted')
    $accent   = if ($inserted) { '7c3aed' } else { '0369a1' }
    $icon     = if ($inserted) { '&#128268;' } else { '&#128247;' }
    $title    = if ($inserted) { 'USB Device Connected' } else { 'USB Device Removed' }
    $badge    = if ($inserted) { Get-HtmlBadge -Text 'Connected' -Class 'badge-purple' } `
                               else { Get-HtmlBadge -Text 'Removed' -Class 'badge-blue' }

    $deviceRows = [ordered]@{
        'Device Name'   = $Device.DeviceName
        'Manufacturer'  = $Device.Manufacturer
        'Model'         = $Device.Model
        'Serial Number' = $Device.SerialNumber
        'Drive Letter'  = $Device.DriveLetter
        'Capacity'      = $Device.Capacity
        'File System'   = $Device.FileSystem
    }
    $eventRows = [ordered]@{
        'Event'       = '__STATUS_BADGE__'
        'Time'        = $Device.EventTime
        'Logged User' = $Device.LoggedUser
        'Computer'    = $Device.ComputerName
    }

    $inner  = Get-HtmlSectionHeading 'Device Information'
    $inner += Get-HtmlKvTable -Rows $deviceRows
    $inner += Get-HtmlSectionHeading 'Event Information'
    $inner += (Get-HtmlKvTable -Rows $eventRows) -replace '__STATUS_BADGE__', $badge

    return Get-HtmlEmailShell `
        -Title      $title `
        -AccentHex  $accent `
        -IconChar   $icon `
        -InnerHtml  $inner `
        -FooterHost $Device.ComputerName `
        -FooterDate $Device.EventTime
}

# ============================================================
#  Build-NetworkEmailBody  (HTML)
# ============================================================

function Build-NetworkEmailBody {
    param($Previous, $Current, [array] $Changes)

    $accent = '0284c7'
    $icon   = '&#127760;'
    $title  = 'Network Configuration Changed'

    # Change list HTML
    $changeHtml = "    <ul class=`"change-list`">`n"
    foreach ($c in $Changes) {
        $changeHtml += "      <li>$([System.Net.WebUtility]::HtmlEncode($c))</li>`n"
    }
    $changeHtml += "    </ul>`n"

    # Adapter renderer scriptblock
    $renderAdapters = {
        param($adapters)
        if (-not $adapters -or @($adapters).Count -eq 0) {
            return "    <p style='color:#94a3b8;font-size:13px;padding:6px 0;'>(none)</p>`n"
        }
        $out = ''
        foreach ($a in $adapters) {
            $vpnBadge = ''
            if ($a.IsVPN) { $vpnBadge = " <span class=`"badge badge-purple`" style=`"font-size:9px`">VPN</span>" }
            $out += "    <p style='font-size:12px;font-weight:700;color:#334155;margin:10px 0 4px;'>$($a.Name)$vpnBadge</p>`n"
            $rows = [ordered]@{
                'IPv4'    = $a.IPv4
                'IPv6'    = $a.IPv6
                'Gateway' = $a.Gateway
                'DNS'     = $a.DNS
                'MAC'     = $a.MAC
            }
            $out += Get-HtmlKvTable -Rows $rows
        }
        return $out
    }

    $currentSummaryRows = [ordered]@{
        'Wi-Fi SSID' = $Current.WifiSSID
        'Public IP'  = $Current.PublicIP
        'Timestamp'  = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
    }
    $previousSummaryRows = [ordered]@{
        'Wi-Fi SSID' = $Previous.WifiSSID
        'Public IP'  = $Previous.PublicIP
        'Timestamp'  = ([datetime]::Parse($Previous.Timestamp).ToString('yyyy-MM-dd HH:mm:ss'))
    }

    $inner  = Get-HtmlSectionHeading "Changes Detected ($($Changes.Count))"
    $inner += $changeHtml
    $inner += Get-HtmlSectionHeading 'Current Network State'
    $inner += Get-HtmlKvTable -Rows $currentSummaryRows
    $inner += "    <p style='font-size:11px;color:#64748b;margin:8px 0 2px;font-weight:600;'>ACTIVE ADAPTERS</p>`n"
    $inner += (& $renderAdapters $Current.Adapters)
    $inner += Get-HtmlSectionHeading 'Previous Network State'
    $inner += Get-HtmlKvTable -Rows $previousSummaryRows
    $inner += "    <p style='font-size:11px;color:#64748b;margin:8px 0 2px;font-weight:600;'>PREVIOUS ADAPTERS</p>`n"
    $inner += (& $renderAdapters $Previous.Adapters)
    $inner += Get-HtmlSectionHeading 'System'
    $inner += Get-HtmlKvTable -Rows ([ordered]@{ 'Computer' = $env:COMPUTERNAME })

    return Get-HtmlEmailShell `
        -Title      $title `
        -AccentHex  $accent `
        -IconChar   $icon `
        -InnerHtml  $inner `
        -FooterHost $env:COMPUTERNAME `
        -FooterDate (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
}


# ============================================================
#  SECTION 15 - USB DEVICE MONITORING
# ============================================================

function Invoke-UsbCheck {
    <#
    Detects USB storage devices by querying Win32_DiskDrive filtered by
    InterfaceType = "USB", then cross-references Win32_LogicalDisk for
    drive letter, capacity, and file system.

    Compares against a simple presence list stored in memory (per run).
    For event-driven notification, call this from a WMI event subscription
    or a scheduled task with -EventType USBInserted / USBRemoved.
    #>
    param([string] $ChangeType = "USBInserted")   # USBInserted or USBRemoved

    Write-Log INFO "USB event detected: $ChangeType" "usb"

    # Enumerate current USB storage devices
    $usbDevices = @()
    try {
        $disks = Get-CimInstance -ClassName Win32_DiskDrive -Filter "InterfaceType='USB'" -ErrorAction Stop
        foreach ($disk in $disks) {
            $driveLetter = "N/A"
            $capacity    = "N/A"
            $fileSystem  = "N/A"

            try {
                # Walk Win32_DiskDrive -> Win32_DiskPartition -> Win32_LogicalDisk
                $parts = Get-CimAssociatedInstance $disk -ResultClassName Win32_DiskPartition -ErrorAction SilentlyContinue
                foreach ($part in $parts) {
                    $logicals = Get-CimAssociatedInstance $part -ResultClassName Win32_LogicalDisk -ErrorAction SilentlyContinue
                    foreach ($ld in $logicals) {
                        $driveLetter = $ld.DeviceID
                        $fileSystem  = $ld.FileSystem
                        if ($ld.Size) {
                            $gb       = [math]::Round($ld.Size / 1GB, 2)
                            $capacity = "${gb} GB"
                        }
                    }
                }
            } catch { }

            $usbDevices += [PSCustomObject]@{
                DeviceName   = $disk.Caption
                Manufacturer = $disk.Manufacturer
                Model        = $disk.Model
                SerialNumber = $disk.SerialNumber.Trim()
                DriveLetter  = $driveLetter
                Capacity     = $capacity
                FileSystem   = $fileSystem
                EventTime    = (Get-Date -Format "yyyy-MM-dd HH:mm:ss")
                ChangeType   = $ChangeType
                LoggedUser   = Get-ActiveUsername
                ComputerName = $env:COMPUTERNAME
            }
        }
    } catch {
        Write-Log WARNING "USB enumeration failed: $_" "usb"
    }

    # If no devices found on an "Inserted" event, report at least the generic event
    if ($usbDevices.Count -eq 0) {
        $usbDevices += [PSCustomObject]@{
            DeviceName   = "Unknown (device may have been removed)"
            Manufacturer = "N/A"; Model = "N/A"; SerialNumber = "N/A"
            DriveLetter  = "N/A"; Capacity = "N/A"; FileSystem = "N/A"
            EventTime    = (Get-Date -Format "yyyy-MM-dd HH:mm:ss")
            ChangeType   = $ChangeType
            LoggedUser   = Get-ActiveUsername
            ComputerName = $env:COMPUTERNAME
        }
    }

    foreach ($dev in $usbDevices) {
        $icon    = if ($ChangeType -eq "USBInserted") { "[USB-IN]" } else { "[USB-OUT]" }
        $subject = "$icon USB Device $($ChangeType -replace 'USB','') -- $($dev.DeviceName) `@ $($dev.ComputerName)"
        $body    = Build-UsbEmailBody -Device $dev
        $eventId = "USB_$($dev.SerialNumber)_$(Get-Date -Format 'yyyyMMddHHmmss')"
        Write-Log INFO "USB ${ChangeType}: $($dev.DeviceName) | Drive: $($dev.DriveLetter)" "usb"
        Invoke-SendOrQueue -Subject $subject -Body $body -EventId $eventId -EventType $ChangeType
    }
}


# ============================================================
#  SECTION 16 - NETWORK CHANGE DETECTION
# ============================================================

function Get-CurrentNetworkState {
    <#
    Collects a snapshot of the current network configuration.
    Returns an ordered hashtable that can be compared against the
    previously saved state to detect meaningful changes.
    #>
    $state = [ordered]@{
        Adapters    = @()
        PublicIP    = "Unknown"
        WifiSSID    = "Unknown"
        Timestamp   = (Get-Date -Format "o")
    }

    # Public IP
    $state.PublicIP = Get-PublicIP

    # Wi-Fi SSID
    try {
        $netsh    = netsh wlan show interfaces 2>$null
        $ssidLine = $netsh | Where-Object { $_ -match '^\s+SSID\s+:' -and $_ -notmatch 'BSSID' } |
                    Select-Object -First 1
        $state.WifiSSID = if ($ssidLine) { ($ssidLine -split ":", 2)[1].Trim() } else { "Not connected" }
    } catch { }

    # Per-adapter details
    try {
        $adapters = Get-NetAdapter -ErrorAction Stop | Where-Object { $_.Status -eq 'Up' }
        foreach ($adapter in $adapters) {
            $ipv4    = (Get-NetIPAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
                        Select-Object -First 1).IPAddress
            $ipv6    = (Get-NetIPAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv6 -ErrorAction SilentlyContinue |
                        Where-Object { $_.PrefixOrigin -ne 'WellKnown' } | Select-Object -First 1).IPAddress
            $gw      = (Get-NetRoute -InterfaceIndex $adapter.ifIndex -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue |
                        Select-Object -First 1).NextHop
            $dns     = (Get-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses -join ", "
            $isVPN   = ($adapter.InterfaceDescription -match 'VPN|TAP|WireGuard|OpenVPN|Cisco AnyConnect|Palo Alto')

            $state.Adapters += [ordered]@{
                Name        = $adapter.Name
                Description = $adapter.InterfaceDescription
                MAC         = $adapter.MacAddress
                IPv4        = $ipv4
                IPv6        = $ipv6
                Gateway     = $gw
                DNS         = $dns
                IsVPN       = $isVPN
                LinkSpeed   = $adapter.LinkSpeed
            }
        }
    } catch {
        Write-Log WARNING "Could not enumerate network adapters: $_" "network"
    }

    return $state
}

function Get-SavedNetworkState {
    try {
        $raw = Get-Content $Script:Paths.NetworkState -Raw -Encoding UTF8 -ErrorAction Stop
        if ([string]::IsNullOrWhiteSpace($raw)) { return $null }
        return ($raw | ConvertFrom-Json)
    } catch {
        return $null
    }
}

function Save-NetworkState {
    param($State)
    try {
        $State | ConvertTo-Json -Depth 6 | Set-Content $Script:Paths.NetworkState -Encoding UTF8
    } catch {
        Write-Log WARNING "Could not save network state: $_" "network"
    }
}

function Invoke-NetworkChangeCheck {
    <#
    Compares the current network configuration against the last saved snapshot.
    Sends an alert if anything meaningful has changed:
      - Wi-Fi SSID
      - Public IP
      - Per-adapter IPv4, IPv6, gateway, DNS
      - VPN adapter appeared / disappeared
    #>
    Write-Log INFO "Checking network configuration for changes..." "network"

    $current = Get-CurrentNetworkState
    $saved   = Get-SavedNetworkState

    if ($null -eq $saved) {
        # First run: save baseline without alerting
        Write-Log INFO "No previous network state found. Saving baseline." "network"
        Save-NetworkState -State $current
        return
    }

    $changes = @()

    # Wi-Fi SSID change
    if ($current.WifiSSID -ne $saved.WifiSSID) {
        $changes += "Wi-Fi SSID changed: '$($saved.WifiSSID)' -> '$($current.WifiSSID)'"
    }

    # Public IP change
    if ($current.PublicIP -ne $saved.PublicIP) {
        $changes += "Public IP changed: $($saved.PublicIP) -> $($current.PublicIP)"
    }

    # Adapter-level changes
    $prevAdapters = @($saved.Adapters)
    $currAdapters = @($current.Adapters)

    foreach ($curr in $currAdapters) {
        $prev = $prevAdapters | Where-Object { $_.Name -eq $curr.Name } | Select-Object -First 1

        if ($null -eq $prev) {
            $vpnTag = if ($curr.IsVPN) { " [VPN]" } else { "" }
            $changes += "New adapter connected: $($curr.Name)$vpnTag (IPv4: $($curr.IPv4))"
        } else {
            if ($curr.IPv4 -ne $prev.IPv4)    { $changes += "[$($curr.Name)] IPv4 changed: $($prev.IPv4) -> $($curr.IPv4)" }
            if ($curr.IPv6 -ne $prev.IPv6)    { $changes += "[$($curr.Name)] IPv6 changed: $($prev.IPv6) -> $($curr.IPv6)" }
            if ($curr.Gateway -ne $prev.Gateway) { $changes += "[$($curr.Name)] Gateway changed: $($prev.Gateway) -> $($curr.Gateway)" }
            if ($curr.DNS -ne $prev.DNS)       { $changes += "[$($curr.Name)] DNS changed: $($prev.DNS) -> $($curr.DNS)" }
        }
    }

    # Detect removed adapters (e.g. Ethernet unplugged, VPN disconnected)
    foreach ($prev in $prevAdapters) {
        $stillPresent = $currAdapters | Where-Object { $_.Name -eq $prev.Name }
        if (-not $stillPresent) {
            $vpnTag = if ($prev.IsVPN) { " [VPN]" } else { "" }
            $changes += "Adapter disconnected: $($prev.Name)$vpnTag"
        }
    }

    if ($changes.Count -eq 0) {
        Write-Log DEBUG "Network state unchanged." "network"
        Save-NetworkState -State $current   # refresh timestamp
        return
    }

    Write-Log INFO "Network changes detected ($($changes.Count)):" "network"
    $changes | ForEach-Object { Write-Log INFO "  * $_" "network" }

    $subject = "[NETWORK] Network Configuration Changed -- $($env:COMPUTERNAME)"
    $body    = Build-NetworkEmailBody -Previous $saved -Current $current -Changes $changes
    $eventId = "Network_$(Get-Date -Format 'yyyyMMddHHmmss')"
    Invoke-SendOrQueue -Subject $subject -Body $body -EventId $eventId -EventType "NetworkChange"

    Save-NetworkState -State $current
}


# ============================================================
#  SECTION 17 - SMTP SEND (with background-job timeout)
# ============================================================

function Send-EmailNow {
    <#
    Sends via Gmail SMTP inside a background job to enforce a hard timeout.
    Accepts optional file attachments (paths array).
    Returns $true on success, $false on any failure.
    #>
    param(
        [string]   $Subject,
        [string]   $Body,
        [string[]] $Attachments     = @(),
        [int]      $TimeoutSeconds  = 45
    )

    $cleanPass = ($Script:Config.AppPassword -replace '\s', '')
    if ($cleanPass.Length -lt 16 -or $Script:Config.AppPassword -match 'xxxx') {
        Write-Log ERROR "Gmail App Password is not configured."
        return $false
    }

    if (-not (Assert-Addresses)) { return $false }
    if (-not (Test-RateAllowed)) { return $false }

    # Filter to only existing attachment paths
    $validAttachments = @($Attachments | Where-Object { $_ -and (Test-Path $_) })

    $job = Start-Job -ScriptBlock {
        param($from, $to, $pass, $subject, $body, $server, $port, $attachments)
        try {
            $sec  = ConvertTo-SecureString $pass -AsPlainText -Force
            $cred = New-Object System.Management.Automation.PSCredential($from, $sec)
            $params = @{
                From       = $from
                To         = $to
                Subject    = $subject
                Body       = $body
                BodyAsHtml = $true
                SmtpServer = $server
                Port       = $port
                UseSsl     = $true
                Credential = $cred
                Encoding   = [System.Text.Encoding]::UTF8
                ErrorAction = 'Stop'
            }
            if ($attachments -and $attachments.Count -gt 0) {
                $params['Attachments'] = $attachments
            }
            Send-MailMessage @params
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
                    $Script:Config.SmtpPort,
                    $validAttachments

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
        Write-Log SUCCESS "Email delivered: $($Script:Config.EmailTo -join ', ')" "system"
        Update-RateState
        return $true
    } else {
        $err = ($result -replace '^FAIL:', '')
        Write-Log ERROR "SMTP send failed: $err" "system"
        return $false
    }
}


# ============================================================
#  SECTION 18 - PENDING QUEUE (encrypted JSON)
# ============================================================

function Read-Queue {
    try {
        $raw = Get-Content $Script:Paths.Queue -Raw -Encoding UTF8
        if ([string]::IsNullOrWhiteSpace($raw)) { return @() }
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
            Set-Content $Script:Paths.Queue -Value (Protect-String $json) -Encoding UTF8
        } else {
            Set-Content $Script:Paths.Queue -Value $json -Encoding UTF8
        }
    } catch {
        Write-Log ERROR "Could not write queue: $_"
    }
}

function Add-QueueEntry {
    param(
        [string]   $EventId,
        [string]   $Subject,
        [string]   $Body,
        [string[]] $Attachments = @()   # File paths kept until delivery
    )
    $queue = Read-Queue
    if ($queue | Where-Object { $_.EventId -eq $EventId }) {
        Write-Log DEBUG "Event $EventId already in queue. Skipping."
        return
    }
    # Validate attachment paths - store only paths that currently exist
    $validAttach = @($Attachments | Where-Object { $_ -and (Test-Path $_) })
    $entry = [PSCustomObject]@{
        EventId     = $EventId
        Subject     = $Subject
        Body        = $Body
        Attachments = $validAttach   # Persisted so files survive until delivery
        QueuedAt    = (Get-Date -Format "o")
        RetryCount  = 0
        NextRetry   = (Get-Date).ToString("o")
        Status      = "Pending"
    }
    Write-Queue -Queue (@($queue) + $entry)
    $attachNote = if ($validAttach.Count -gt 0) { " (+ $($validAttach.Count) attachment(s))" } else { "" }
    Write-Log INFO "Queued offline event: $EventId$attachNote" "system"
}

function Invoke-QueueFlush {
    <#
    Processes all pending queue items respecting the exponential-backoff
    schedule. Marks items Delivered or Abandoned as appropriate.
    Prunes stale records to keep the queue file compact.
    #>
    $queue  = Read-Queue
    if (-not $queue) { Write-Log INFO "Queue is empty." "system"; return }

    $now    = Get-Date
    $maxAge = $Script:Config.MaxQueueAgeDays
    $delays = $Script:Config.BackoffDelays
    $updated = @()

    foreach ($item in $queue) {
        if ($item.Status -in @("Delivered","Abandoned")) { $updated += $item; continue }

        # Expire old items
        $queued = [datetime]::Parse($item.QueuedAt)
        if (($now - $queued).TotalDays -ge $maxAge) {
            $item.Status = "Abandoned"
            Write-Log WARNING "Queue item $($item.EventId) expired (>${maxAge}d). Abandoned." "system"
            $updated += $item; continue
        }

        # Too many retries
        if ([int]$item.RetryCount -ge $Script:Config.MaxRetries) {
            $item.Status = "Abandoned"
            Write-Log WARNING "Queue item $($item.EventId) exceeded retry limit. Abandoned." "system"
            $updated += $item; continue
        }

        # Not yet time
        $nextRetry = [datetime]::Parse($item.NextRetry)
        if ($now -lt $nextRetry) {
            Write-Log DEBUG "Item $($item.EventId) not ready (next: $($nextRetry.ToString('HH:mm:ss')))." "system"
            $updated += $item; continue
        }

        Write-Log INFO "Retrying queued event $($item.EventId) (attempt $([int]$item.RetryCount + 1))..." "system"

        # Re-validate attachment paths (files must still exist on disk)
        $queuedAttachments = @()
        if ($item.PSObject.Properties['Attachments'] -and $item.Attachments) {
            $queuedAttachments = @($item.Attachments | Where-Object { $_ -and (Test-Path $_) })
            $missing = @($item.Attachments | Where-Object { $_ -and -not (Test-Path $_) })
            if ($missing.Count -gt 0) {
                Write-Log WARNING "Queue item $($item.EventId): $($missing.Count) attachment(s) no longer on disk - sending without them." "system"
            }
        }

        $sent = Send-EmailNow -Subject $item.Subject -Body $item.Body -Attachments $queuedAttachments

        $item.RetryCount = [int]$item.RetryCount + 1
        if ($sent) {
            $item.Status = "Delivered"
            Write-Log SUCCESS "Queued event $($item.EventId) delivered (retry $($item.RetryCount))." "system"

            # Clean up any webcam temp files that were held for this queued item
            foreach ($attach in $queuedAttachments) {
                if ($attach -match 'webcam_' -and $Script:Config.WebcamDeleteAfterSend) {
                    Remove-WebcamFile -Path $attach
                }
            }
        } else {
            $idx = [math]::Min([int]$item.RetryCount, $delays.Count - 1)
            $item.NextRetry = ($now.AddSeconds($delays[$idx])).ToString("o")
            Write-Log WARNING "Retry $($item.RetryCount) failed. Next in $($delays[$idx])s." "system"
        }
        $updated += $item
    }

    # Keep only items that are still Pending, or recently completed
    $kept = $updated | Where-Object {
        $_.Status -eq "Pending" -or
        (($now - [datetime]::Parse($_.QueuedAt)).TotalDays -lt $maxAge)
    }
    Write-Queue -Queue @($kept)
}


# ============================================================
#  SECTION 19 - GENERIC SEND-OR-QUEUE HELPER
# ============================================================

function Invoke-SendOrQueue {
    <#
    Shared helper used by all event handlers.
    If the internet / SMTP is reachable, sends immediately.
    Otherwise queues the notification for later delivery.
    Attachments are passed through to Send-EmailNow.
    #>
    param(
        [string]   $Subject,
        [string]   $Body,
        [string]   $EventId,
        [string]   $EventType,
        [string[]] $Attachments = @()
    )

    # Deduplicate at this level for Login/Unlock flows
    # (other event types build their own unique EventId)

    $online = Test-InternetConnection
    if ($online) {
        $smtpOk = Test-SmtpReachable
        if (-not $smtpOk) {
            Write-Log WARNING "SMTP unreachable. Queuing $EventType." "system"
            Add-QueueEntry -EventId $EventId -Subject $Subject -Body $Body -Attachments $Attachments
        } else {
            $sent = Send-EmailNow -Subject $Subject -Body $Body -Attachments $Attachments
            if (-not $sent) {
                Write-Log WARNING "Send failed. Queuing $EventType." "system"
                Add-QueueEntry -EventId $EventId -Subject $Subject -Body $Body -Attachments $Attachments
            }
        }
    } else {
        Write-Log WARNING "No internet. Queuing $EventType." "system"
        Add-QueueEntry -EventId $EventId -Subject $Subject -Body $Body -Attachments $Attachments
    }
}


# ============================================================
#  SECTION 14 - FAILED LOGIN CHECK + WEBCAM CAPTURE
# ============================================================

function Invoke-FailedLoginCheck {
    <#
    ROOT CAUSE (confirmed by diagnostic trace):
      Get-WinEvent was called with StartTime = (Get-Date).AddMinutes(-10).
      When the script runs manually or from Task Scheduler minutes/hours
      after the failed logins occurred, all 4625 events are older than 10
      minutes and the query returns 0.  The trace proved this:
        "5 found" (no filter) vs "0 found" (with 10-minute filter).

    FIX — TWO-TIER QUERY WINDOW:
      1. Primary  : query since the last time this script ran successfully,
                    stored in FailedLoginLastRun.json.  This guarantees zero
                    missed events regardless of run interval.
      2. Fallback : first-ever run uses FailedLoginWindowMinutes (now 1440 =
                    24h) as a bootstrap window.

    COUNT WINDOW stays at FailedLoginWindowMinutes for the rolling threshold
    (e.g. "3 failures in 24h triggers an alert").

    -TestFailedLogin MODE:
      Sets threshold=1 and window=24h for immediate on-demand verification.
    #>

    Write-Log INFO "=== Failed login check started ===" "failed_login"

    # ── CONFIG ────────────────────────────────────────────────────
    $isTestMode    = $Script:_TestFailedLogin
    $windowMinutes = if ($isTestMode) { 1440 } else { $Script:Config.FailedLoginWindowMinutes }
    $threshold     = if ($isTestMode) { 1    } else { $Script:Config.FailedLoginThreshold }
    $cacheFile     = $Script:Paths.FailedLogins
    $lastRunFile   = $Script:Paths.FailedLoginLastRun
    $now           = Get-Date
    $rollingWindow = $now.AddMinutes(-$windowMinutes)   # for cache pruning / count window

    # ── DETERMINE QUERY START TIME (last-run or fallback) ────────
    $queryStart   = $null
    $lastRunStamp = $null
    try {
        $raw = Get-Content $lastRunFile -Raw -Encoding UTF8 -ErrorAction Stop
        if (-not [string]::IsNullOrWhiteSpace($raw)) {
            $obj = $raw | ConvertFrom-Json
            if ($obj.LastRunAt) {
                $lastRunStamp = [datetime]::Parse($obj.LastRunAt)
                # Safety cap: never look back more than 7 days to avoid huge queries
                $cap = $now.AddDays(-7)
                $queryStart = if ($lastRunStamp -lt $cap) { $cap } else { $lastRunStamp }
            }
        }
    } catch { }

    if (-not $queryStart) {
        # First run — use configured window as bootstrap
        $queryStart = $rollingWindow
    }

    if ($isTestMode) {
        Write-Host ""
        Write-Host "  ============================================================" -ForegroundColor Magenta
        Write-Host "  TEST MODE  (-TestFailedLogin)  threshold=1  window=24h" -ForegroundColor Magenta
        Write-Host "  ============================================================" -ForegroundColor Magenta
        Write-Host ""
    }

    Write-Log INFO "Query window: since $($queryStart.ToString('yyyy-MM-dd HH:mm:ss'))  Count window: last $windowMinutes min  Threshold: $threshold" "failed_login"

    Write-Host "  Window : since $($queryStart.ToString('yyyy-MM-dd HH:mm:ss'))  (last-run tracking)" -ForegroundColor Cyan
    Write-Host "  Threshold : $threshold" -ForegroundColor Cyan
    Write-Host ""

    # ── HELPERS ───────────────────────────────────────────────────
    function Get-EvtProp {
        param($Evt, [int]$Index, [string]$Default = 'Unknown')
        try {
            if ($Evt.Properties.Count -gt $Index) {
                $v = [string]$Evt.Properties[$Index].Value
                if (-not [string]::IsNullOrWhiteSpace($v) -and $v -ne '-') { return $v }
            }
        } catch { }
        return $Default
    }

    function Get-LogonTypeName {
        param([string]$TypeStr)
        $n = 0
        if (-not [int]::TryParse($TypeStr, [ref]$n)) { return "Unknown ($TypeStr)" }
        $name = switch ($n) {
            2  { 'Interactive' }        3  { 'Network' }
            4  { 'Batch' }              5  { 'Service' }
            7  { 'Unlock' }             8  { 'Network Cleartext' }
            9  { 'New Credentials' }    10 { 'Remote Interactive (RDP)' }
            11 { 'Cached Interactive' } 12 { 'Cached Remote Interactive' }
            13 { 'Cached Unlock' }      default { 'Unknown' }
        }
        return "$name (Type $n)"
    }

    # ── QUERY SECURITY LOG ────────────────────────────────────────
    $events4625 = @()
    $events4740 = @()

    Write-Host "  [1/6] Querying Security log (Event ID 4625) since $($queryStart.ToString('HH:mm:ss yyyy-MM-dd'))..." -ForegroundColor Yellow
    try {
        $events4625 = @(Get-WinEvent -FilterHashtable @{
            LogName   = 'Security'
            Id        = 4625
            StartTime = $queryStart
        } -ErrorAction Stop)
        Write-Host "        Found: $($events4625.Count) events" -ForegroundColor Green
        Write-Log INFO "4625 query returned $($events4625.Count) events since $($queryStart.ToString('o'))." "failed_login"
    } catch [System.UnauthorizedAccessException] {
        Write-Host "  [ERROR] Access denied to Security log. Run as Administrator." -ForegroundColor Red
        Write-Log ERROR "ACCESS DENIED reading Security log. Must run as Administrator." "failed_login"
        Write-Log INFO "=== Failed login check complete (aborted) ===" "failed_login"
        return
    } catch {
        $errMsg = $_.Exception.Message
        if ($errMsg -match 'No events were found') {
            Write-Host "        No 4625 events since $($queryStart.ToString('yyyy-MM-dd HH:mm:ss'))." -ForegroundColor Yellow
            Write-Log INFO "No 4625 events in query window." "failed_login"
        } else {
            Write-Host "  [ERROR] Get-WinEvent failed: $errMsg" -ForegroundColor Red
            Write-Log WARNING "Could not read 4625 events: $errMsg" "failed_login"
        }
    }

    Write-Host "  [2/6] Querying Security log (Event ID 4740)..." -ForegroundColor Yellow
    try {
        $events4740 = @(Get-WinEvent -FilterHashtable @{
            LogName   = 'Security'
            Id        = 4740
            StartTime = $queryStart
        } -ErrorAction Stop)
        Write-Host "        Found: $($events4740.Count) lockout events" -ForegroundColor Green
        Write-Log INFO "4740 query returned $($events4740.Count) events." "failed_login"
    } catch {
        $errMsg = $_.Exception.Message
        if ($errMsg -notmatch 'No events were found') {
            Write-Log WARNING "Could not read 4740 events: $errMsg" "failed_login"
        }
        Write-Host "        No 4740 (lockout) events in window." -ForegroundColor Gray
    }

    Write-Log INFO "Events found -- 4625(FailedLogon): $($events4625.Count)  4740(Lockout): $($events4740.Count)" "failed_login"
    Write-Host ""

    # ── LOAD DEDUP CACHE ─────────────────────────────────────────
    Write-Host "  [3/6] Loading dedup cache..." -ForegroundColor Yellow
    $cache = @()
    try {
        $raw = Get-Content $cacheFile -Raw -Encoding UTF8 -ErrorAction Stop
        if (-not [string]::IsNullOrWhiteSpace($raw)) { $cache = @($raw | ConvertFrom-Json) }
    } catch { $cache = @() }

    # Prune entries outside the rolling count window
    $cache = @($cache | Where-Object {
        try { ([datetime]::Parse($_.Time)) -gt $rollingWindow } catch { $false }
    })

    $alertedIds = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]@($cache | ForEach-Object { $_.EventRecordId } | Where-Object { $_ })
    )
    Write-Host "        Cache: $($cache.Count) entries in rolling window. $($alertedIds.Count) already-alerted." -ForegroundColor Gray
    Write-Host ""

    # ── PARSE 4625 ────────────────────────────────────────────────
    Write-Host "  [4/6] Parsing $($events4625.Count) Event ID 4625 entries..." -ForegroundColor Yellow
    $newFailures = @()

    foreach ($evt in $events4625) {
        $rid = [string]$evt.RecordId
        $ts  = $evt.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')

        if ($alertedIds.Contains($rid)) {
            Write-Host "        RecordId=$rid [$ts] -> SKIPPED (already alerted)" -ForegroundColor DarkGray
            Write-Log DEBUG "[DEBUG] 4625 RecordId=$rid skipped (duplicate)." "failed_login"
            continue
        }

        $username  = Get-EvtProp -Evt $evt -Index 5  -Default 'Unknown'
        $domain    = Get-EvtProp -Evt $evt -Index 6  -Default 'Unknown'
        $status    = Get-EvtProp -Evt $evt -Index 7  -Default 'Unknown'
        $failReason= Get-EvtProp -Evt $evt -Index 8  -Default 'Unknown'
        $subStatus = Get-EvtProp -Evt $evt -Index 9  -Default 'Unknown'
        $ltRaw     = Get-EvtProp -Evt $evt -Index 10 -Default '0'
        $authPkg   = Get-EvtProp -Evt $evt -Index 12 -Default 'Unknown'
        $wsName    = Get-EvtProp -Evt $evt -Index 13 -Default 'Unknown'
        $sourceIP  = Get-EvtProp -Evt $evt -Index 19 -Default 'Unknown'
        $logonType = Get-LogonTypeName -TypeStr $ltRaw

        # In test mode dump all properties of the first event for index verification
        if ($isTestMode -and $newFailures.Count -eq 0 -and -not $alertedIds.Contains($rid)) {
            Write-Host "        [TEST] First event Properties[] dump:" -ForegroundColor Magenta
            for ($pi = 0; $pi -lt $evt.Properties.Count; $pi++) {
                Write-Host "          [$pi] = '$($evt.Properties[$pi].Value)'" -ForegroundColor DarkMagenta
            }
        }

        if ($username -match '^\$' -or $username -eq 'ANONYMOUS LOGON' -or $username -eq '-') {
            Write-Host "        RecordId=$rid [$ts] User='$username' -> SKIPPED (machine/anon)" -ForegroundColor DarkGray
            Write-Log DEBUG "[DEBUG] 4625 RecordId=$rid skipped (machine/anon: '$username')." "failed_login"
            continue
        }

        Write-Host "        RecordId=$rid [$ts] User='$username' LogonType='$logonType' IP='$sourceIP' -> ACCEPTED" -ForegroundColor Green
        Write-Log DEBUG "[DEBUG] 4625 RecordId=$rid ACCEPTED User='$username' LogonType='$logonType'." "failed_login"

        $record = [PSCustomObject]@{
            EventId       = '4625'
            EventRecordId = $rid
            Time          = $evt.TimeCreated.ToString('o')
            Username      = $username
            Domain        = $domain
            LogonType     = $logonType
            SourceIP      = $sourceIP
            SourceWS      = $wsName
            FailureReason = $failReason
            Status        = $status
            SubStatus     = $subStatus
            AuthPackage   = $authPkg
            ComputerName  = $evt.MachineName
        }
        $newFailures += $record
        $cache       += [PSCustomObject]@{ EventRecordId = $rid; Time = $record.Time }
        $null = $alertedIds.Add($rid)
    }
    Write-Host "        New failures accepted: $($newFailures.Count)" -ForegroundColor $(if ($newFailures.Count -gt 0) { 'Green' } else { 'Yellow' })
    Write-Host ""

    # ── PARSE 4740 ────────────────────────────────────────────────
    Write-Host "  [5/6] Parsing $($events4740.Count) Event ID 4740 (lockout) entries..." -ForegroundColor Yellow
    $lockouts = @()
    foreach ($evt in $events4740) {
        $rid      = [string]$evt.RecordId
        $ts       = $evt.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
        $username = Get-EvtProp -Evt $evt -Index 0 -Default 'Unknown'
        $domain   = Get-EvtProp -Evt $evt -Index 1 -Default $env:COMPUTERNAME
        $callerWS = Get-EvtProp -Evt $evt -Index 2 -Default 'Unknown'

        if ($alertedIds.Contains($rid)) {
            Write-Host "        RecordId=$rid [$ts] -> SKIPPED (already alerted)" -ForegroundColor DarkGray
            continue
        }
        if ($username -match '^\$') {
            Write-Host "        RecordId=$rid [$ts] User='$username' -> SKIPPED (machine account)" -ForegroundColor DarkGray
            continue
        }

        Write-Host "        RecordId=$rid [$ts] User='$username' CallerWS='$callerWS' -> ACCEPTED (LOCKOUT)" -ForegroundColor Red
        Write-Log DEBUG "[DEBUG] 4740 RecordId=$rid ACCEPTED User='$username'." "failed_login"

        $record = [PSCustomObject]@{
            EventId       = '4740'
            EventRecordId = $rid
            Time          = $evt.TimeCreated.ToString('o')
            Username      = $username
            Domain        = $domain
            LogonType     = 'N/A (Lockout)'
            SourceIP      = 'N/A'
            SourceWS      = $callerWS
            FailureReason = 'Account Locked Out'
            Status        = 'N/A'
            SubStatus     = 'N/A'
            AuthPackage   = 'N/A'
            ComputerName  = $evt.MachineName
        }
        $lockouts += $record
        $cache    += [PSCustomObject]@{ EventRecordId = $rid; Time = $record.Time }
        $null = $alertedIds.Add($rid)
    }
    Write-Host ""

    # Persist updated cache and last-run timestamp
    try { $cache | ConvertTo-Json -Depth 3 | Set-Content $cacheFile -Encoding UTF8 } catch { }
    try {
        [PSCustomObject]@{ LastRunAt = $now.ToString('o') } |
            ConvertTo-Json | Set-Content $lastRunFile -Encoding UTF8
    } catch { }

    # ── THRESHOLD DECISION ────────────────────────────────────────
    $windowTotal = $cache.Count
    $totalNew    = $newFailures.Count + $lockouts.Count

    Write-Host "  [6/6] Threshold decision:" -ForegroundColor Yellow
    Write-Host "        New this run      : $($newFailures.Count) failures + $($lockouts.Count) lockouts" -ForegroundColor White
    Write-Host "        Rolling-window total : $windowTotal (threshold: $threshold)" -ForegroundColor White

    Write-Log INFO "Decision: newFailures=$($newFailures.Count) lockouts=$($lockouts.Count) windowTotal=$windowTotal threshold=$threshold" "failed_login"

    if ($totalNew -eq 0) {
        Write-Host "        -> No new events. No alert." -ForegroundColor DarkYellow
        Write-Log INFO "No new events. No alert." "failed_login"
        Write-Log INFO "=== Failed login check complete ===" "failed_login"
        Write-Host ""
        return
    }

    $shouldAlertFailures = ($newFailures.Count -gt 0) -and ($windowTotal -ge $threshold)
    $shouldAlertLockouts = ($lockouts.Count -gt 0)

    if (-not $shouldAlertFailures -and -not $shouldAlertLockouts) {
        Write-Host "        -> $windowTotal/$threshold failures accumulated. Below threshold. No alert yet." -ForegroundColor DarkYellow
        Write-Log INFO "Accumulating: $windowTotal/$threshold. No alert yet." "failed_login"
        Write-Log INFO "=== Failed login check complete ===" "failed_login"
        Write-Host ""
        return
    }

    Write-Host "        -> THRESHOLD MET. Sending alert email." -ForegroundColor Green
    Write-Host ""

    # ── WEBCAM ────────────────────────────────────────────────────
    $webcamPath = $null
    if ($Script:Config.EnableWebcamSnapshot) {
        Write-Log INFO "Attempting webcam snapshot for failed-login alert..." "webcam"
        $webcamPath = Invoke-WebcamCapture
        if ($webcamPath -and (Test-Path $webcamPath)) {
            Write-Log SUCCESS "Webcam snapshot captured: $(Split-Path $webcamPath -Leaf)" "webcam"
        } else {
            Write-Log WARNING "Webcam snapshot unavailable." "webcam"
        }
    }

    # ── SEND EMAIL ────────────────────────────────────────────────
    $allAlerts = @($lockouts) + @($newFailures | Select-Object -First 1)

    foreach ($rec in $allAlerts) {
        $isLockout    = ($rec.EventId -eq '4740')
        $attemptCount = if ($isLockout) { 0 } else { $windowTotal }
        $prefix       = if ($isLockout) { '[LOCKOUT]' } elseif ($attemptCount -ge $threshold) { '[BRUTEFORCE]' } else { '[FAILED-LOGIN]' }

        $subject = "$prefix Failed Login -- $($rec.Username) @ $env:COMPUTERNAME $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
        $body    = Build-FailedLoginEmailBody -Record $rec -AttemptCount $attemptCount -IsLockout $isLockout

        $attachments = @()
        if ($webcamPath -and (Test-Path $webcamPath)) { $attachments += $webcamPath }
        if (Test-Path $Script:Paths.FailedLoginLog)   { $attachments += $Script:Paths.FailedLoginLog }

        $eventId = "FailedLogin_$($rec.Username)_$($rec.EventRecordId)_$(Get-Date -Format 'yyyyMMddHHmmss')"
        Write-Log WARNING "ALERT: $prefix User='$($rec.Username)' Source='$($rec.SourceIP)' WS='$($rec.SourceWS)' Attempts=$attemptCount RecordId=$($rec.EventRecordId)" "failed_login"

        Write-Host "  Sending: $subject" -ForegroundColor Green
        try {
            Invoke-SendOrQueue -Subject $subject -Body $body -EventId $eventId `
                               -EventType 'FailedLogin' -Attachments $attachments
            Write-Host "  Send/queue call succeeded." -ForegroundColor Green
        } catch {
            Write-Host "  [ERROR] Invoke-SendOrQueue threw: $_" -ForegroundColor Red
            Write-Log ERROR "Invoke-SendOrQueue failed: $_" "failed_login"
        }

        if ($webcamPath -and (Test-Path $webcamPath) -and $Script:Config.WebcamDeleteAfterSend) {
            $queued = Read-Queue | Where-Object { $_.EventId -eq $eventId -and $_.Status -eq 'Pending' }
            if (-not $queued) { Remove-WebcamFile -Path $webcamPath }
            else { Write-Log INFO "Webcam file retained for queued retry." "webcam" }
        }
    }

    Write-Host ""
    Write-Log INFO "=== Failed login check complete ===" "failed_login"
}




# ============================================================
#  SECTION 20 - MAIN LOGIN / UNLOCK NOTIFICATION FLOW
# ============================================================

function Start-LoginNotificationFlow {
    param([string] $EventType)

    Write-Log INFO "=== Notification flow started | Event: $EventType ===" "system"

    $info = Get-SystemInfo -EventType $EventType

    if (Test-IsDuplicate -EventType $EventType -Username $info.Username) {
        Write-Log WARNING "Duplicate event suppressed. Exiting."
        return
    }

    # ---- Screenshot capture ----
    $screenshotPath = Invoke-ScreenshotCapture

    # ---- Webcam snapshot capture ----
    # Build a metadata hashtable regardless of outcome so the email template
    # always has accurate status information to render.
    $webcamPath = $null
    $webcamInfo = $null

    if ($Script:Config.EnableWebcamSnapshot) {
        Write-Log INFO "Webcam snapshot feature is enabled. Attempting capture..." "webcam"
        $captureTime = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
        $webcamPath  = Invoke-WebcamCapture

        if ($webcamPath -and (Test-Path $webcamPath)) {
            # Successful capture
            $webcamInfo = @{
                Status      = 'Captured'
                CaptureTime = $captureTime
                Username    = $info.Username
                ComputerName = $info.ComputerName
                FileName    = (Split-Path $webcamPath -Leaf)
                Detail      = 'Image attached to this email.'
            }
            Write-Log SUCCESS "Webcam snapshot ready for attachment: $(Split-Path $webcamPath -Leaf)" "webcam"
        } else {
            # Determine specific failure reason from the webcam log (last line)
            $lastWebcamLog = ''
            try {
                if (Test-Path $Script:Paths.WebcamLog) {
                    $lastWebcamLog = (Get-Content $Script:Paths.WebcamLog -Tail 1) -replace '^\[.*?\]\s*\[.*?\]\s*', ''
                }
            } catch { }

            $statusText = 'Capture Failed'
            if ($lastWebcamLog -match 'disabled') { $statusText = 'Disabled' }
            elseif ($lastWebcamLog -match 'denied|access') { $statusText = 'Denied' }
            elseif ($lastWebcamLog -match 'no.*device|not found|unavailable') { $statusText = 'Not Available' }
            elseif ($lastWebcamLog -match 'timed out|timeout') { $statusText = 'Timeout' }

            $webcamInfo = @{
                Status      = $statusText
                CaptureTime = $captureTime
                Username    = $info.Username
                ComputerName = $info.ComputerName
                FileName    = 'None'
                Detail      = if ($lastWebcamLog) { $lastWebcamLog } else { 'No image captured.' }
            }
            Write-Log WARNING "Webcam capture result: $statusText. Email will note the status." "webcam"
        }
    } else {
        # Feature explicitly disabled - show in email for transparency
        $webcamInfo = @{
            Status      = 'Disabled'
            CaptureTime = ''
            Username    = $info.Username
            ComputerName = $info.ComputerName
            FileName    = 'None'
            Detail      = 'EnableWebcamSnapshot = false in configuration.'
        }
    }

    # ---- Build email ----
    $icon    = if ($EventType -eq "Unlock") { "[UNLOCK]" } else { "[LOGIN]" }
    $subject = "$icon Windows $EventType -- $($info.Username) `@ $($info.ComputerName) $($info.Date) $($info.Time)"
    $body    = Build-LoginEmailBody -Info $info -WebcamInfo $webcamInfo -WebcamImagePath $webcamPath

    # ---- Attachments: screenshot + webcam (if captured) + log ----
    $attachments = @()
    if ($screenshotPath -and (Test-Path $screenshotPath)) {
        $attachments += $screenshotPath
        Write-Log INFO "Attachment: screenshot $(Split-Path $screenshotPath -Leaf)" "system"
    }
    if ($webcamPath -and (Test-Path $webcamPath)) {
        $attachments += $webcamPath
        Write-Log INFO "Attachment: webcam image $(Split-Path $webcamPath -Leaf)" "webcam"
    }
    if (Test-Path $Script:Paths.LoginLog) { $attachments += $Script:Paths.LoginLog }

    $eventId = "$($info.ComputerName)_$($info.Username)_$(Get-Date -Format 'yyyyMMddHHmmss')"
    Write-Log INFO "Event: $EventType | User: $($info.Username) | IP: $($info.LocalIP)" "login"

    Register-DedupEvent -EventType $EventType -Username $info.Username

    # Send or queue (attachments travel with the queue entry)
    Invoke-SendOrQueue -Subject $subject -Body $body -EventId $eventId `
                       -EventType $EventType -Attachments $attachments

    # ---- Post-send cleanup ----
    # Screenshot: always clean up immediately (it is not retained for queued retries)
    if ($screenshotPath -and (Test-Path $screenshotPath)) {
        try {
            Remove-Item $screenshotPath -Force -ErrorAction SilentlyContinue
            Write-Log DEBUG "Screenshot temp file removed: $(Split-Path $screenshotPath -Leaf)" "system"
        } catch { }
    }

    # Webcam: only delete now if the email was sent directly (not queued).
    # If it was queued, Invoke-QueueFlush owns deletion via Remove-WebcamFile.
    # We detect "sent now" by checking whether the webcam file still exists
    # AND whether the queue was written with this eventId.
    if ($webcamPath -and (Test-Path $webcamPath) -and $Script:Config.WebcamDeleteAfterSend) {
        $queued = Read-Queue | Where-Object { $_.EventId -eq $eventId -and $_.Status -eq 'Pending' }
        if (-not $queued) {
            # Email was delivered immediately - safe to delete now
            Remove-WebcamFile -Path $webcamPath
        } else {
            Write-Log INFO "Webcam file retained for queued retry: $(Split-Path $webcamPath -Leaf)" "webcam"
        }
    }

    # Flush any queued items from previous runs
    Write-Log INFO "Flushing pending queue..." "system"
    Invoke-QueueFlush
}


# ============================================================
#  SECTION 21 - ENTRY POINT
# ============================================================

Write-Host ""
Write-Host "  +================================================+" -ForegroundColor DarkCyan
Write-Host "  `|  notify_v3.ps1  -  Windows Security Monitor   `|" -ForegroundColor DarkCyan
Write-Host "  +================================================+" -ForegroundColor DarkCyan
Write-Host ""

Initialize-Environment

# -- FLUSH MODE ---------------------------------------------------------------
if ($FlushQueue) {
    Write-Log INFO "=== Queue flush requested ===" "system"
    Invoke-QueueFlush
    Write-Log INFO "=== Queue flush complete ===" "system"
    exit 0
}

# -- TEST MODE ----------------------------------------------------------------
if ($Test -or $EventType -eq "Test") {
    Write-Host "  [TEST MODE] Sending test Login notification..." -ForegroundColor Yellow
    Write-Host ""
    Start-LoginNotificationFlow -EventType "Login (TEST)"
    Write-Host ""
    Write-Host "  Test complete. Check:" -ForegroundColor Cyan
    Write-Host "    Inbox    : $($Script:Config.EmailTo -join ', ')"
    Write-Host "    Syslog   : $($Script:Paths.SystemLog)"
    Write-Host "    Events   : $($Script:Paths.LoginLog)"
    Write-Host "    Queue    : $($Script:Paths.Queue)"
    Write-Host ""
    exit 0
}

# -- TEST FAILED LOGIN MODE ---------------------------------------------------
# Pass flag into function via script-scope variable (PS5.1 compatible)
$Script:_TestFailedLogin = $TestFailedLogin.IsPresent
if ($TestFailedLogin) {
    Write-Host "  [TEST-FAILEDLOGIN] threshold=1, window=24h, full trace" -ForegroundColor Magenta
    Write-Host ""
    Invoke-FailedLoginCheck
    Write-Log INFO "=== Script completed. ===" "system"
    Write-Host ""
    exit 0
}

# -- NORMALISE EVENT TYPE -----------------------------------------------------
$EventType = ($EventType -split '\s+')[0].Trim()

# -- DISPATCH -----------------------------------------------------------------
switch ($EventType) {
    "Login"         { Start-LoginNotificationFlow -EventType "Login" }
    "Unlock"        { Start-LoginNotificationFlow -EventType "Unlock" }
    "FailedLogin"   { Invoke-FailedLoginCheck }
    "USBInserted"   { Invoke-UsbCheck -ChangeType "USBInserted" }
    "USBRemoved"    { Invoke-UsbCheck -ChangeType "USBRemoved" }
    "NetworkChange" { Invoke-NetworkChangeCheck }
    default {
        Write-Log WARNING "Unknown EventType '$EventType'. Defaulting to Login." "system"
        Start-LoginNotificationFlow -EventType "Login"
    }
}

Write-Log INFO "=== Script completed. ===" "system"
Write-Host ""
exit 0

