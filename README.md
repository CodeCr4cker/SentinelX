From the uploaded PowerShell scripts, I can see that you have created three versions of a **Windows Security Monitoring & Email Alert System**. The third script (`web cam super.ps1`) is the most advanced version and includes almost all features from the previous two scripts.

## 1. `notify.ps1` (Basic Security Notification System)

### Overview

This script sends an email whenever someone logs into or unlocks the computer.

### Features

* **Login Notification**

  * Detects Windows login.
  * Sends an email immediately.

* **PC Unlock Notification**

  * Detects when the computer is unlocked.
  * Sends an email alert.

* **Test Mode**

  * Allows testing using:

  ```powershell
  .\notify.ps1 -Test
  ```

* **Gmail SMTP Integration**

  * Uses Gmail SMTP server.
  * Supports Gmail App Password authentication.

* **Automatic Retry**

  * Retries failed email deliveries.
  * Uses exponential backoff delays.

* **Email Queue**

  * Stores unsent emails.
  * Automatically retries later.

* **Rate Limiting**

  * Prevents excessive emails.
  * Limits number of emails per hour.

* **Duplicate Event Protection**

  * Prevents duplicate notifications within a configurable time window.

* **Automatic Log Rotation**

  * Prevents log files from becoming too large.
  * Creates backup logs automatically.

* **Encrypted Queue**

  * Pending email queue can be encrypted for security.

* **System Logs**

  * Records:

    * login events
    * email status
    * errors
    * warnings

---

# 2. `multiple user notify.ps1`

## Overview

This is a professional version of the first script with improved user detection.

### Additional Features

### Dynamic Active User Detection

Instead of simply using

```powershell
$env:USERNAME
```

it intelligently finds the actual logged-in user by checking

* Win32_ComputerSystem
* quser
* explorer.exe owner

This means it works correctly even when running as

* SYSTEM
* Administrator
* Background Scheduled Task

---

### Production Ready

Includes

* Better logging
* Better retry handling
* Better duplicate suppression
* Improved reliability
* More accurate login detection

---

### Smart IP Detection

Attempts to detect the current public IP/network information for inclusion in notifications.

---

### Better Queue Handling

Improved encrypted queue management with automatic recovery.

---

### Cleaner Console Output

Color-coded console messages:

* INFO
* SUCCESS
* WARNING
* ERROR
* DEBUG

---

## 3. `web cam super.ps1 (SentinelX)` (Advanced Security Monitoring System)

This is the most feature-rich version.

---

# Core Security Features

### Login Detection

Detects Windows login.

---

### Unlock Detection

Detects workstation unlock.

---

### Failed Login Detection

Can detect incorrect password attempts.

Configurable settings include:

* Failed login threshold
* Detection time window

Example:

```
3 failed logins
within
24 hours
```

Triggers an email alert.

---

### USB Monitoring

Detects

* USB inserted
* USB removed

Useful for detecting unauthorized storage devices.

---

### Network Change Detection

Monitors

* IP address changes
* Network adapter changes
* Network connection changes

Can notify if the PC joins a different network.

---

### Screenshot Capture

Automatically captures the desktop after login.

Useful for identifying what was visible immediately after login.

---

### Webcam Capture

Captures a webcam image after login.

Configurable options include:

* Enable/Disable webcam
* Capture timeout
* Filename prefix
* Automatic deletion after successful email
* Dedicated webcam logging

---

### Email Notification

Emails can include

* Login information
* Screenshot
* Webcam photo
* Device information
* Event details

---

### Queue System

If internet is unavailable

* Emails are stored locally.
* Automatically sent later.

---

### Queue Encryption

Protects stored email data using encryption.

---

### Retry Mechanism

Retries email delivery using configurable intervals.

---

### Rate Limiting

Prevents email flooding.

---

### Duplicate Suppression

Prevents multiple alerts for identical events.

---

### Comprehensive Logging

Separate logs for different event types:

* System Log
* Login Log
* Failed Login Log
* USB Log
* Network Log
* Webcam Log

---

### Temporary Storage

Stores temporary files such as:

* Screenshots
* Webcam images

inside

```
C:\Scripts\temp
```

---

### Diagnostic Mode

Includes

```powershell
-TestFailedLogin
```

which allows testing failed-login detection without waiting for multiple failed attempts.

---

## Configuration Options

The script provides configurable settings such as:

* Email sender
* Recipient list
* SMTP server
* SMTP port
* Retry intervals
* Queue encryption
* Failed login threshold
* Webcam enable/disable
* Screenshot enable/disable
* Maximum emails per hour
* Duplicate detection window
* Log size limits
* Queue retention period

---

# Practical Use Cases

* Monitor unauthorized logins.
* Receive instant email alerts when someone accesses your PC.
* Detect repeated incorrect password attempts (possible brute-force attacks).
* Capture evidence with desktop screenshots.
* Capture webcam photos of the person using the computer.
* Monitor USB device insertion and removal.
* Detect changes in network connectivity or IP address.
* Maintain audit logs for forensic analysis.
* Ensure alerts are not lost during internet outages through encrypted email queuing.

## Comparison

| Feature                  | `notify.ps1` | `multiple user notify.ps1` | `web cam super.ps1` |
| ------------------------ | ------------ | -------------------------- | ------------------- |
| Login notification       | ✅            | ✅                          | ✅                   |
| Unlock notification      | ✅            | ✅                          | ✅                   |
| Gmail email alerts       | ✅            | ✅                          | ✅                   |
| Retry mechanism          | ✅            | ✅                          | ✅                   |
| Encrypted email queue    | ✅            | ✅                          | ✅                   |
| Log rotation             | ✅            | ✅                          | ✅                   |
| Duplicate suppression    | ✅            | ✅                          | ✅                   |
| Active user detection    | ❌            | ✅                          | ✅                   |
| Smart IP detection       | ❌            | ✅                          | ✅                   |
| Failed login detection   | ❌            | ❌                          | ✅                   |
| USB monitoring           | ❌            | ❌                          | ✅                   |
| Network change detection | ❌            | ❌                          | ✅                   |
| Screenshot capture       | ❌            | ❌                          | ✅                   |
| Webcam photo capture     | ❌            | ❌                          | ✅                   |
| Dedicated webcam logs    | ❌            | ❌                          | ✅                   |
| Diagnostic testing       | ❌            | ❌                          | ✅                   |

Overall, **`web cam super.ps1`** is a comprehensive Windows security monitoring solution that combines login monitoring, failed-login detection, webcam and screenshot evidence collection, USB and network monitoring, encrypted email delivery, logging, and offline queueing into a single script.
