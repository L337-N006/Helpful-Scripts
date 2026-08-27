# PaperCut IoC Threat Hunter

A lightweight, zero-impact, read-only PowerShell script designed to audit PaperCut NG/MF servers for Indicators of Compromise (IoCs), unexpected process executions, and malicious outbound network activity.

## Overview

Print management servers are high-value targets for enterprise network intrusions. This script gives IT administrators and Incident Responders an immediate, non-disruptive snapshot of a PaperCut host's security posture following critical security advisories.

## Key Features

* **Process Tree Analysis:** Detects suspicious child processes (`cmd.exe`, `powershell.exe`, `certutil.exe`, etc.) spawned directly by PaperCut service daemons (`pc-app.exe`, `java.exe`).
* **Temp Directory Audit:** Scans local user and system `%TEMP%` directories for newly created scripts or binary executables (`.exe`, `.dll`, `.bat`, `.ps1`).
* **Network Socket & IP Auto-Discovery:** Inspects active outbound TCP connections established by PaperCut and automatically performs reverse DNS (PTR) lookups to identify cloud providers (Google, Microsoft, AWS, Cloudflare) versus unknown external endpoints.
* **Log Pattern Analyzer:** Searches recent PaperCut application logs (`server.log`, `web.log`) for exploit strings and remote execution artifacts.
* **100% Read-Only & Safe:** Executes without modifying system configurations, altering files, or restarting services.

## System Requirements

* Windows Server running PaperCut MF or PaperCut NG
* PowerShell 5.1 or higher
* Local Administrator privileges (required to inspect high-privilege process handles)

## Usage Instructions

1. Download or clone the `PaperCut-IoC-Check.ps1` script to the target PaperCut server.
2. Open an elevated PowerShell prompt (**Run as Administrator**).
3. Run the script:

```powershell
.\PaperCut-IoC-Check.ps1
