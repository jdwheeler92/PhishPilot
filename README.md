# PhishPilot

PhishPilot is a Discord threat intelligence bot that automatically analyzes domains using VirusTotal and provides security verdicts directly within Discord.

## Features

* Automatic URL detection
* VirusTotal reputation lookups
* Domain allowlisting
* SQLite scan history
* Defanged domain output
* Cached scan results
* Historical scan tracking
* Bot statistics dashboard

## Commands

### Scan a Domain

```text
!scan example.com
```

### View Recent Scan History

```text
!history
```

### View Bot Statistics

```text
!stats
```

### Manage Allowlist

```text
!allowlist list
!allowlist add example.com
!allowlist remove example.com
```

## Technologies Used

* Python
* Discord.py
* SQLite
* VirusTotal API
* Git
* GitHub

## Future Roadmap

* Slash Commands
* URLScan.io Integration
* Domain Age Lookups
* WHOIS Integration
* Attachment Scanning
* Case Management System
* Web Dashboard
* Cloud Hosting

## Security Notes

API keys and local databases are excluded from source control using `.gitignore`.

## Author

JD Wheeler

Cybersecurity student focused on threat detection, phishing analysis, incident response, and automation.
