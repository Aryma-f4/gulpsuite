# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 0.1.0   | :white_check_mark: |
| 0.0.9   | :white_check_mark: |
| 0.0.8   | :white_check_mark: |
| 0.0.7   | :white_check_mark: |
| 0.0.6   | :white_check_mark: |
| 0.0.5   | :white_check_mark: |
| 0.0.4   | :white_check_mark: |
| 0.0.3   | :white_check_mark: |
| 0.0.2   | :white_check_mark: |
| 0.0.1   | :white_check_mark: |

## Reporting a Vulnerability

If you discover a security vulnerability within Gulpsuite itself (such as a parser flaw, certificate generation issue, or auto-updater verification bug), please report it privately via [GitHub Security Advisories](https://github.com/Aryma-f4/gulpsuite/security/advisories/new) rather than opening a public issue.

## Responsible & Authorized Use

Gulpsuite is designed strictly for authorized web application security testing, bug bounty hunting within program scope, penetration testing engagements, and security research. Always obtain explicit permission before scanning or intercepting traffic for any target.

## Crash reports

When Gulpsuite crashes, it saves a crash report in the crash folder on your computer:

- macOS: `~/Library/Application Support/Gulpsuite/crashes`
- Windows: `%LOCALAPPDATA%\Gulpsuite\crashes`
- Linux: `$XDG_DATA_HOME/gulpsuite/crashes` (default `~/.local/share/gulpsuite/crashes`)

Reports are never sent automatically. Gulpsuite only opens a prefilled GitHub issue in your browser if you click **Report on GitHub**, and you submit it yourself. Redaction of addresses, cookies, authorization headers, long tokens and email addresses is best effort, so check the report before you submit it. To report a vulnerability, use the private process above instead of a public crash report.
