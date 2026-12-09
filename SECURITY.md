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

Reports are never sent automatically. Gulpsuite only opens a prefilled GitHub issue in your browser if you click **Report on GitHub**, and you submit it yourself. Before a report is saved, Gulpsuite replaces with `<redacted>` what it recognizes in the crash message and backtrace: URLs after the scheme, host names, IPv4 and IPv6 addresses, email addresses, the values of the `Cookie`, `Set-Cookie`, `Authorization`, `Proxy-Authorization`, `Host`, `Origin`, `Referer`, `X-Api-Key`, `X-Auth-Token` and `X-CSRF-Token` headers, secret-named fields such as `password=`, `access_token=` or `session_id=`, and runs of 24 or more hex or base64 characters. This redaction is best effort. It does not recognize everything: for example, a host name that ends like a file name (`.rs`, `.json`), a cut-off header name, or a short secret in a field with an ordinary name stays as it is. Check the report, and edit it, before you submit it. To report a vulnerability, use the private process above instead of a public crash report.
