# Logged-in scans

Most of an application sits behind its login. A logged-in scan crawls and audits as a signed-in user, keeps checking that it is still signed in, and logs in again when it can.

Each scan has its own cookie jar. Scan traffic never changes the session you browse with in the built-in browser, and a logout during a scan does not log you out.

## Choosing how the scan logs in

Open **New scan** and go to the **Application login** step. Pick one method:

| Method | Use it when | Logs in again on its own |
|---|---|---|
| **No login** | The site needs no login. | — |
| **Use the browser's current session** | You can log in in the built-in browser, including with single sign-on or a one-time code. | No |
| **Username and password** | The site has an ordinary login form. | Yes |
| **Recorded login** | The login takes several steps, or the form is unusual. | Yes |
| **Headers or token** | The site takes an API token or a fixed cookie. | No |

The scan logs in before the crawl. If the login fails, the scan stops before it sends any audit traffic and the task Summary says why.

### Use the browser's current session

1. Open the built-in browser and log in to the site.
2. Start the scan with **Use the browser's current session**.

The scan copies into its own jar the cookies the proxy has seen for the scan's hosts: every cookie whose domain matches a host in the scope or a start URL's host (a cookie for `example.com` also counts for a `www.example.com` scope), and, when subdomains are in scope, cookies set by an in-scope subdomain. Paths in the scope do not filter cookies, and excluded hosts are left out. If the proxy holds no such cookie, the login fails with `No cookies for <host> in the proxy. Log in with Gulpsuite's browser first.` and the scan does not run.

It cannot log in again by itself: if the session ends, the scan pauses until you log in again in the browser and resume.

### Username and password

Enter the username and password. The **Login page URL** is optional:

- With a URL, the scan uses the login form on that page.
- Without one, it looks for a form with a password field on the start URLs, and then on the pages they link to. A start URL that redirects to the login page works.

The scan fills the password field and the text or email field before it, keeps every other field (hidden fields such as CSRF tokens included), and submits the form with its own method and action. It follows redirects and keeps the cookies set on the way.

### Recorded login

The recording comes from the open project: when the project holds a saved login recording, it is listed under **Recorded login** and you pick it. Gulpsuite cannot record a login yet, so without such a project there is nothing to pick; **Username and password**, **Use the browser's current session** or **Headers or token** cover most sites.

The scan replays its steps in order. Markers such as `{{csrf}}` and `{{cookie:name}}` are filled from the live responses, so a fresh anti-forgery token is used each time. The `Cookie` header captured in the recording is dropped; the scan sends the cookies it has received instead.

### Headers or token

Enter one header per line, for example:

```
Authorization: Bearer eyJhbGciOi...
Cookie: sid=4f2a9c
```

The headers are added to every scan request. A header a request already carries is kept as it is. The scan cannot renew a token: when it expires, the scan pauses.

## The session check

The scan needs to know when its session has ended, for example because it expired or the server logged it out.

- **Automatic** (the default): after logging in, the scan requests up to five in-scope pages, start URLs first, with and without the session. It keeps the page whose two answers differ most: a different status, a redirect to a login page, a login form shown only when logged out, or a clearly different page size. If no page differs, the session check is off and the task's Event log says so.
- **Use this check**: give a URL that needs the session and the text (or a regular expression) the page shows while you are logged in, such as `Welcome` or `Log out`.

The check runs every 50 scan requests, and straight after any answer that looks logged out: a `401`, a redirect to the login page or a login-looking path, or a login form on a page that did not have one.

When the check fails:

- **Username and password** and **Recorded login** log in again, one login at a time, and send the request that noticed the loss once more. After three failed logins in a row, the scan pauses.
- **Use the browser's current session** and **Headers or token** pause the scan straight away.

A paused scan sends nothing. The task shows **Session lost. Log in again in the browser, then resume.** Log in again (in the browser, for the current session) and click **Resume**. The scan logs in again first and continues only once that works; otherwise it stays paused and shows why.

## Session states

The task Summary shows the session state:

| State | Meaning |
|---|---|
| **Logged in** | The scan is logged in and its session check passes. |
| **Re-logging in** | The session ended and the scan is logging in again. |
| **Lost (paused)** | The scan could not log in again. It is paused until you resume it. |
| **Not used** | The scan runs without a login. |

Re-logins and losses are also listed in the task's Event log.

## What the scan leaves alone

So that a scan does not end its own session or lock the account, a logged-in scan:

- never follows or requests logout links: paths or link text matching `logout`, `log-out`, `signout`, `sign-out`, `logoff`, `log-off`, `signoff`, `endsession` or `end-session`, in any letter case and with `_` read as `-` (so `/users/sign_out` and `end_session` count);
- never uses the session cookies, or fields that carry an anti-forgery token (such as `csrf` or `authenticity_token`), as insertion points;
- never audits the login page, and never fuzzes the login fields where the login submits them.

## Limits

- One user per scan. To compare roles, run one scan per user.
- Multi-factor and single sign-on logins are not automated. Log in in the browser and use **Use the browser's current session**.
- The session is used by scans only, not by Repeater or Intruder.
