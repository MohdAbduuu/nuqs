<!-- Every screen in the web UI, what's on it, and the week we build it. -->

# Pages

Every screen in the UI. The week says when it's built, see the [roadmap](../roadmap.md).

Wireframes for each page are made in W1 and saved in `docs/ui/wireframes/`.

## For FYP-I (by 5 Dec)

### Setup, Login & Password Reset (W2)

- **First-run setup (`/setup`):** enter the one-time setup code printed in the terminal when `nuqs serve` starts with no accounts, then choose the first admin username and password. Once claimed, the code stops working permanently.
- **Sign in (`/login`):** username and password with rate limiting and persisted server-side sessions (`HttpOnly`, `SameSite=Strict`, `Secure` on HTTPS).
- **Set or reset password (`/reset-password`):** enter a username and a one-time reset code issued by an admin on `/users` or via `nuqs user reset-password <name>` on the server.

### Users (Admin only)

- Add teammates with a role (`admin` or `user`) and receive a one-time code so they choose their own password
- Change roles, issue password reset codes (revoking existing sessions) and remove accounts (with self-delete protection and a requirement that at least one admin who can sign in remains)

### Scans (W2)

The home page, like the scan list in other scanners:

- Every saved scan (history, newest first by default): name, targets, type, status with the real time it took, and findings by severity, sortable by any column (**Name**, **Type**, **Status**, **Results**, and **Started**)
- A **Compare** button (when at least two scans exist) and a **New scan** button in the toolbar
- With no scans yet, a **Scan 127.0.0.1** button that just starts one

### Compare scans

Pick any two saved scans — or compare a scan with the **last scan of the same targets** — at `/scans/compare`:

- Uses `GET /api/scans/{id}/diff?with=<id>` and shows warning notes when the comparison is less certain (stopped/failed scan or different targets/ports)
- Groups findings into **New**, **Fixed** (with the reason: "port no longer open" or "check no longer finds it"), **Still open**, and **Not checked** (host down or check error)
- Every finding links directly to its detail page with its **Timeline across scans**
- Includes a **Run again** button to start a new scan with the same settings

### New scan (W2)

Two steps, the usual scanner flow:

1. **Pick a scan type** from cards grouped into Discovery and Vulnerabilities: Host discovery (only finds which devices are up), Quick, Full and Custom
2. **Settings** for that type, in sections on the left like System Settings:
   - **Basic:** name, description and targets, with a live address count, a **Use my network** button, and a check before scans over 1,024 addresses
   - **Discovery:** port presets in plain words, UDP, faster service detection, and how to find hosts (Auto, ICMP, ARP, TCP or every address)
   - **Advanced:** check timeout and checks at once
   - **Launch** and **Cancel** in the toolbar. Changing a setting keeps the type and adds a **modified** tag
- If the target isn't in the allowed list, it says so before the scan starts, not after

### Scan keyboard shortcuts

- Press **Enter** in a single-line scan settings field to launch the scan.
- Press **Escape** on a running scan page to open the stop confirmation. Open dialogs and text fields keep their own keyboard behavior.

### Scan results (W2)

The main screen. Three tabs:

- **By fix:** one card per fix, like "Upgrade the glibc package, 8 findings, 1 host", most urgent first. Open it for how to fix it (each text once, with a Copy button) and the list of vulnerabilities it gets rid of
- **By host:** each host, its open ports and its findings
- **All findings:** a plain table you can sort and filter by severity, host, check and confidence

A short **since last scan** card at the top ("2 new, 3 fixed, 10 still open") links straight to **Compare**, and the toolbar includes **Run again** (starts a new scan with the same settings) and **Compare**.

Finished scans can be exported as JSON, a self-contained printable HTML report,
PDF or spreadsheet-ready CSV. Admins and the user who started a scan can remove
a finished, stopped or failed scan with the **Delete** button and its
confirmation dialog (running scans must be stopped first, and the button is
hidden for other users).

### Finding detail (W2)

- Title, severity, link to the check in the library and **confirmed** or **inferred**
- **Why it matters:** plain-words explanation shared from `check.Info.Description`
- **What we saw:** multi-line evidence and detected service details for every affected host
- **How to fix it:** the fix text with a **Copy fix** button
- **References:** links to standards, vendor docs and CVEs shared from `check.Info.References`
- First seen, last seen and a timeline across scans of the same targets and ports (open, fixed, not checked), flagging findings that came back after being fixed
- A **Check again** button that re-runs just this check on just this host

### Check library (`/checks` and `/checks/{id}`)

- Searchable grid of short cards showing severity, title and the first line of the check's description
- Clicking any card opens `/checks/{id}` with the full plain-words description, fix, where the check runs (services and ports) and source links

### Assets (`/assets` and `/assets/{address}`)

- Every device the saved scans found: address and name, maker and MAC, OS, open ports, findings from the newest port scan, last seen
- Search, and tabs for All, With findings, Known exploited and Not scanned yet
- One asset: findings with a link to that scan's host page, open ports, every scan that saw it, and a Scan this host button

### History (W2)

Every past scan: when, target, how long it took, findings. Tick any two to compare them.

### Compare (W2)

Two scans side by side: **new**, **fixed** and **still open**, each as its own list.

## For FYP-II

| Page | Week | What it adds |
|---|---|---|
| Live scan | W6 | Hosts filling in as they finish, what's running right now, time left, a stop button |
| Beginner mode | W6 | A **Scan my network** button on Home, finds the local network by itself |
| Checks | W6 | Every check, what it looks for in plain words, and its fix |
| Data feeds | W6 | How fresh each vulnerability source is, an **Update now** button |
| Credentials | W7 | Add SSH logins, with a **Test** button that says exactly what's wrong |
| Verify | W9 | **Verify** and **How do I fix this?** buttons on a finding, every AI step shown |
| Reports | W10 | Download HTML, PDF, CSV or SARIF, summary or technical |
| Schedules and alerts | W10 | Run scans daily or weekly, send email or webhook alerts |
| Windows credentials | W11 | WinRM logins, with the same **Test** button |
| Workers | W12 | Scan workers on other networks, online or offline |
| Audit log | W12 | Audit log of sign-ins, role changes and scans |

## The look

- Clean and quiet, lots of white space, like the logo: dark ink, one teal accent
- Severity colours used only for severity: critical, high, medium, low, info
- Light and dark mode (W6)
- Works on a phone, the tables turn into cards on small screens
- System fonts, nothing to download
