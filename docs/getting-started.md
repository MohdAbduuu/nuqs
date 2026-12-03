# Getting started

## What you need

- **Go 1.27** or newer
- **Nmap**, installed and on your PATH (`brew install nmap` or `sudo apt install nmap`)

## Build

```bash
git clone https://github.com/nuqs-org/nuqs.git
cd nuqs
go build -o nuqs ./cmd/nuqs
./nuqs version
```

## Run a scan

```bash
./nuqs scan 192.168.1.1
```

You can give one or more targets:

| Target | Example |
|---|---|
| One IP | `192.168.1.1` |
| A network | `192.168.1.0/24` |
| A range (last part only) | `192.168.1.10-20` |
| A hostname | `router.lan` |

!!! warning "Only scan what you own"
    Scanning other people's networks without permission is illegal in most places.

## Useful flags

Flags can go before or after the targets.

| Flag | What it does |
|---|---|
| `-p 22,80,443` | Scan only these ports (default is Nmap's top 1000) |
| `-Pn` | Scan hosts even if they don't answer ping, same as `--discovery off` |
| `--discovery auto` | How to find hosts: `auto`, `icmp`, `arp`, `tcp` or `off` |
| `--udp` | Also scan the 20 most common UDP ports (needs root) |
| `--ping-only` | Only find which hosts are up, don't scan ports |
| `--json` | Print the report as JSON instead of text |
| `--workers 10` | How many checks run at the same time |
| `--timeout 30s` | Max time for one check |
| `--force` | Allow scanning more than 1024 addresses |
| `--nmap /path/to/nmap` | Use a specific Nmap binary |
| `--no-save` | Don't save this scan to the history |
| `--keep 200` | How many saved scans to keep, oldest are deleted first (`0` keeps all) |

## Reading the output

Progress goes to stderr and the report goes to stdout, so `./nuqs scan --json 10.0.0.1 > report.json` gives you a clean JSON file.

Every finding has:

- **Severity**, from info to critical
- **Evidence**, what we actually saw, so you can check it yourself
- **Fix**, what to do about it

If a check couldn't finish (timeout, connection reset and so on), it's listed under "Checks that could not finish". That's not a finding, it just means we couldn't tell.

## History

Every scan is saved, from the CLI and from the web UI, so you can look at it again later.

```bash
./nuqs history        # the last 20 scans, newest first
./nuqs history -n 0   # all of them
./nuqs history --json # the same history as JSON for scripts and jq
./nuqs show 12        # print scan 12 again, add --json for JSON
./nuqs delete 12      # remove scan 12 along with its hosts, findings and errors
```

## What changed

After every scan, Nuqs compares it with the last finished scan of the same targets and ports and prints one line:

```
Since scan 11 (2026-11-24 10:02): 1 new, 2 fixed, 5 still open. See what changed with: nuqs diff 12
```

```bash
./nuqs diff 12                        # scan 12 against the last scan of the same targets and ports
./nuqs diff 9 12                      # any two scans, older one first, add --json for JSON
./nuqs show --finding telnet-open     # timeline of one finding across scans of the same targets and ports
```

The web server has the same comparison as JSON at `GET /api/scans/12/diff`, or `GET /api/scans/12/diff?with=9` for two scans you pick. `with` has to be the older scan.

Findings are matched by check, host and port. A finding only counts as **fixed** when the newer scan looked again and didn't find it, and it says why: the port is no longer open, or the check no longer finds it. If the host didn't answer or the check couldn't finish, it's listed as **not checked** instead. Scans that stopped early aren't used for the automatic comparison, because everything they missed would look fixed.

Scans are saved in one file, `nuqs.db`, in `~/Library/Application Support/nuqs` on macOS and `~/.config/nuqs` on Linux. Set `NUQS_DATA_DIR` to keep it somewhere else.

By default, Nuqs keeps the last 200 saved scans and deletes the oldest ones after a new scan is saved. Change that with `--keep` on `nuqs scan` or `nuqs serve`, or set `NUQS_KEEP_SCANS` (`0` keeps all scans).

## Known CVEs

Every known CVE works like a check of its own. Download them once, and every scan after that matches each service's product and version against them:

```bash
./nuqs update            # the picked feeds, by default every CVE for the common network products and everything your scans have seen
./nuqs update --status   # every feed and how fresh it is
./nuqs rematch           # check the newest saved scans against the data again, no scanning
```

`nuqs update` gets the CVEs from [NVD](https://nvd.nist.gov), the list of CVEs attackers are using right now from [CISA (KEV)](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), and how likely each one is to be exploited from [EPSS](https://www.first.org/epss). After the first time it only downloads what changed, and if a source fails it keeps the old data for it. NVD limits how fast we can ask, so the first run takes a few minutes. A free [NVD API key](https://nvd.nist.gov/developers/request-an-api-key) in `NVD_API_KEY` makes it about 10 times faster.

No internet? Save the files somewhere else and import them with `nuqs update --from <folder>`. The folder can have `nvd/*.json` (pages from NVD's CVE API), `kev.json` and `epss.json`, `epss.csv` or `epss.csv.gz`, and OSV's `all.zip` per distro as `osv/Debian.zip`, `osv/Ubuntu.zip` and so on.

A CVE finding uses the CVE ID as its check, like `CVE-2024-6387`. Known exploited ones come first, then by severity, then by EPSS. Upgrading a product fixes all its CVEs, so the By Fix view groups them under one "Upgrade OpenSSH".

Network CVE findings are always **inferred**: we only saw a version number, and Linux distros often patch a bug without changing the version. Services Nmap only guessed from the port, or without a version, never get CVE findings.

**Retro-scan:** when new CVE data comes in, `nuqs update` checks the newest saved scan of every set of targets again, without scanning. New CVEs are added to that scan with "Found by retro-scan on <date>" and show up as new in `nuqs diff`. The web server does the same with `POST /api/cves/rematch`, and `GET /api/status` says how many CVEs it knows and how fresh they are.

To see a lot of CVEs at once, `lab/cve/docker-compose.yml` runs old Apache, nginx, Redis, MySQL and OpenSSH on 127.0.0.1 (the commands are at the top of the file).

### Picking what to download

`nuqs update` downloads the feeds you picked. By default that's CVEs for the network products, KEV and EPSS. Add or skip others:

```bash
./nuqs update --status                          # every feed, which ones are picked, how fresh
./nuqs update --use nvd-full,kev,epss           # every CVE in NVD (about 300,000) instead of network products only
./nuqs update --use nvd,kev,epss,osv-debian     # add Debian package advisories for logged in scans
./nuqs update --skip epss                       # skip one this time only
./nuqs update --remove osv-debian               # delete a feed's data
```

| Feed | What |
|---|---|
| `nvd` | About 7,000 CVEs for the products Nmap finds most, plus anything your scans saw |
| `nvd-full` | Every CVE in NVD, so any product with a CPE can match. Slow the first time without `NVD_API_KEY` |
| `kev`, `epss` | Known exploited and exploit chance, for every CVE above |
| `osv-debian`, `osv-ubuntu`, `osv-alpine`, `osv-rocky`, `osv-alma` | Distro package advisories from [OSV](https://osv.dev), for logged in scans |

In the web UI the same thing is on **Vulnerability data** in the sidebar: tick what you want, **Save and update now**, and each feed shows its progress. Every row has its own **Update** button, and distro feeds have **Remove**. With accounts, only admins can change it.

### Finding hosts

Before scanning ports Nmap checks which addresses have a device on them. **Auto** is right almost always:

- On your own network it uses ARP. Every device has to answer ARP to talk at all, so it finds even ones whose firewall blocks ping. ARP can't cross a router, so it only works there.
- On other networks it sends ICMP pings and TCP pings to ports 22, 80, 443, 445 and 3389, since Windows blocks ICMP by default.

ICMP, ARP and UDP send raw packets, which needs root. Run `sudo nuqs serve` or `sudo nuqs scan` to use them. Without root, Auto pings with TCP only and the other choices are greyed out. Under sudo Nuqs keeps its scans in root's folder, so keep one or the other.

Pick **Scan every address** (`-Pn`) when you know a host is there but it answers nothing, it's slower on big ranges.

The **Host discovery** scan only does this step, so it takes seconds and lists each device with its name. Names come from your DNS and from Windows file sharing (NetBIOS). On your own network it also shows the MAC address and who made the network card, like "Raspberry Pi" or "TP-Link". "Scan it" starts a full scan of that one host.

### UDP

DNS, SNMP, NTP and others run on UDP. Turn on UDP under Discovery (`--udp`) to also scan the 20 most common UDP ports. UDP is slow to scan, a closed port just says nothing, so it's only those 20. Checks talk TCP, so UDP services get CVE matching only.

### Logged in scans

From the outside Nuqs only sees version numbers, and distros patch without changing them. With a username and password it logs in to each host over SSH and reads the installed packages, then matches them against the distro's own advisories. Those findings are **confirmed**, and the fix says which package to upgrade and the command for it.

```bash
./nuqs update --use nvd,kev,epss,osv-debian
./nuqs scan --ssh-user admin 10.0.0.5          # asks for the password
NUQS_SSH_PASSWORD=... ./nuqs scan --ssh-user admin 10.0.0.0/24
```

In the web UI it's the **Credentials** section of a new scan.

- It only reads: one command lists the OS and packages (dpkg, rpm or apk), no root needed. Debian, Ubuntu, Alpine, Rocky Linux and AlmaLinux are supported.
- The password is never saved, not in the database, the report or the logs. Enter it again for each scan.
- Nuqs remembers each host's SSH key in `known_hosts` in the data folder. If a key changes it won't send the password and says so. Delete that host's line if you reinstalled it.
- Hosts it couldn't log in to show an `ssh-login` error saying why, the rest of the scan still works. Packages are saved with the scan, so retro-scan matches them again when new advisories come in.

To try it, the CVE lab has a Debian 12.0 with old packages on port 13023 (user `lab`, password `lab`), see the top of `lab/cve/docker-compose.yml`.

In the web UI, CVE findings say **known exploited** when attackers are using them, the Vulnerabilities tab can show only known exploited ones, only CVEs or only checks (the Type filter), the Check library shows how fresh the CVE data is, with a **Check saved scans again** button for retro-scan, and the **CVE library** lists every downloaded CVE, searchable by ID, product or description, with severity, known exploited and sort filters.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Scan finished (with or without findings) |
| 1 | Scan couldn't run, or was stopped |
| 2 | The command was typed wrong |
| 3 | `--fail-on` was set and the scan found something at or above that severity |

A stopped scan always exits with 1, even when `--fail-on` matched. Checks that couldn't finish don't change the code, so a scan with check errors and no findings at that level still exits with 0. The errors are listed in the report.

To fail a CI job on serious findings:

```bash
./nuqs scan --fail-on high 10.0.0.0/24
```

## Web UI

```bash
./nuqs serve
```

Then open http://127.0.0.1:9002. On the first start (when no accounts exist yet), `nuqs serve` prints a one-time setup code in the terminal—enter that code at `/setup` to create the initial **admin** account. After that, sign in normally, pick **New scan**, choose a scan type, enter a target and press **Launch**. Results show by host and by vulnerability, who started each scan, and you can follow a running scan live.

- **Team accounts & roles:** admins can open **Users** in the sidebar to add teammates (`admin` or `user`), change roles and issue one-time password reset codes. If someone is locked out, run `./nuqs user reset-password <username>` on the server machine to print a new one-time code.
- **Listening on the network (HTTPS):** plain HTTP only listens on this computer (`127.0.0.1` / `localhost`). To let teammates connect from their laptops over HTTPS, start with `./nuqs serve --addr 0.0.0.0:9002 --tls-self-signed` (or pass `--tls-cert` and `--tls-key`).
- **Allowed scan targets:** by default it only scans this computer (`127.0.0.0/8`). To scan your network too, start it with `./nuqs serve --allow 192.168.1.0/24`.
- One scan runs at a time. Every scan and account is saved in `nuqs.db`, so they're still there after a restart, and the CLI and the web UI share the same history.

## Other commands

```bash
./nuqs user reset-password <username>   # issue a one-time password reset code
./nuqs checks                           # list the built-in checks and how many CVEs we know
./nuqs version                          # print the version
```
