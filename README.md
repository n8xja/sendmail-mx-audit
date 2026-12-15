# sendmail-mx-audit

Finds domains in sendmail's `/etc/mail/local-host-names` that are no longer
hosted on this server, then backs up and removes them from `local-host-names`
and the related sendmail files.

Runs on the system Python of CentOS 6.10 (Python 2.6) and later, Python 3
included. Uses only the standard library plus `dig`.

## How it decides

For every domain in `local-host-names` the script:

1. finds the zone the domain is in and that zone's authoritative name servers,
2. asks those name servers directly (non-recursive) for the domain's MX records,
3. checks each MX host: it counts as this server if its name matches a
   `--local-mx` pattern, or if one of its addresses belongs to this server
   (read from `ip addr`, plus any `--extra-ip`). A domain with no MX falls
   back to its A/AAAA record, as SMTP does.

| Result    | When                                                                       | Action  |
|-----------|----------------------------------------------------------------------------|---------|
| `KEEP`    | an MX host matches `--local-mx` or resolves to this server (or, with no MX, the A/AAAA record does) | kept |
| `REMOVE`  | NXDOMAIN, null MX, MX/A points elsewhere, or no MX and no A/AAAA            | removed |
| `UNKNOWN` | timeout, SERVFAIL, REFUSED or lame delegation: no clear answer              | kept    |
| `SKIP`    | `localhost`, this server's own hostname, `[IP]` literals, `--exclude`       | kept    |

## What it changes

After showing the list and every planned line change, it asks
**"Are you sure you want to modify these files?"**. If you answer yes, it:

- backs up each file it will change as `<file>.YYYYmmdd-HHMMSS.bak`, before writing anything,
- removes the domains from:
  - `local-host-names` and `relay-domains`: the domain entry,
  - `virtusertable`: `user@domain` and `@domain` keys,
  - `mailertable`: `domain` and `.domain` keys,
  - `access`: only entries that let mail in or through for the domain
    (`domain RELAY`, `To:domain RELAY`, `To:user@domain OK`). Anti-spam entries
    such as `From:domain REJECT` are kept and listed for review,
- rebuilds `virtusertable.db`, `access.db` and `mailertable.db` with `makemap hash`,
  if those `.db` files exist,
- asks **"Restart sendmail now?"** (`service sendmail restart`, or `systemctl` on CentOS 7+).

Lines that still mention a removed domain but weren't removed (for example a
forward to `bob@removed-domain.com`) are listed for you to review by hand.

## Requirements

```bash
yum install bind-utils
```

## Usage

Always start with a dry run:

```bash
python sendmail_mx_audit.py --dry-run --verbose
```

Then run it for real as root:

```bash
python sendmail_mx_audit.py
```

Common options:

| Option | Purpose |
|--------|---------|
| `-n`, `--dry-run` | check and show the planned changes, change nothing |
| `-f FILE` | local-host-names path (default `/etc/mail/local-host-names`) |
| `-i IP`, `--extra-ip IP` | extra address that counts as this server, e.g. a public NAT address |
| `-m HOST`, `--local-mx HOST` | MX host name that counts as this server, whatever it resolves to; wildcards allowed (`*.ezwv.com`) |
| `-x DOMAIN`, `--exclude DOMAIN` | never remove this domain |
| `-r IP`, `--resolver IP` | use this recursive resolver, e.g. `8.8.8.8` |
| `-o FILE`, `--other-file FILE` | clean this file instead of the default related files (repeatable) |
| `--no-other-files` | only change local-host-names |
| `-b DIR` | put backups in DIR instead of next to each file |
| `-l FILE` | also write the not-hosted domains to FILE |
| `-j N` | domains checked in parallel (default 5) |
| `-v` | show DNS details for every domain |

Run `--help` for the full list.

## Things to watch for

- **NAT:** if the server only has private addresses, pass its public address with
  `--extra-ip`, or every domain will look like it's hosted elsewhere. The script
  warns you if no domain at all is found to be hosted here.
- **Outside spam filters / shared MX names:** if MX records point to a filtering
  service or a shared mail host name that relays to this server, list those
  names with `--local-mx`, for example:

  ```bash
  python sendmail_mx_audit.py --dry-run --local-mx virdom.ezwv.com --local-mx '*.mailfilter.example'
  ```

  Quote wildcard patterns so the shell doesn't expand them. A pattern like
  `*.ezwv.com` matches `virdom.ezwv.com` but not `ezwv.com` itself.
- **Local DNS server:** if this server also runs BIND for these domains and
  `/etc/resolv.conf` points at it, old local zones can hide the real answers. The
  script warns you; use `--resolver 8.8.8.8`.

## Restoring

```bash
cp -p /etc/mail/local-host-names.YYYYmmdd-HHMMSS.bak /etc/mail/local-host-names
```

Do the same for any other file that was changed, rebuild the maps
(`make -C /etc/mail`, or `makemap hash /etc/mail/virtusertable < /etc/mail/virtusertable`)
and restart sendmail.
