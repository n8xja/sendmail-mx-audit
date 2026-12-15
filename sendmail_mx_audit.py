#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
sendmail_mx_audit.py

Find domains in sendmail's local-host-names file that are no longer hosted on
this server, and (after confirmation) remove them from local-host-names and
from the related sendmail files (virtusertable, access, mailertable,
relay-domains).

For every domain in local-host-names the script:
  1. finds the zone that holds the domain and its authoritative name servers,
  2. asks those name servers directly (non-recursive) for the domain's MX,
  3. resolves each MX host and checks whether any address belongs to this
     server.  Domains with no MX fall back to their A/AAAA record, as SMTP does.

A domain is marked for removal only on a clear answer:
  - the domain does not exist (NXDOMAIN from an authoritative server),
  - it has a null MX (RFC 7505),
  - its MX hosts (or, with no MX, its A/AAAA records) point elsewhere,
  - it has neither MX nor A/AAAA records.
Timeouts, SERVFAIL, REFUSED and lame delegations make the result UNKNOWN,
and UNKNOWN domains are always kept.

Runs on the system Python of CentOS 6.10 (Python 2.6) and later, including
Python 3.  Needs only the standard library plus the 'dig' command
(package bind-utils).

Run with --help for options.  Use --dry-run first.
"""

from __future__ import print_function

import datetime
import fnmatch
import io
import optparse
import os
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading

try:
    import Queue as queue  # Python 2
except ImportError:
    import queue  # Python 3

try:
    read_input = raw_input  # Python 2
except NameError:
    read_input = input  # Python 3

__version__ = '1.1.0'

DEFAULT_FILE = '/etc/mail/local-host-names'
DEFAULT_OTHER_FILES = ('virtusertable', 'access', 'mailertable', 'relay-domains')

KEEP = 'KEEP'          # hosted on this server
REMOVE = 'REMOVE'      # clearly not hosted on this server
UNKNOWN = 'UNKNOWN'    # DNS could not give a clear answer; kept
SKIP = 'SKIP'          # not checked (protected, IP literal, excluded, ...)

ERROR_STATUSES = ('TIMEOUT', 'SERVFAIL', 'REFUSED', 'ERROR', 'FORMERR', 'NOTIMP')

OPTS = None            # parsed command-line options
LOCAL_IPS = set()      # normalised addresses that belong to this server
DIG = None             # path to dig


# --------------------------------------------------------------------------
# small helpers
# --------------------------------------------------------------------------

def err(msg):
    sys.stderr.write('ERROR: %s\n' % msg)


def warn(msg):
    sys.stderr.write('WARNING: %s\n' % msg)


def norm_name(name):
    """Lower-case a DNS name and drop the trailing dot."""
    return name.strip().rstrip('.').lower()


def norm_ip(text):
    """Return a canonical form of an IPv4/IPv6 address, or None."""
    text = text.strip().strip('[]').split('%')[0]
    if text.lower().startswith('ipv6:'):
        text = text[5:]
    for family in (socket.AF_INET, socket.AF_INET6):
        try:
            return socket.inet_ntop(family, socket.inet_pton(family, text))
        except (socket.error, ValueError):
            pass
    return None


def which(program):
    """Find a program on PATH, also looking in the sbin directories."""
    paths = os.environ.get('PATH', '').split(os.pathsep)
    paths += ['/usr/sbin', '/sbin', '/usr/bin', '/bin', '/usr/local/sbin', '/usr/local/bin']
    for d in paths:
        p = os.path.join(d, program)
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    return None


def run_cmd(cmd, stdin=None):
    """Run a command; return (returncode, stdout, stderr) as text."""
    try:
        p = subprocess.Popen(cmd, stdin=stdin, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, universal_newlines=True)
    except OSError as e:
        return 127, '', str(e)
    out, errout = p.communicate()
    return p.returncode, out, errout


def read_lines(path):
    """Read a file as a list of lines, keeping line endings and every byte."""
    f = io.open(path, 'r', encoding='latin-1', newline='')
    try:
        return f.readlines()
    finally:
        f.close()


def line_ending(line):
    return line[len(line.rstrip('\r\n')):]


def confirm(question):
    try:
        answer = read_input('%s [y/N]: ' % question)
    except (EOFError, KeyboardInterrupt):
        print()
        return False
    return answer.strip().lower() in ('y', 'yes')


# --------------------------------------------------------------------------
# DNS via dig
# --------------------------------------------------------------------------

RE_STATUS = re.compile(r'status:\s*([A-Z]+)')
RE_FLAGS = re.compile(r';;\s*flags:\s*([^;]*);')


class DigResult(object):
    def __init__(self):
        self.status = None     # NOERROR, NXDOMAIN, SERVFAIL, ..., TIMEOUT, ERROR
        self.flags = []
        self.answer = []       # list of (owner, type, rdata)
        self.authority = []
        self.error = ''
        self.server = None

    def records(self, rtype, owner=None):
        out = []
        for o, t, data in self.answer:
            if t == rtype and (owner is None or norm_name(o) == norm_name(owner)):
                out.append(data)
        return out


def dig(qname, qtype, server=None, recurse=True):
    """Run one dig query and parse the result."""
    if server is None and OPTS.resolver:
        server = OPTS.resolver
    cmd = [DIG, '+time=%d' % OPTS.timeout, '+tries=%d' % OPTS.tries,
           '+noall', '+comments', '+answer', '+authority']
    if not recurse:
        cmd.append('+norecurse')
    if server:
        cmd.append('@' + server)
    cmd += [qname, qtype]

    rc, out, errout = run_cmd(cmd)
    res = DigResult()
    res.server = server
    m = RE_STATUS.search(out)
    if not m:
        if rc == 9 or 'timed out' in out or 'no servers could be reached' in out:
            res.status = 'TIMEOUT'
        else:
            res.status = 'ERROR'
        text = (errout or out).strip().splitlines()
        res.error = text[-1].lstrip('; ') if text else 'dig exit code %d' % rc
        return res

    res.status = m.group(1)
    fm = RE_FLAGS.search(out)
    if fm:
        res.flags = fm.group(1).split()

    section = None
    for line in out.splitlines():
        s = line.strip()
        if not s:
            continue
        if s.startswith(';'):
            u = s.upper()
            if 'ANSWER SECTION' in u:
                section = res.answer
            elif 'AUTHORITY SECTION' in u:
                section = res.authority
            elif 'SECTION' in u:
                section = None
            continue
        if section is None:
            continue
        parts = s.split()
        # owner TTL CLASS TYPE RDATA...
        if len(parts) >= 5 and parts[2].upper() == 'IN':
            section.append((parts[0], parts[3].upper(), ' '.join(parts[4:])))
        elif len(parts) >= 4 and parts[1].upper() == 'IN':
            section.append((parts[0], parts[2].upper(), ' '.join(parts[3:])))
    return res


def resolve_host(host, want_v6=True):
    """
    Resolve a host name to addresses with the recursive resolver.
    Returns (list_of_ips, error).  error is set only when the lookup failed
    in a way that does not give a clear answer (timeout, SERVFAIL, ...).
    A host that does not exist gives ([], None).
    """
    ip = norm_ip(host)
    if ip:
        return [ip], None
    ips = []
    errors = []
    qtypes = ['A', 'AAAA'] if want_v6 else ['A']
    for qtype in qtypes:
        r = dig(host, qtype)
        if r.status in ERROR_STATUSES:
            errors.append('%s %s: %s' % (qtype, r.status, r.error) if r.error
                          else '%s %s' % (qtype, r.status))
            continue
        for data in r.records(qtype):
            n = norm_ip(data)
            if n and n not in ips:
                ips.append(n)
    if ips:
        return ips, None
    if errors:
        return [], '; '.join(errors)
    return [], None


def find_zone(domain):
    """
    Walk up from the domain until a name with NS records is found.
    Returns (zone, ns_hosts, error).
    """
    labels = domain.split('.')
    for i in range(len(labels)):
        name = '.'.join(labels[i:])
        r = dig(name, 'NS')
        if r.status in ('NOERROR', 'NXDOMAIN'):
            ns = [norm_name(x) for x in r.records('NS', owner=name)]
            if r.status == 'NOERROR' and ns:
                return name, ns, None
            continue  # not a zone apex (or does not exist): try the parent
        return None, [], 'NS lookup for %s failed: %s %s' % (name, r.status, r.error)
    return None, [], 'no zone found for %s' % domain


_ns_cache = {}
_ns_lock = threading.Lock()


def get_ns_ips(zone, ns_hosts):
    """Resolve the name servers of a zone to IPs (cached per zone)."""
    _ns_lock.acquire()
    try:
        if zone in _ns_cache:
            return _ns_cache[zone]
    finally:
        _ns_lock.release()

    ips = []
    errors = []
    for host in ns_hosts:
        addrs, e = resolve_host(host, want_v6=OPTS.ipv6)
        if e:
            errors.append('%s: %s' % (host, e))
        for a in addrs:
            if a not in ips:
                ips.append(a)
    result = (ips, '; '.join(errors))
    if ips:
        _ns_lock.acquire()
        try:
            _ns_cache[zone] = result
        finally:
            _ns_lock.release()
    return result


def auth_query(name, qtype, ns_ips):
    """
    Ask the authoritative servers directly (no recursion).
    Returns (DigResult, None) from the first server that answers
    authoritatively, or (None, error_text).
    """
    errors = []
    for ip in ns_ips:
        r = dig(name, qtype, server=ip, recurse=False)
        if r.status in ('NOERROR', 'NXDOMAIN'):
            if 'aa' in r.flags:
                return r, None
            errors.append('%s: answer not authoritative (lame delegation)' % ip)
        else:
            errors.append('%s: %s' % (ip, r.status))
    return None, '; '.join(errors) or 'no name server addresses'


# --------------------------------------------------------------------------
# checking one domain
# --------------------------------------------------------------------------

class Result(object):
    def __init__(self, domain):
        self.domain = domain
        self.status = None
        self.reason = ''
        self.details = []

    def set(self, status, reason):
        self.status = status
        self.reason = reason
        return self


def local_mx_match(host):
    """Return the --local-mx pattern that matches an MX host name, or None."""
    host = norm_name(host)
    for pattern in OPTS.local_mx:
        if fnmatch.fnmatchcase(host, pattern):
            return pattern
    return None


def check_targets(res, targets, what):
    """
    targets: list of host names (MX hosts) to test against LOCAL_IPS.
    Sets KEEP / REMOVE / UNKNOWN on res.
    """
    unknown = []
    described = []
    for host in targets:
        pattern = local_mx_match(host)
        if pattern:
            res.details.append('%s %s matches --local-mx %s' % (what, host, pattern))
            return res.set(KEEP, '%s %s matches --local-mx %s' % (what, host, pattern))
        ips, e = resolve_host(host)
        local = [ip for ip in ips if ip in LOCAL_IPS]
        res.details.append('%s %s -> %s' % (what, host, ', '.join(ips) or (e or 'no address')))
        if local:
            return res.set(KEEP, '%s %s is this server (%s)' % (what, host, ', '.join(local)))
        if e:
            unknown.append('%s (%s)' % (host, e))
        else:
            described.append('%s [%s]' % (host, ', '.join(ips) or 'no address'))
    if unknown:
        return res.set(UNKNOWN, 'no %s is local, but could not resolve: %s'
                       % (what, '; '.join(unknown)))
    return res.set(REMOVE, '%s points elsewhere: %s' % (what, ', '.join(described)))


def check_domain(domain):
    res = Result(domain)

    zone, ns_hosts, e = find_zone(domain)
    if e:
        return res.set(UNKNOWN, e)
    res.details.append('zone %s, name servers: %s' % (zone, ', '.join(ns_hosts)))

    ns_ips, e = get_ns_ips(zone, ns_hosts)
    if not ns_ips:
        return res.set(UNKNOWN, 'could not resolve the name servers of %s: %s' % (zone, e))

    r, e = auth_query(domain, 'MX', ns_ips)
    if r is None:
        return res.set(UNKNOWN, 'no authoritative MX answer: %s' % e)
    res.details.append('MX answer from %s: %s' % (r.server, r.status))

    if r.status == 'NXDOMAIN':
        return res.set(REMOVE, 'domain does not exist (NXDOMAIN from %s)' % r.server)

    mx_rdata = r.records('MX', owner=domain)
    cnames = r.records('CNAME', owner=domain)
    if not mx_rdata and cnames:
        # The domain is an alias: follow it with the recursive resolver.
        target = norm_name(cnames[0])
        res.details.append('%s is a CNAME for %s' % (domain, target))
        r2 = dig(target, 'MX')
        if r2.status in ERROR_STATUSES:
            return res.set(UNKNOWN, 'MX lookup for CNAME target %s failed: %s'
                           % (target, r2.status))
        if r2.status == 'NXDOMAIN':
            return res.set(REMOVE, 'CNAME target %s does not exist' % target)
        mx_rdata = r2.records('MX')

    mx = []
    for data in mx_rdata:
        parts = data.split()
        if len(parts) == 2:
            try:
                mx.append((int(parts[0]), norm_name(parts[1])))
            except ValueError:
                pass
    mx.sort()

    if mx:
        hosts = [h for _, h in mx]
        if hosts == ['']:
            return res.set(REMOVE, 'null MX (domain accepts no mail)')
        return check_targets(res, [h for h in hosts if h], 'MX')

    # No MX: SMTP falls back to the domain's own A/AAAA records.
    ips, e = resolve_host(domain)
    res.details.append('no MX; A/AAAA -> %s' % (', '.join(ips) or (e or 'none')))
    local = [ip for ip in ips if ip in LOCAL_IPS]
    if local:
        return res.set(KEEP, 'no MX; A/AAAA record is this server (%s)' % ', '.join(local))
    if e:
        return res.set(UNKNOWN, 'no MX; A/AAAA lookup failed: %s' % e)
    if ips:
        return res.set(REMOVE, 'no MX; A/AAAA points elsewhere (%s)' % ', '.join(ips))
    return res.set(REMOVE, 'no MX and no A/AAAA record (cannot receive mail)')


def check_all(domains):
    """Check domains in parallel threads; return {domain: Result}."""
    work = queue.Queue()
    for d in domains:
        work.put(d)
    results = {}
    lock = threading.Lock()
    counter = [0]
    total = len(domains)

    def worker():
        while True:
            try:
                d = work.get_nowait()
            except queue.Empty:
                return
            try:
                r = check_domain(d)
            except Exception as e:  # never let one domain stop the run
                r = Result(d).set(UNKNOWN, 'internal error: %s' % e)
            lock.acquire()
            try:
                results[d] = r
                counter[0] += 1
                if not OPTS.quiet:
                    sys.stderr.write('[%d/%d] %-8s %s\n' % (counter[0], total, r.status, d))
            finally:
                lock.release()

    threads = []
    for _ in range(max(1, min(OPTS.jobs, total))):
        t = threading.Thread(target=worker)
        t.daemon = True
        t.start()
        threads.append(t)
    for t in threads:
        while t.is_alive():
            t.join(0.5)
    return results


# --------------------------------------------------------------------------
# this server's addresses
# --------------------------------------------------------------------------

def get_local_ips():
    ips = set()
    for cmd in (['ip', '-o', 'addr', 'show'], ['/sbin/ip', '-o', 'addr', 'show']):
        rc, out, _ = run_cmd(cmd)
        if rc == 0:
            for m in re.finditer(r'\binet6?\s+([0-9A-Fa-f:.]+)', out):
                n = norm_ip(m.group(1))
                if n:
                    ips.add(n)
            break
    if not ips:
        for cmd in (['ifconfig', '-a'], ['/sbin/ifconfig', '-a']):
            rc, out, _ = run_cmd(cmd)
            if rc == 0:
                for m in re.finditer(r'\binet6?\s+(?:addr:\s*)?([0-9A-Fa-f:.]+)', out):
                    n = norm_ip(m.group(1))
                    if n:
                        ips.add(n)
                break
    return ips


def resolver_is_local():
    """True if /etc/resolv.conf points at this server (e.g. a local BIND)."""
    try:
        f = open('/etc/resolv.conf')
        try:
            text = f.read()
        finally:
            f.close()
    except IOError:
        return False
    for m in re.finditer(r'^\s*nameserver\s+(\S+)', text, re.M):
        ip = norm_ip(m.group(1))
        if ip and (ip.startswith('127.') or ip == '::1' or ip in LOCAL_IPS):
            return True
    return False


# --------------------------------------------------------------------------
# reading local-host-names
# --------------------------------------------------------------------------

RE_DOMAIN = re.compile(r'^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)+$')


def read_entries(path):
    """Return the entries of a sendmail class file, in order, without duplicates."""
    entries = []
    seen = set()
    for line in read_lines(path):
        s = line.strip()
        if not s or s.startswith('#'):
            continue
        for word in s.split():
            key = norm_name(word)
            if key not in seen:
                seen.add(key)
                entries.append(word.strip())
    return entries


def protected_names():
    names = set(['localhost', 'localhost.localdomain', 'localhost4',
                 'localhost4.localdomain4', 'localhost6', 'localhost6.localdomain6'])
    for n in (socket.gethostname(), socket.getfqdn()):
        if n:
            names.add(norm_name(n))
            names.add(norm_name(n).split('.')[0])
    return names


# --------------------------------------------------------------------------
# planning file changes
# --------------------------------------------------------------------------

class FilePlan(object):
    def __init__(self, path, kind):
        self.path = path
        self.kind = kind          # 'class', 'virtusertable', 'mailertable', 'access', 'review'
        self.old_lines = []
        self.new_lines = []
        self.changes = []         # (line_no, old_line, new_line_or_None)
        self.review = []          # (line_no, line) mentioning a removed domain, left alone

    def changed(self):
        return bool(self.changes)


def mention_regex(domains):
    parts = [re.escape(d) for d in sorted(domains, key=len, reverse=True)]
    return re.compile(r'(?<![A-Za-z0-9-])(?:%s)(?![A-Za-z0-9-]|\.[A-Za-z0-9])' % '|'.join(parts),
                      re.I)


ACCESS_RELAY_ACTIONS = ('RELAY', 'OK')


def map_line_removable(kind, key, value, remove):
    """Decide whether a map entry belongs to a removed domain."""
    k = key.lower()
    if kind == 'virtusertable':
        # user@domain or @domain
        if '@' in k:
            return norm_name(k.rsplit('@', 1)[1]) in remove
        return False
    if kind == 'mailertable':
        # domain or .domain (all subdomains)
        return norm_name(k.lstrip('.')) in remove
    if kind == 'access':
        # Only remove entries that let mail for the domain in/through
        # ("example.com RELAY", "To:example.com RELAY", "To:user@example.com OK").
        # Anti-spam entries such as "From:example.com REJECT" are left alone.
        m = re.match(r'^([A-Za-z_]+):(.*)$', k)
        tag, target = ('', k) if not m else (m.group(1), m.group(2))
        if tag not in ('', 'to'):
            return False
        action = value.split()[0].upper() if value.split() else ''
        if action not in ACCESS_RELAY_ACTIONS:
            return False
        if '@' in target:
            target = target.rsplit('@', 1)[1]
        return norm_name(target) in remove
    return False


def plan_file(path, kind, remove):
    plan = FilePlan(path, kind)
    plan.old_lines = read_lines(path)
    mention = mention_regex(remove) if remove else None

    for no, line in enumerate(plan.old_lines, 1):
        s = line.strip()
        if not s or s.startswith('#'):
            plan.new_lines.append(line)
            continue

        if kind == 'class':
            words = s.split()
            kept = [w for w in words if norm_name(w) not in remove]
            if len(kept) == len(words):
                plan.new_lines.append(line)
            elif kept:
                new = ' '.join(kept) + line_ending(line)
                plan.new_lines.append(new)
                plan.changes.append((no, line, new))
            else:
                plan.changes.append((no, line, None))
            continue

        if kind in ('virtusertable', 'mailertable', 'access'):
            parts = s.split(None, 1)
            key = parts[0]
            value = parts[1] if len(parts) > 1 else ''
            if map_line_removable(kind, key, value, remove):
                plan.changes.append((no, line, None))
                continue

        plan.new_lines.append(line)
        if mention and mention.search(line):
            plan.review.append((no, line))
    return plan


def file_kind(path):
    base = os.path.basename(path)
    if base in ('local-host-names', 'relay-domains'):
        return 'class'
    if base in ('virtusertable', 'mailertable', 'access'):
        return base
    return 'review'


# --------------------------------------------------------------------------
# writing
# --------------------------------------------------------------------------

def backup_file(path, stamp):
    directory = OPTS.backup_dir or os.path.dirname(path)
    dest = os.path.join(directory, '%s.%s.bak' % (os.path.basename(path), stamp))
    if os.path.exists(dest):
        raise IOError('backup %s already exists' % dest)
    shutil.copy2(path, dest)
    return dest


def write_atomic(path, lines):
    """Replace a file in one step, keeping its mode, owner and SELinux label."""
    st = os.stat(path)
    directory = os.path.dirname(path) or '.'
    fd, tmp = tempfile.mkstemp(prefix='.%s.' % os.path.basename(path), dir=directory)
    os.close(fd)
    try:
        f = io.open(tmp, 'w', encoding='latin-1', newline='')
        try:
            for line in lines:
                f.write(line)
        finally:
            f.close()
        os.chmod(tmp, stat.S_IMODE(st.st_mode))
        try:
            os.chown(tmp, st.st_uid, st.st_gid)
        except OSError:
            pass
        os.rename(tmp, path)
    except Exception:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    restorecon = which('restorecon')
    if restorecon:
        run_cmd([restorecon, path])


def rebuild_map(path):
    """Rebuild path.db with makemap if the .db file exists."""
    if not os.path.exists(path + '.db'):
        return True, 'no %s.db, nothing to rebuild' % path
    makemap = which('makemap')
    if not makemap:
        return False, 'makemap not found; rebuild %s.db by hand' % path
    src = open(path)
    try:
        rc, out, errout = run_cmd([makemap, 'hash', path], stdin=src)
    finally:
        src.close()
    if rc != 0:
        return False, 'makemap failed for %s: %s' % (path, (errout or out).strip())
    return True, 'rebuilt %s.db' % path


def restart_sendmail():
    systemctl = which('systemctl')
    if systemctl and os.path.isdir('/run/systemd/system'):
        cmd = [systemctl, 'restart', 'sendmail']
    else:
        cmd = [which('service') or 'service', 'sendmail', 'restart']
    print('Running: %s' % ' '.join(cmd))
    rc, out, errout = run_cmd(cmd)
    if out.strip():
        print(out.rstrip())
    if rc != 0:
        err('sendmail restart failed (exit %d): %s' % (rc, errout.strip()))
        return False
    return True


# --------------------------------------------------------------------------
# reporting
# --------------------------------------------------------------------------

def print_plan(plan):
    print()
    print('%s (%d line(s) to change):' % (plan.path, len(plan.changes)))
    for no, old, new in plan.changes:
        print('  line %4d  - %s' % (no, old.rstrip('\r\n')))
        if new is not None:
            print('             + %s' % new.rstrip('\r\n'))
    if plan.review:
        print('  Left in place, please review by hand:')
        for no, line in plan.review:
            print('  line %4d    %s' % (no, line.rstrip('\r\n')))


def parse_args(argv):
    usage = '%prog [options]'
    description = ('Find domains in sendmail local-host-names that are not hosted on this '
                   'server (by asking their authoritative name servers for MX records), '
                   'then back up and remove them from local-host-names and related files.')
    p = optparse.OptionParser(usage=usage, description=description,
                              version='%prog ' + __version__)
    p.add_option('-n', '--dry-run', action='store_true', default=False,
                 help='check and show what would change, but change nothing')
    p.add_option('-f', '--file', default=DEFAULT_FILE,
                 help='local-host-names file [default: %default]')
    p.add_option('-o', '--other-file', action='append', dest='other_files', default=None,
                 metavar='FILE',
                 help='related file to clean as well (repeatable). Default: virtusertable, '
                      'access, mailertable and relay-domains in the same directory as --file')
    p.add_option('--no-other-files', action='store_true', default=False,
                 help='only change local-host-names')
    p.add_option('-i', '--extra-ip', action='append', default=[], metavar='IP',
                 help='extra address that counts as this server, e.g. a public NAT address '
                      '(repeatable, or comma-separated)')
    p.add_option('-m', '--local-mx', action='append', default=[], metavar='HOST',
                 help='MX host name that counts as this server, whatever it resolves to; '
                      'wildcards allowed, e.g. virdom.ezwv.com or "*.ezwv.com" '
                      '(repeatable, or comma-separated)')
    p.add_option('-x', '--exclude', action='append', default=[], metavar='DOMAIN',
                 help='domain never to remove (repeatable, or comma-separated)')
    p.add_option('-r', '--resolver', default=None, metavar='IP',
                 help='recursive resolver to use instead of /etc/resolv.conf, e.g. 8.8.8.8')
    p.add_option('-b', '--backup-dir', default=None, metavar='DIR',
                 help='directory for backups [default: same directory as each file]')
    p.add_option('-l', '--list-file', default=None, metavar='FILE',
                 help='also write the domains that are not hosted here to FILE')
    p.add_option('-j', '--jobs', type='int', default=5,
                 help='domains to check in parallel [default: %default]')
    p.add_option('-t', '--timeout', type='int', default=3,
                 help='seconds dig waits for each reply [default: %default]')
    p.add_option('--tries', type='int', default=2,
                 help='dig tries per query [default: %default]')
    p.add_option('-6', '--ipv6', action='store_true', default=False,
                 help='also query name servers over IPv6')
    p.add_option('-v', '--verbose', action='store_true', default=False,
                 help='show the DNS details for every domain')
    p.add_option('-q', '--quiet', action='store_true', default=False,
                 help='no progress lines')
    opts, args = p.parse_args(argv)
    if args:
        p.error('unexpected arguments: %s' % ' '.join(args))

    def split_list(values):
        out = []
        for v in values:
            out.extend([x.strip() for x in v.split(',') if x.strip()])
        return out

    opts.extra_ip = split_list(opts.extra_ip)
    opts.local_mx = [norm_name(x) for x in split_list(opts.local_mx)]
    opts.exclude = set(norm_name(x) for x in split_list(opts.exclude))
    if opts.resolver and not norm_ip(opts.resolver):
        p.error('--resolver must be an IP address')
    return opts


def main(argv=None):
    global OPTS, LOCAL_IPS, DIG
    OPTS = parse_args(sys.argv[1:] if argv is None else argv)

    DIG = which('dig')
    if not DIG:
        err("'dig' not found. Install it with: yum install bind-utils")
        return 1

    path = os.path.abspath(OPTS.file)
    if not os.path.isfile(path):
        err('%s not found' % path)
        return 1
    if not OPTS.dry_run and os.geteuid() != 0:
        err('run as root to change files (or use --dry-run)')
        return 1

    # ---- this server's addresses ---------------------------------------
    LOCAL_IPS = get_local_ips()
    for ip in OPTS.extra_ip:
        n = norm_ip(ip)
        if not n:
            err('--extra-ip %s is not an IP address' % ip)
            return 1
        LOCAL_IPS.add(n)
    public = sorted(ip for ip in LOCAL_IPS
                    if not ip.startswith('127.') and ip != '::1' and not ip.startswith('fe80:'))
    if not public and not OPTS.local_mx:
        err('could not find any address for this server; use --extra-ip or --local-mx')
        return 1
    print('This server\'s addresses: %s' % (', '.join(public) or 'none found'))
    if OPTS.local_mx:
        print('MX hosts that count as this server: %s' % ', '.join(OPTS.local_mx))
    if not OPTS.resolver and resolver_is_local():
        warn('/etc/resolv.conf points at this server. If this server also runs DNS for '
             'these domains, its old zones can hide the real answers. Consider '
             '--resolver 8.8.8.8 (or another outside resolver).')

    # ---- read and classify entries --------------------------------------
    entries = read_entries(path)
    protected = protected_names()
    results = {}
    to_check = []
    for e in entries:
        key = norm_name(e)
        r = Result(e)
        if e.startswith('['):
            results[e] = r.set(SKIP, 'IP address literal')
        elif key in protected:
            results[e] = r.set(SKIP, 'this server\'s own name / localhost')
        elif key in OPTS.exclude:
            results[e] = r.set(SKIP, 'excluded with --exclude')
        elif not RE_DOMAIN.match(key):
            results[e] = r.set(SKIP, 'not a fully qualified domain name')
        else:
            to_check.append(e)

    print('Checking %d of %d entries in %s ...' % (len(to_check), len(entries), path))
    checked = check_all([norm_name(e) for e in to_check]) if to_check else {}
    for e in to_check:
        r = checked[norm_name(e)]
        r.domain = e
        results[e] = r

    # ---- report ----------------------------------------------------------
    width = max([len(e) for e in entries] + [6])
    print()
    print('%-8s  %-*s  %s' % ('RESULT', width, 'DOMAIN', 'REASON'))
    print('%-8s  %-*s  %s' % ('-' * 8, width, '-' * width, '-' * 6))
    for e in entries:
        r = results[e]
        print('%-8s  %-*s  %s' % (r.status, width, e, r.reason))
        if OPTS.verbose:
            for d in r.details:
                print('%-8s  %-*s    %s' % ('', width, '', d))

    remove_list = [e for e in entries if results[e].status == REMOVE]
    unknown_list = [e for e in entries if results[e].status == UNKNOWN]
    keep_count = len([e for e in entries if results[e].status == KEEP])

    print()
    print('Summary: %d hosted here, %d NOT hosted here, %d unknown (kept), %d skipped'
          % (keep_count, len(remove_list), len(unknown_list),
             len(entries) - keep_count - len(remove_list) - len(unknown_list)))
    if unknown_list:
        print('Unknown (kept, check by hand): %s' % ', '.join(unknown_list))
    print()
    print('Domains NOT hosted on this server (%d):' % len(remove_list))
    for e in remove_list:
        print('  %s' % e)

    if OPTS.list_file:
        f = open(OPTS.list_file, 'w')
        try:
            for e in remove_list:
                f.write(e + '\n')
        finally:
            f.close()
        print('List written to %s' % OPTS.list_file)

    if not remove_list:
        print('Nothing to remove.')
        return 0

    # ---- plan the edits --------------------------------------------------
    remove = set(norm_name(e) for e in remove_list)
    plans = [plan_file(path, 'class', remove)]
    if not OPTS.no_other_files:
        if OPTS.other_files:
            others = [os.path.abspath(p) for p in OPTS.other_files]
        else:
            others = [os.path.join(os.path.dirname(path), n) for n in DEFAULT_OTHER_FILES]
        for other in others:
            if other == path:
                continue
            if os.path.isfile(other):
                plans.append(plan_file(other, file_kind(other), remove))
            elif OPTS.other_files:
                warn('%s not found, skipped' % other)

    print()
    print('Planned changes:')
    for plan in plans:
        if plan.changed() or plan.review:
            print_plan(plan)
    changed = [p for p in plans if p.changed()]

    if OPTS.dry_run:
        print()
        print('DRY RUN: no files were changed.')
        return 0

    if not changed:
        print('No file needs changing.')
        return 0

    # ---- confirm ---------------------------------------------------------
    print()
    if keep_count == 0:
        warn('NO domain was found to be hosted on this server. This usually means the '
             'server\'s public address is missing (NAT: use --extra-ip) or mail goes '
             'through an outside filter (use --local-mx). Answer no unless you are certain.')
    print('%d domain(s) will be removed from: %s'
          % (len(remove_list), ', '.join(p.path for p in changed)))
    if not confirm('Are you sure you want to modify these files?'):
        print('Aborted. No files were changed.')
        return 1

    # ---- back up everything first, then write ----------------------------
    stamp = datetime.datetime.now().strftime('%Y%m%d-%H%M%S')
    try:
        for plan in changed:
            print('Backup: %s' % backup_file(plan.path, stamp))
    except (IOError, OSError) as e:
        err('backup failed, no files were changed: %s' % e)
        return 1

    status = 0
    for plan in changed:
        try:
            write_atomic(plan.path, plan.new_lines)
            print('Updated: %s (%d line(s) changed)' % (plan.path, len(plan.changes)))
        except (IOError, OSError) as e:
            err('could not write %s: %s' % (plan.path, e))
            status = 1
            continue
        if plan.kind in ('virtusertable', 'mailertable', 'access'):
            ok, msg = rebuild_map(plan.path)
            if ok:
                print('  %s' % msg)
            else:
                err(msg)
                status = 1

    print()
    print('sendmail reads local-host-names only when it starts.')
    if confirm('Restart sendmail now?'):
        if not restart_sendmail():
            status = 1
    else:
        print('Not restarted. Run "service sendmail restart" (or '
              '"systemctl restart sendmail") when ready.')
    return status


if __name__ == '__main__':
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.stderr.write('\nInterrupted. No files were changed unless reported above.\n')
        sys.exit(130)
