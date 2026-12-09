"""Where does a directory lookup spend its time? Read-only: it binds the service account and searches, nothing else.

Run from backend/ with the venv, on a machine that reaches the AD, against the .env that points at it:

    venv/Scripts/python ad_timing.py --env .env --user <a username that exists in AD>

It prints timings only: no password, no directory data beyond counts.
"""

import argparse
import re
import socket
import ssl
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

parser = argparse.ArgumentParser()
parser.add_argument("--env", default=".env", help="the .env file whose DIRECTORY_URL and LDAP_* the app uses")
parser.add_argument("--user", required=True, help="a username to look up, as a requester would type it")
args = parser.parse_args()

sys.path.insert(0, str(Path.cwd()))
from dotenv import load_dotenv  # noqa: E402

load_dotenv(args.env, override=True)

from ldap3 import ALL, NONE, SUBTREE, Connection, Server, Tls  # noqa: E402
from ldap3.utils.conv import escape_filter_chars  # noqa: E402

from app import create_app  # noqa: E402
from app.services.directory import LdapDirectory  # noqa: E402

cfg = create_app().config
d = LdapDirectory(cfg)
url = urlparse(d.url)
use_ssl = d.url.lower().startswith("ldaps://")
port = url.port or (636 if use_ssl else 389)


def ms(t0: float) -> str:
    return f"{(time.perf_counter() - t0) * 1000:7.0f} ms"


def server(info):
    tls = None
    if use_ssl:
        tls = Tls(validate=ssl.CERT_NONE if d.tls_insecure else ssl.CERT_REQUIRED, version=ssl.PROTOCOL_TLS_CLIENT)
    return Server(d.url, get_info=info, use_ssl=use_ssl, tls=tls, connect_timeout=d.timeout)


name = args.user.strip()
safe = escape_filter_chars(name)
domain = ".".join(re.findall(r"DC=([^,]+)", d.bind_dn or "", re.I))
upn = escape_filter_chars(f"{name}@{domain}") if domain else safe
flt = f"(|(sAMAccountName={safe})(userPrincipalName={upn}))"
attrs = ["sAMAccountName", "userPrincipalName", "displayName", "mail", "userAccountControl"]

print(f"directory: {url.scheme}://<host>:{port}  timeout={d.timeout}s  tls_insecure={d.tls_insecure}")

t = time.perf_counter()
addrs = socket.getaddrinfo(url.hostname, port, proto=socket.IPPROTO_TCP)
print(f"1. DNS lookup of the host            {ms(t)}  ({len(addrs)} address(es))")

t = time.perf_counter()
socket.create_connection((url.hostname, port), timeout=d.timeout).close()
print(f"2. TCP connect                       {ms(t)}")


def trial(label, info, referrals):
    t = time.perf_counter()
    c = Connection(server(info), user=d.bind_dn, password=d.bind_password, auto_bind=True,
                   raise_exceptions=True, auto_referrals=referrals)
    bound = time.perf_counter()
    c.search(d.user_base, flt, search_scope=SUBTREE, attributes=attrs, size_limit=1)
    refs = sum(1 for r in c.response or [] if r.get("type") == "searchResRef")
    print(f"{label} bind {(bound - t) * 1000:7.0f} ms  search {ms(bound)}"
          f"  entries={len(c.entries)} referrals={refs}")
    c.unbind()


trial("3. as the app does (schema, referrals on): ", ALL, True)
trial("4. no schema, referrals on:               ", NONE, True)
trial("5. no schema, referrals off:              ", NONE, False)

c = Connection(server(NONE), user=d.bind_dn, password=d.bind_password, auto_bind=True,
               raise_exceptions=True, auto_referrals=False)
t = time.perf_counter()
for _ in range(4):
    c.search(d.user_base, flt, search_scope=SUBTREE, attributes=attrs, size_limit=1)
print(f"6. four searches on one connection (5's settings)  {ms(t)} in all")
c.unbind()

for i in range(3):
    t = time.perf_counter()
    found = d.find_user(name)
    print(f"7. the app's find_user #{i + 1}             {ms(t)}  found={bool(found)}")

# Sign-in's group read: every group the person is in at any depth, once per LDAP_GROUP_SEARCH_BASE.
c = Connection(server(NONE), user=d.bind_dn, password=d.bind_password, auto_bind=True,
               raise_exceptions=True, auto_referrals=False)
c.search(d.user_base, flt, search_scope=SUBTREE, attributes=["distinguishedName"], size_limit=1)
user_dn = c.entries[0].entry_dn if c.entries else None
bases = [b.strip() for b in (d.group_base or "").split(";") if b.strip()]
for n, base in enumerate(bases, 1):
    t = time.perf_counter()
    c.search(base, f"(member:1.2.840.113556.1.4.1941:={escape_filter_chars(user_dn or '')})",
             search_scope=SUBTREE, attributes=["objectGUID"])
    print(f"8. sign-in's group search, base {n} of {len(bases)}  {ms(t)}  groups={len(c.entries)}")
c.unbind()
