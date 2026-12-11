# Multiple credentials per service

A scan target can carry several credentials for the same service (SSH, SMB,
SNMP, KRB5, ESXi). Each credential may be restricted to a list of hosts.
When a host is scanned, the credential matching that host is selected and
published as the scan preferences read by the NASL scripts.

Credentials are part of the target in the scan JSON. The optional `hosts`
field ties a credential to specific hosts.

```json
"credentials": [
  { "service": "ssh", "port": 22,
    "up": { "username": "default", "password": "pass" } },
  { "service": "ssh", "port": 2222,
    "hosts": ["192.168.1.0/24", "web.example.com"],
    "usk": { "username": "admin", "password": "passphrase",
             "private": "<base64 key>" } },
  { "service": "smb", "hosts": ["10.0.0.1-10"],
    "up": { "username": "user", "password": "pass" } }
]
```

Each entry of `hosts` can be a single IP address, a CIDR block, a long or
short range (e.g. `10.0.0.1-10.0.0.20`, `10.0.0.1-20`) or a host name, for
IPv4 and IPv6. A host name is resolved when the credentials are parsed, and
the credential is tied to every address it resolves to. An invalid entry, or a
host name that can't be resolved, is reported as an error.

**openvasd** handles scan preferences. The first credential without
`hosts` field (missing or empty) of each service is written as the regular
default preferences (the same preferences used before this feature).
Credentials with `hosts` and later credentials without `hosts` are not written
as defaults. The complete credential list is serialized into one scan
preference, `multi-credentials`, as a JSON string.

**openvas** gets the scan preferences and processes them. If
`multi-credentials` is set, it parses it and keeps the credential list in
memory. Later, when a new host process is started and before any plugin runs,
the credentials are overridden for that host. For each service, the
credential with the best match for the scanned host is selected and used for
the rest of the host scan. This only affects the forked per host process, so
other hosts are unaffected. If nothing matches, the default credential stays
in place.

Summarizing, these are the important rules:
- The best match wins, not the first one. An exact IP address is the best
  match. Otherwise, the most specific block or range containing the host wins:
  the one with fewer hosts.
- The network and broadcast addresses of a CIDR block are not counted as
  hosts, as they are not scanned.
- If a range and a CIDR block have the same number of hosts, the range wins,
  as it is the more explicit definition.
- If two matches are equally specific, the first one in the order given in the
  JSON wins.
- A credential without `hosts` is never matched; it can only be the default,
  the first one without hosts per service, set in **openvasd**.
- Each service is selected independently. E.g. an SSH match doesn't influence
  SMB.
- A matching credential replaces all values of that service. Missing
  optional values are set to an empty NULL, so nothing leaks from the
  default credential.
