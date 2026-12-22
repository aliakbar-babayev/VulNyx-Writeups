# VulNyx Writeups

A collection of walkthroughs and writeups for **VulNyx** vulnerable machines, documenting enumeration, exploitation, and privilege escalation techniques.

## Machines

| Machine | OS | Vectors & Techniques | Writeup |
| :--- | :--- | :--- | :--- |
| **Method** | Linux (Debian 11) | WebDAV (`PUT` + `MOVE`), `tar` wildcard injection | [Method/README.md](./Method/README.md) |
| **Lookup** | Linux (Debian 10) | DNS zone transfer (`AXFR`), SSH brute-force, `sudo nsenter` | [Lookup/README.md](./Lookup/README.md) |
| **CraftFall** | Linux (Debian 13) | Craft CMS RCE (CVE-2025-32432), writable scheduled script, `sudo autoconf` (`AUTOM4TE` / GTFOBins) | [CraftFall/README.md](./CraftFall/README.md) |
| **Responder** | Linux (Debian 10) | PHP LFI → source disclosure, cracked RSA key, SSH over IPv6, `sudo calc` (GTFOBins), PwnKit (CVE-2021-4034) | [Responder/README.md](./Responder/README.md) |

## Repository Structure

Each machine has its own directory containing a `README.md` walkthrough and any supporting notes or artifacts:

```text
VulNyx-Writeups/
├── README.md
├── Method/
│   └── README.md
├── Lookup/
│   └── README.md
├── CraftFall/
│   └── README.md
└── Responder/
    └── README.md
```

## Disclaimer

All writeups and techniques documented in this repository are strictly for **educational purposes** and **authorized lab environments**. Do not use any of these techniques against systems without explicit permission.
