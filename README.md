# VulNyx Writeups

A collection of walkthroughs and writeups for **VulNyx** vulnerable machines, documenting enumeration, exploitation, and privilege escalation techniques.

## Machines

| Machine | OS | Vectors & Techniques | Writeup |
| :--- | :--- | :--- | :--- |
| **Method** | Linux (Debian 11) | WebDAV (`PUT` + `MOVE`), `tar` wildcard injection | [Method/README.md](./Method/README.md) |

## Repository Structure

Each machine has its own directory containing a `README.md` walkthrough and any supporting notes or artifacts:

```text
VulNyx-Writeups/
├── README.md
└── Method/
    └── README.md
```

## Disclaimer

All writeups and techniques documented in this repository are strictly for **educational purposes** and **authorized lab environments**. Do not use any of these techniques against systems without explicit permission.
