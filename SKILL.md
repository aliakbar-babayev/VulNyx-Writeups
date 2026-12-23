---
name: vulnyx-writeup
description: >
  Turn a raw machine solve log (terminal paste, scattered notes, or a messy
  README) into a polished VulNyx CTF write-up that matches the house style used
  across this repo (Responder, Policy, ...). Use whenever the user points at
  this skill and provides a solve log, or asks to "make a write-up" / "apply the
  write-up format" for a VulNyx (or similar HTB/PG-style) box.
---

# VulNyx Write-Up Skill

## Purpose

Given a raw solve log for one machine, produce a clean, structured
`README.md` write-up that reads like a professional CTF report and is
**consistent** with every other write-up in this repository.

The user will typically just say something like *"here's the <Machine> log,
apply the write-up skill"* and paste a terminal transcript (or point at an
existing messy `README.md`). That is the whole trigger — do not ask for the
format; it is defined below.

## Inputs you need (and how to get them if missing)

From the raw log, extract:

- **Machine name**, **platform** (default `VulNyx` — https://vulnyx.com/), **target IP**, **OS**.
- The **ordered attack chain**: recon → each enumeration/access/escalation step.
- Every **command actually run** and its **relevant output** (trimmed).
- All **recovered secrets** (creds, hashes, keys, passphrases) and **both flags** (user + root).
- **CVE numbers / tool names / technique names** used.

If the log is ambiguous about ordering or a value, infer from context; only ask
the user if a flag value or a pivotal credential is genuinely missing or
unreadable. Do not invent values — every hash, flag, credential, and IP in the
write-up must come from the log.

## Output location

Write to `./<MachineName>/README.md` (one directory per machine, capitalized as
VulNyx names it — e.g. `Responder/README.md`, `Policy/README.md`). Create the
directory if needed. Overwrite a messy existing `README.md` in place.

## Required structure (in this exact order)

### 1. Title + metadata table

```markdown
# VulNyx Write-Up: <Machine>

| Field      | Details                              |
|------------|--------------------------------------|
| Platform   | [VulNyx](https://vulnyx.com/)        |
| Machine    | <Machine>                            |
| OS         | <OS, e.g. "Linux (Debian 10)" / "Windows Server 2019"> |
| Target IP  | `<ip>` (<extra: IPv6 / NetBIOS name if relevant>) |
| Author     | Samurai                              |
| Date       | <Month DD, YYYY from the log>        |

---
```

### 2. Table of Contents

Numbered list, each entry a Markdown anchor link to its section. Phases are
numbered `1..N`; the last is always `Summary`. Example entry:
`3. [Initial Access — <short technique>](#3-initial-access--short-technique)`

**Anchor rule (GitHub):** lowercase; spaces → `-`; drop punctuation; an em/en
dash surrounded by spaces becomes `--` (two hyphens). Build each anchor from its
heading so the links actually work.

### 3. Numbered phase sections

One `## N. <Phase> — <short technique>` per step. Typical phase names (use what
fits the box; not every box has all):

- `Reconnaissance`
- `Web Enumeration — <what was found>`
- `Initial Access — <technique>`
- `Lateral Movement — <technique>` (only if there's a user-to-user pivot)
- `Privilege Escalation — <technique/CVE>`

Each section:
- Opens with **1–3 sentences of prose** explaining *what* was done and *why* it
  works — the reasoning, not just the command.
- Shows the **command(s)** in a ```bash block.
- Shows the **relevant output** in a ```text (or ```xml / ```php / ```json) block.
- **Bolds** the key finding (`**username**`, `**parameter `x`**`, the pivotal fact).
- Calls out recovered secrets inline and flags as their own line:
  `**User flag:** `<hash>`` / `**Root flag:** `<hash>``.
- Separate sections with `---`.

### 4. Final `## N. Summary`

- A **phase table**: `| Phase | Technique | Result |` with one row per phase
  (Recon, Web Enumeration, Initial Access, [Lateral Movement], Privilege Escalation).
- A `### Key Takeaways` bullet list: one bullet per lesson, each starting with a
  **bold imperative** (the defensive lesson), then a sentence tying it to what
  happened on this box. Aim for one takeaway per phase/vulnerability.

## Formatting & voice rules

- **Clean the log, keep the truth.** Strip tool banners (RustScan ASCII art,
  ffuf figlet), shell prompts (`samurai@kali:~$`), `bat`/`cat` box-drawing
  borders, line-number gutters, and duplicate/irrelevant noise. Trim long
  outputs to the lines that matter (`...` for elided content). Never alter a
  command, flag value, hash, or IP.
- **Fenced code everywhere.** Commands in ```bash; captured output in
  ```text (or the right language: ```xml, ```php, ```json, ```powershell).
  Never mix a command and its output in the same block unless the log shows an
  interactive REPL/shell session (then keep them together as shown).
- **Prose is explanatory, not narrated.** Explain the mechanism ("because the
  inclusion is a raw `include()`, `php://filter` can exfiltrate source"), not a
  diary ("then I tried...").
- **Technical tone**, tight, no filler, no first-person storytelling. American
  spelling. Backtick all commands, paths, params, filenames, users, and hashes
  inline.
- Link tools/CVEs where the reference adds value (e.g. `[GTFOBins](https://gtfobins.github.io/)`,
  `[CVE-2021-4034](...)`), matching how existing write-ups do it.
- If addresses can change on reset, add a short `> **Note:**` blockquote telling
  the reader to re-derive them (see Responder's IPv6 note).

## Author / attribution

- **Author is always `Samurai`.** Date = the date in the log (use the scan
  timestamps). Do **not** put the user's real name or email anywhere in the file.

## Quick checklist before finishing

- [ ] Metadata table complete and accurate.
- [ ] TOC entries match section headings and anchors resolve.
- [ ] Every phase has prose → command → output → bolded finding.
- [ ] Both flags present and correct, each on its own labeled line.
- [ ] Summary table covers all phases; Key Takeaways has one lesson per vuln.
- [ ] All log noise stripped; all real values preserved verbatim.
- [ ] Written to `./<Machine>/README.md`.

## Reference examples

`Responder/README.md` and `Policy/README.md` in this repo are the canonical
examples — mirror their structure, depth, and tone.
