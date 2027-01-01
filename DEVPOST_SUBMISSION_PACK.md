# ChmodMap - Devpost Submission Pack

Syntax Hacks 2026 submission. Live demo: https://aariv.xyz/chmodmap/
Demo video: https://youtu.be/ioxOlcxxBLE
Repo: https://github.com/draarivpatel-ui/chmodmap

The file is locked, so how did someone swap it? See who can really change a file on a shared computer, and fix it.

A backup script runs every night as the administrator. Only its owner can edit the file. Could another user still tamper with it?

Yes, if the folder around it is open. They can move your file away and put their own there with the same name. That night, the computer runs theirs.

Try it. Open https://aariv.xyz/chmodmap/, find SUID Backup Script and press Load Vulnerable State. The check of the file alone finds nothing. The check of the whole path finds the folder. Now press Apply Least-Privilege Fix. File and folder go to 0750, and other users are blocked.

It is a practice page. It never touches a real file on your computer.

## Inspiration

POSIX permission bits are small, but the rules around them are not. Owner-class precedence, special bits, umask filtering, and sticky-directory deletion are easy to misread, and most chmod calculators show a mode without showing who can actually do what. We wanted a workbench that makes the whole decision visible, works fully offline, and never sends pasted listings to a remote service.

## What it does

ChmodMap is a standalone, offline-first POSIX file-permission workbench. It simulates exact 12-bit modes from 0000 through 7777, including SUID, SGID, and the sticky bit; symbolic chmod clauses with conditional X; umask creation math as bitwise AND-NOT; and effective access for root, owner, group member, and other, including owner-class precedence and sticky-directory deletion rules. It flags known risky modes such as world-writable targets, writable SUID binaries, and open SSH keys, suggests one-click hardening, and audits pasted ls -l listings with ranked findings and copy-ready fix commands. Workspaces export as CSV, Markdown, or validated JSON. Version 4 adds an interactive umask default-creation simulator with presets and custom input, zero-backend shareable permission links encoding five workspace fields (mode, umask, object type, target name, and child ownership) via validated URL hashes, and an ink-friendly print remediation sheet. Version 5 adds an interactive chmod clause-by-clause permission diff and access-delta simulator: enter any symbolic clause, octal mode, or full chmod command to see exact before-after octal, ls -l string, and 12-bit binary diff with per-bit added/removed highlighting, principal access delta across owner/group/other/root, immediate security impact verdicts for newly introduced risks, and one-click Apply with Undo. Version 6 adds an interactive Path-Traversal & Attack-Path Lab with 5 realistic Linux security presets: edit any path segment's octal mode, switch the acting principal, and see a pure-DOM SVG flow diagram with per-hop PASS/BLOCKED/HIJACK RISK/EXPOSED badges and exact POSIX reasons. The engine evaluates every ancestor directory's +x traverse bit, the parent's +w with sticky-bit unlink protection, and the leaf's r/w/x plus setuid/setgid bits. One-click Apply Hardened Fix with Undo and copyable chmod commands. Version 7 adds an interactive POSIX ACL & Effective Mask Ceiling Lab with 5 realistic sysadmin presets: model standard POSIX.1e ACL entries (user::, named user, group::, named group, mask::, other::), compute exact effective permissions (entry & mask for named users, owning group, and named groups; never masking user:: or other::), and demonstrate the classic Linux trap where chmod g-w silently rewrites mask:: and strips write from named ACL users while group:: appears unchanged in getfacl. Includes a pure-DOM createElementNS SVG mask-filtering diagram, live getfacl preview, copyable shell-quoted setfacl commands, and an exhaustive 8x8 effective-rights truth table verified across all 64 mask combinations. Version 8 adds an interactive Least-Privilege Remediation & Rollback Script Builder wired to the bulk ls -l audit: one click turns every audit finding into a complete copy-ready /bin/sh remediation script with set -eu and an exact undo/rollback script that restores original modes in reverse order. Every path passes through shellQuote() so hostile filenames with spaces, command substitution, backticks, semicolons, quotes, or globs cannot inject shell commands. A dry-run toggle echoes each command instead of executing it. Includes a before/after diff summary table, an OWASP CSV audit export that neutralizes spreadsheet formula triggers (equals, plus, minus, at, tab, carriage return, line feed), and automatic five-digit octal for directory SUID/SGID clears. Rendered with createElement and textContent only. Version 9 is a hardening pass: the primary workspace CSV export now neutralizes all seven OWASP formula triggers (matching the remediation export), ACL qualifiers reject commas and backslashes to block setfacl spec injection, real getfacl #effective: comments parse cleanly, and print styles override semantic tokens to >= 8.67:1 contrast. Version 10 adds the Permission Attack-Path & 1-Click Hardening Diff Lab with three misconfiguration scenarios: a SUID backup script in a world-writable folder, a world-writable webroot with umask 0000, and the POSIX ACL mask surprise. Each shows current bits, the exploitation step, and hardened bits side by side, with least-privilege checks before and after. One click loads the vulnerable state into the real workbench or ACL Lab, and one click applies the fix. The lab reuses the existing engines for every result, states the Linux details that matter (SUID is ignored on #! scripts, umask never repairs existing files, chmod g-w rewrites the ACL mask), and reminds users to review every command before running it. Version 11 is a print and export hardening pass verified by an independent adversarial audit: the print stylesheet now produces a strict one-page US Letter and A4 summary in both light and dark themes using a dedicated print-only summary card (hidden on screen) that shows the active octal, symbolic, and ls mode, special bits, umask effective mode, POSIX ACL effective rights, key risk findings, and a review-before-running disclaimer, with all interactive panels hidden via body > *:not(.print-summary-card). CSV exports now neutralize full-width formula triggers (U+FF0B, U+FF0D, U+FF1D, U+FF20) alongside the seven ASCII OWASP triggers; unsigned plain numbers stay unquoted, while signed numbers starting with + or - receive a leading apostrophe. Markdown exports HTML-escape <, >, and & inside code spans so hostile filenames cannot inject raw HTML tags. The symbolic assignment engine was independently verified against real POSIX chmod(1): u=s, g=s, and o=t correctly clear class rwx bits (yielding 4055, 2705, and 1750 from 0755), matching GNU chmod exactly.

## How it was built

The project is a static site with zero dependencies and no build step: semantic HTML, hand-written CSS with light and dark themes, and deterministic calculation engines in plain JavaScript that run unchanged in the browser and in Node. A service worker caches the app shell for offline use in the versioned `chmodmap-v20` cache, with every cache read scoped to that cache. The Node test suite combines exhaustive round-trip checks across all 4096 modes with targeted tests for parsing, symbolic clauses, access rules, security findings, hardening stability, bulk ls -l auditing, exports, workspace validation, accessibility contracts, multi-hop POSIX path traversal semantics, an exhaustive 8x8 POSIX.1e ACL effective-rights truth table across all 64 mask combinations, and /bin/sh injection proofs for the remediation script builder against hostile filenames.

## Challenges

- POSIX leaves some special-bit and symbolic-clause interactions platform-dependent, so the engine documents and tests one deterministic interpretation instead of guessing.
- GNU chmod keeps SUID and SGID on directories for short numeric modes, so generated directory commands clear those bits explicitly.
- Bulk audit must never generate a chmod command for the wrong file, so quoted or escaped ls names are skipped rather than decoded by guesswork.
- Umask is a bitwise gate, not octal subtraction, and the interface shows the actual AND-NOT math.

## Accomplishments

- Exhaustive round-trip tests for all 4096 modes across octal, binary, and ls representations.
- A hardening planner verified stable across every mode for files, directories, SSH targets, and shared temp directories.
- Fully offline and zero-dependency, keyboard accessible, WCAG AA contrast in both themes, with print support.

## What we learned

- Owner precedence surprises even experienced users: group bits never widen owner access.
- Special bits interact with execute bits in ls output in ways that are easy to misread (s, S, t, T).
- Documenting one deterministic interpretation of platform-dependent behavior is as important as the calculation itself.

## What's next

- More ls listing formats and localization-aware date parsing.
- NFSv4 and Windows ACL model support alongside POSIX.1e.
- Additional export targets and more starter presets.

## Verification

- `npm test`: 202 tests, all passing, 68,436 assertions.
- `npm run check`: syntax check passes for src/chmod_engine.js, src/acl_engine.js, src/remediation_engine.js, src/attack_lab_engine.js, src/app.js, sw.js, and tests/chmodmap.test.mjs.
- Version 9 headless Chromium verification across 6 configurations (320x568, 390x844, 1280x800 in light and dark themes): 0 console/page errors, 0px horizontal overflow, all mobile touch targets >= 44px, WCAG AA text contrast >= 4.5:1 and control borders >= 3.0:1 in both themes, live preset switches + Apply Hardened Fix + Undo round-trip verified, remediation script builder verified with dry-run toggle and copy buttons.
- Version 10 headless Chromium verification across the same 6 configurations: all three scenarios loaded and fixed in the real workbench, 0 console/page errors, 0px horizontal overflow, lab touch targets >= 44px, lab text contrast >= 4.5:1, earlier panels in the same position as version 9 on load, and the lab working after an offline reload from the `chmodmap-v20` cache.
- Version 11 headless Chromium verification across 6 configurations (320x568, 390x844, 1280x800 in light and dark themes): 0 console/page errors, 0px horizontal overflow, strictly 1-page PDF output on both US Letter (612x792pt) and A4 (595.92x841.92pt) in both themes confirmed via pdfinfo and pdftotext, and offline reload from the `chmodmap-v20` cache.

AI assistance: AI coding tools wrote most of the code and tests.
