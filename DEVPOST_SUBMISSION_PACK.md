# ChmodMap - Devpost Submission Pack

Syntax Hacks 2026 submission. Live demo: https://aariv.xyz/chmodmap/
Repo: https://github.com/draarivpatel-ui/chmodmap

## Inspiration

POSIX permission bits are small, but the rules around them are not. Owner-class precedence, special bits, umask filtering, and sticky-directory deletion are easy to misread, and most chmod calculators show a mode without showing who can actually do what. We wanted a workbench that makes the whole decision visible, works fully offline, and never sends pasted listings to a remote service.

## What it does

ChmodMap is a standalone, offline-first POSIX file-permission workbench. It simulates exact 12-bit modes from 0000 through 7777, including SUID, SGID, and the sticky bit; symbolic chmod clauses with conditional X; umask creation math as bitwise AND-NOT; and effective access for root, owner, group member, and other, including owner-class precedence and sticky-directory deletion rules. It flags known risky modes such as world-writable targets, writable SUID binaries, and open SSH keys, suggests one-click hardening, and audits pasted ls -l listings with ranked findings and copy-ready fix commands. Workspaces export as CSV, Markdown, or validated JSON. Version 4 adds an interactive umask default-creation simulator with presets and custom input, zero-backend shareable permission links via validated URL hashes, and an ink-friendly print remediation sheet. Version 5 adds an interactive chmod clause-by-clause permission diff and access-delta simulator: enter any symbolic clause, octal mode, or full chmod command to see exact before-after octal, ls -l string, and 12-bit binary diff with per-bit added/removed highlighting, principal access delta across owner/group/other/root, immediate security impact verdicts for newly introduced risks, and one-click Apply with Undo.

## How it was built

The project is a static site with zero dependencies and no build step: semantic HTML, hand-written CSS with light and dark themes, and a deterministic calculation engine in plain JavaScript that runs unchanged in the browser and in Node. A service worker caches the app shell for offline use in the versioned `chmodmap-v9` cache, with every cache read scoped to that cache. The Node test suite combines exhaustive round-trip checks across all 4096 modes with targeted tests for parsing, symbolic clauses, access rules, security findings, hardening stability, bulk ls -l auditing, exports, workspace validation, and accessibility contracts.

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
- ACL and parent-directory awareness in the security ruleset.
- Additional export targets and more starter presets.

## Verification

- `npm test`: 109 tests, all passing, 65284 assertions.
- `npm run check`: syntax check passes for src/chmod_engine.js, src/app.js, sw.js, and tests/chmodmap.test.mjs.
- Clean-room headless Chromium CDP verification across 6 configurations (320x640, 390x844, 1280x800 in light and dark themes): 0 console/page errors, 0px horizontal overflow, all mobile touch targets >= 44px, WCAG AA text contrast >= 4.5:1 and control borders >= 3.0:1 in both themes, live diff/simulate/apply/undo round-trip verified, active `chmodmap-v9` service worker cache confirmed.

AI assistance was used to draft and verify portions of this project, with the final behavior checked by automated tests.
