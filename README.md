# ChmodMap

The file is locked, so how did someone swap it? See who can really change a file on a shared computer, and fix it.

A backup script runs every night as the administrator. Only its owner can edit the file. Could another user still tamper with it?

Yes, if the folder around it is open. They can move your file away and put their own there with the same name. That night, the computer runs theirs.

Try it. Open https://aariv.xyz/chmodmap/, find SUID Backup Script and press Load Vulnerable State. The check of the file alone finds nothing. The check of the whole path finds the folder. Now press Apply Least-Privilege Fix. File and folder go to 0750, and other users are blocked.

It is a practice page. It never touches a real file on your computer.

ChmodMap is a standalone, offline-first POSIX file-permission workbench for Syntax Hacks 2026. It simulates chmod modes, special bits, symbolic clauses, umask creation, and effective access, and it checks modes for a short list of known risks. There is no build step.

Live demo at https://aariv.xyz/chmodmap/

Demo video: https://youtu.be/ioxOlcxxBLE

Repo: https://github.com/draarivpatel-ui/chmodmap

## Run

Open `index.html` directly in a browser, or serve the folder with any local static server. The application has no runtime dependency on a server. Service-worker caching is enabled automatically when the page is served over a service-worker-capable local HTTP or HTTPS origin.

## Test

```sh
npm test
npm run check
```

The suite runs 202 tests with 68,436 assertions, all passing. `npm run check` validates syntax for all seven JavaScript files.

No `npm install` step is needed because `dependencies` and `devDependencies` are empty.

## What is modeled

- Exact 12-bit modes from `0000` through `7777`, including SUID, SGID, and the sticky bit.
- `ls -l` symbolic output with lowercase and uppercase `s` and `t` execute interactions.
- Symbolic chmod clauses using `u`, `g`, `o`, `a`, `+`, `-`, `=`, `r`, `w`, `x`, conditional `X`, `s`, and `t`.
- Conditional `X` evaluated against the original unmodified mode.
- POSIX empty-who umask filtering for symbolic clauses.
- Creation modes `0o666 & ~umask` for files and `0o777 & ~umask` for directories.
- Effective access for root, owner, group member, and other, including owner-class precedence and sticky-directory deletion rules.
- CSV, Markdown, and validated JSON workspace exports. CSV exports neutralize all OWASP formula triggers including full-width equivalents (U+FF0B, U+FF0D, U+FF1D, U+FF20) alongside ASCII `= + - @ \t \r \n`; unsigned plain numbers (such as `42` and `0644`) stay unquoted, while signed numbers starting with `+` or `-` receive a leading apostrophe. Markdown exports HTML-escape `<`, `>`, and `&` inside code spans so hostile filenames cannot inject raw HTML tags.
- Interactive umask default-creation simulator with four presets (0022, 0027, 0077, 0002) and custom octal input, showing exact file and directory creation modes, symbolic notation, a plain-English security verdict, and a copy-ready `umask` command.
- Interactive `chmod` clause-by-clause permission diff and access-delta simulator. Enter any symbolic clause, octal mode, or full chmod command against the current mode to see exact before-after octal, `ls -l` symbolic string, and 12-bit binary mask diff with per-bit added/removed highlighting. Shows principal access delta across owner, group, other, and root (who gained or lost read, write, execute, traverse, or delete), an immediate security impact verdict flagging newly introduced risks (world-writable targets, writable SUID/SGID binaries, dropped sticky bit on shared temp directories, newly set SUID/SGID), and one-click Apply to Workbench with Undo. Quick-preset chips cover common operations. Rendered with `createElement`/`textContent` only, strictly sanitized against hostile symbolic strings.
- Zero-backend shareable permission links that encode five active workspace fields (`#mode=NNNN&umask=NNNN&type=f|d&target=...&child=0|1`) into a validated URL hash, with graceful malformed-hash dismissal on boot.
- Interactive Path-Traversal & Attack-Path Lab with 5 realistic Linux security presets (`~/.ssh/id_ed25519`, `/tmp/shared/job.conf`, `/var/www/app/.env`, `/etc/cron.d/backup-job`, `/srv/uploads/runner.sh`). Edit any segment's octal mode, switch the acting principal (owner/group/other), and see a pure-DOM SVG flow diagram with per-hop PASS/BLOCKED/HIJACK RISK/EXPOSED badges and exact POSIX reasons. One-click Apply Hardened Fix with Undo and copyable chmod commands. Evaluates every ancestor directory's +x traverse bit, the parent's +w with sticky-bit 01000 unlink protection, and the leaf's r/w/x plus setuid/setgid bits.
- Interactive POSIX ACL & Effective Mask Ceiling Lab with 5 realistic sysadmin presets (Deploy Bot Shared Release Dir, Classic chmod g-w Mask-Clamp Trap, Web Root Read-Only Auditor, Sudoers Backup Lockout, CI Runner Cache Poisoning). Models standard POSIX.1e ACL entries (`user::`, named `user:<name>:`, `group::`, named `group:<name>:`, `mask::`, `other::`), computes exact effective permissions (`entry & mask` for named users, owning group, and named groups; never masking `user::` or `other::`), and demonstrates the classic Linux sysadmin trap where running `chmod g-w` silently changes `mask::` and strips write permission from named ACL users. Includes a pure-DOM `createElementNS` SVG mask-filtering diagram, live `getfacl` output preview, copyable shell-quoted `setfacl` command, and an exhaustive 8x8 effective-rights truth table verified across all 64 mask combinations.
- Interactive Least-Privilege Remediation & Rollback Script Builder wired to the bulk `ls -l` audit. One click turns every audit finding into a complete, copy-ready `/bin/sh` remediation script with `set -eu` and an exact undo/rollback script that restores original modes in reverse order. Every path passes through `shellQuote()` so hostile filenames with spaces, `$( )`, backticks, semicolons, quotes, or globs cannot inject shell commands. A dry-run toggle echoes each command instead of executing it. Includes a before/after diff summary table, an OWASP CSV audit export that neutralizes spreadsheet formula triggers (`= + - @ \t \r \n`), and automatic five-digit octal for directory SUID/SGID clears. Rendered with `createElement`/`textContent` only.
- Permission Attack-Path & 1-Click Hardening Diff Lab, the last panel on the page, with three misconfiguration scenarios. Each one shows the current bits, the exploitation step, and the hardened bits side by side, plus least-privilege checks before and after the fix. Load Vulnerable State and Apply Least-Privilege Fix update the real workbench or the ACL Lab. Every mode, verdict, and command comes from the same engines as the rest of the app.
  - SUID Backup Script: a `4755` root script in a `0777` folder. The way in is the folder, because any user can swap the script that root's scheduled job runs. Linux ignores SUID on `#!` scripts, and the lab says so. The fix is `0750` on both, as a `set -eu` script.
  - World-Writable Webroot: a `0777` folder and umask `0000`, which creates files at `0666`. The fix is `umask 0027`, `chmod 0750` on the folder, and `chmod 0640` on the file that already exists, because umask never repairs old files.
  - POSIX ACL Mask Surprise: `chmod g-w` moves `mask::` to `r-x`, so `user:deploy:rwx` drops to `#effective:r-x` while `group::rwx` stays stored. A later `chmod g+w` hands write back to the group. The fix is one `setfacl --set` command that takes write from `group::` and keeps it for deploy.
  - The lab is a learning sandbox. It never touches a real file, and every command should be reviewed before it is run.
- Ink-friendly `@media print` styling that produces a strict one-page US Letter and A4 permission summary sheet in both light and dark themes. A dedicated print summary card (hidden on screen) shows the active octal, symbolic, and ls mode, special bits, umask effective mode, POSIX ACL effective rights, key risk findings, and a review-before-running disclaimer. All interactive panels, drawers, and controls are hidden in print via `body > *:not(.print-summary-card) { display: none !important; }` with `@page { margin: 0.4in; }`.

## Security checks

These are all the checks that ship.

| Check | Severity | Suggested change |
| --- | --- | --- |
| Mode `0777` on a file or directory without sticky protection | critical | Remove group and other write |
| SUID or SGID file that group or other can write | critical | Remove group and other write |
| Other-write on a file, or on a directory without the sticky bit | high | Remove other-write |
| World-writable directory named `tmp` or `temp`, or `/dev/shm`, without the sticky bit | high | Add the sticky bit, so `0777` becomes `1777` |
| SSH private key with any group or other access | high | Remove that access, so `0600` and `0400` are both safe |
| `.ssh` directory with group or other access | high if they can write, otherwise warning | Remove that access |
| Directory with read but no execute, per class | warning | Add execute |
| Directory with execute but no read, per class | info | None |

A temp directory gets the temp check in place of the two general world-writable checks. SSH keys are recognized only by the standard names, such as `id_rsa` and `id_ed25519`. The tool sees names and modes only, so it cannot judge owners, ACLs, file contents, or parent directories.

## Bulk audit

Paste the output of `ls -l`, `ls -la`, or `ls -lR` to get the risky files ranked by worst severity, then by number of findings, then by pasted order. Each one shows its reasons and a chmod command to copy. The two directory read and execute checks are left out of this list because they are access problems, not exposure.

Only regular files and directories are audited. Links, devices, pipes, sockets, quoted listings, and lines that cannot be read safely are listed as not audited. Enter the directory you intend to audit before running `ls -l` (or use `ls -lR` / full paths) so relative commands target the right files. Read each command before you run it.

## Deterministic modeling choices

POSIX intentionally leaves a few combinations platform-dependent, especially special-bit interactions with explicit `u`, `g`, or `o` symbolic selectors. ChmodMap picks one interpretation: `s` affects SUID or SGID only when the selector contains or implies `u` or `g`, sticky `t` applies through `a`, an omitted selector, or `o`, and assignment first clears the affected class bits before applying the operation. Permission-copy letters such as `u`, `g`, and `o` in the permissions field are not supported and are rejected rather than guessed.

Sticky-bit behavior on regular files follows the Linux/POSIX model, where the sticky bit is settable and clearable on non-directory files. macOS BSD `chmod` ignores sticky-bit operations on regular files entirely, so a macOS user comparing the simulator to their terminal will see divergence on `o+t` and `o-t` against plain files. On directories the behavior is identical across platforms.

On directories, GNU chmod keeps existing SUID and SGID bits when given a mode such as `0755` or `u=rwx`. The simulator shows the exact mode you typed instead. The commands it generates for directories clear those bits explicitly, with a five-digit mode such as `00755` or with `u-s` and `g-s`.

## Offline and privacy posture

The app runs entirely on local files. It does not load external fonts, images, scripts, analytics, or CDN assets. When it is served over HTTP, the browser and the service worker fetch only the app's own files. Workspace autosave stays in browser `localStorage` on the same machine. Pasted `ls` output is not saved or sent anywhere.

AI assistance: AI coding tools wrote most of the code and tests.

## Files

- `src/chmod_engine.js` contains the deterministic POSIX calculation engine.
- `src/acl_engine.js` contains the deterministic POSIX.1e ACL calculation engine.
- `src/remediation_engine.js` contains the deterministic remediation and rollback script builder.
- `src/attack_lab_engine.js` contains the attack-path scenarios and checks, built on the three engines above.
- `src/app.js` contains the interactive browser interface.
- `tests/chmodmap.test.mjs` contains the relocation-safe Node test suite.
- `sw.js` contains the offline service worker cache (`chmodmap-v20`), with all cache reads scoped to that cache.
