# ChmodMap

ChmodMap is a standalone, offline-first POSIX file-permission workbench for Syntax Hacks 2026. It simulates chmod modes, special bits, symbolic clauses, umask creation, effective access, and security risk findings without a build step or network dependency.

## Run

Open `index.html` directly in a browser, or serve the folder with any local static server. The application has no runtime dependency on a server. Service-worker caching is enabled automatically only when the page is served over a service-worker-capable local HTTP origin.

## Test

```sh
npm test
npm run check
```

No `npm install` step is needed because `dependencies` and `devDependencies` are empty.

## What is modeled

- Exact 12-bit modes from `0000` through `7777`, including SUID, SGID, and the sticky bit.
- `ls -l` symbolic output with lowercase and uppercase `s` and `t` execute interactions.
- Symbolic chmod clauses using `u`, `g`, `o`, `a`, `+`, `-`, `=`, `r`, `w`, `x`, conditional `X`, `s`, and `t`.
- Conditional `X` evaluated against the original unmodified mode, matching POSIX chmod semantics.
- POSIX empty-who umask filtering for symbolic clauses.
- Creation modes `0o666 & ~umask` for files and `0o777 & ~umask` for directories.
- Effective access for root, owner, group member, and other, including owner-class precedence and sticky-directory deletion rules.
- Security findings for world-writable targets, `0777`, writable SUID or SGID targets, SSH permission expectations, and directory read or execute traps.
- CSV, Markdown, and validated JSON workspace exports.

## Deterministic modeling choices

POSIX intentionally leaves a few combinations platform-dependent, especially special-bit interactions with explicit `u`, `g`, or `o` symbolic selectors. ChmodMap uses the common GNU and POSIX-compatible interpretation: `s` affects SUID or SGID only when the selector contains or implies `u` or `g`, sticky `t` applies through `a`, an omitted selector, or `o`, and assignment first clears the affected class bits before applying the operation. Permission-copy letters such as `u`, `g`, and `o` in the permissions field are outside the contest grammar and are rejected rather than guessed.

## Offline and privacy posture

The app runs entirely on local files. It does not load external fonts, images, scripts, analytics, or CDN assets, and it makes no runtime network requests. Workspace autosave stays in browser `localStorage` on the same machine.

AI assistance was used to draft and verify portions of this project, with the final behavior checked by automated tests.

## Files

- `src/chmod_engine.js` contains the deterministic POSIX calculation engine.
- `src/app.js` contains the interactive browser interface.
- `tests/chmodmap.test.mjs` contains the relocation-safe Node test suite.
- `sw.js` contains the offline service worker cache.
