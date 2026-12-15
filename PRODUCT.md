# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Stack

Static HTML, CSS, and browser JavaScript with a CommonJS-compatible calculation engine. This is fixed by the contest brief: zero dependencies, direct `file://` use, offline-first caching, and no build step.

## Users

Developers, security learners, system administrators, and CS students who need to reason precisely about POSIX file permissions without sending examples to a remote service. Inferred from the implementation brief because this delegated build has no interview round.

## Product Purpose

ChmodMap turns octal modes, symbolic chmod clauses, umask creation math, and effective access decisions into a synchronized workbench. Success means a user can see the exact bits, predict who can act, spot unsafe permission combinations, and export a copy-ready explanation.

## Positioning

Unlike a simple chmod calculator, ChmodMap treats permissions as a security simulation: special bits, owner precedence, directory traversal, sticky deletion rules, SSH permission expectations, and umask bitwise behavior are first-class parts of the model.

## Constraints

- Fully offline and zero dependency.
- No external fonts, images, analytics, CDN assets, or runtime network calls.
- Direct file opening and local HTTP serving both work.
- 390 px mobile layouts must not produce page-level horizontal scrolling.
- Light and dark themes use system typefaces and tabular numerals.
- POSIX behavior must be deterministic and testable in Node.

## Assumptions

The implementation brief is treated as the confirmed product interview. Visual direction is inferred only where the brief says crisp, terminal, security-focused, light and dark.
