# Design

<!-- impeccable:design-schema 1 -->

## World

ChmodMap uses a security-console workbench world. The interface is dense, exact, and instrument-like rather than marketing-led. Dark mode is the terminal-first default, with a light inspection theme that preserves the same structure and semantic colors.

## Typography

System sans is the interface family. System monospace is reserved for octal, binary, symbolic clauses, commands, permission fields, and machine-readable tables. Numerals use tabular alignment everywhere so bit changes do not cause layout movement.

## Color

The accent is phosphor green. It marks active bits, primary actions, focus, and successful binary states. Amber marks elevated special-bit attention. Rose marks denial and critical findings. Light and dark themes share one token set through CSS custom properties.

## Layout

The page is an Operate-mode workbench. A state console pins the current octal, ls symbolic field, and 12-bit binary readout at the top. Controls sit in a rail on wide screens and stack before the workbench on narrow screens. Tables and diagrams may scroll inside their own frames, while the page itself must remain free of horizontal overflow at 390 px.

## Components

- Permission bits are large checkbox-backed tactile cells with clear binary states.
- The umask diagram is generated inline SVG with keyboard-accessible bit toggles.
- Access results use paired allowed or denied pills plus short reasons.
- Security findings use severity tokens and direct remediation text.
- Buttons share one rectangular control vocabulary; pills are reserved for read-only states.

## Accessibility and print

Every interactive control has a native label or an accessible SVG label. Focus rings use the accent color. A live region announces mode changes. Print output removes navigation and editing controls, forces a light palette, and keeps matrices and diagrams visible.
