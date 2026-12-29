(function attachChmodMapRemediationEngine(root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) {
    module.exports = api;
  }
  if (root) {
    root.ChmodMapRemediationEngine = api;
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function buildChmodMapRemediationEngine() {
  'use strict';

  const MAX_ENTRIES = 512;
  const MAX_PATH_LENGTH = 240;
  const MAX_SCRIPT_LENGTH = 100000;

  // OWASP CSV injection neutralization: prefix a single quote when a cell
  // begins with any character a spreadsheet program could interpret as a
  // formula trigger. Covers equals, plus, minus, at, tab, carriage return,
  // and line feed, with optional leading whitespace before the trigger.
  // Also covers the full-width equivalents U+FF0B (full-width plus), U+FF0D
  // (full-width minus), U+FF1D (full-width equals), and U+FF20 (full-width
  // at) so locale-configured spreadsheet programs cannot be triggered either.
  const CSV_FORMULA_TRIGGER = /^\s*[=+\-@\t\r\n\uff0b\uff0d\uff1d\uff20]/;

  function invariant(condition, message) {
    if (!condition) {
      throw new TypeError(message);
    }
  }

  // POSIX-safe single-quote wrapping for /bin/sh. Safe characters pass through
  // unquoted; everything else is wrapped in single quotes with embedded single
  // quotes escaped as '\'' so the result is always a single shell word.
  function shellQuote(text) {
    const value = String(text);
    if (value === '') return "''";
    if (/^[A-Za-z0-9_./:@%+=,-]+$/.test(value)) return value;
    return "'" + value.replace(/'/g, "'\\''") + "'";
  }

  // Neutralizes a value for safe inclusion in a CSV cell consumed by
  // spreadsheet programs. Formula-trigger prefixes are defused with a leading
  // single quote, then standard CSV quoting handles commas, quotes, and
  // newlines. The output is always safe to place inside a double-quoted CSV
  // field or as a bare token.
  function csvNeutralize(value) {
    let text = value === undefined || value === null ? '' : String(value);
    if (CSV_FORMULA_TRIGGER.test(text)) {
      text = "'" + text;
    }
    if (/[",\r\n]/.test(text)) {
      return '"' + text.replace(/"/g, '""') + '"';
    }
    return text;
  }

  function normalizePath(input, label) {
    const name = label || 'path';
    invariant(typeof input === 'string', name + ' must be a string');
    const trimmed = input.trim();
    invariant(trimmed.length > 0, name + ' must not be empty');
    invariant(trimmed.length <= MAX_PATH_LENGTH, name + ' is too long');
    invariant(!/[\u0000-\u001f\u007f]/.test(trimmed), name + ' contains control characters');
    return trimmed;
  }

  function normalizeOctal(input, label) {
    const name = label || 'mode';
    invariant(typeof input === 'string' || typeof input === 'number', name + ' must be an octal string or integer');
    const text = String(input).trim();
    invariant(/^[0-7]{1,4}$/.test(text), name + ' must contain one to four octal digits');
    return parseInt(text, 8);
  }

  function formatOctal(mode) {
    return mode.toString(8).padStart(4, '0');
  }

  function normalizeObjectType(input) {
    const value = input === undefined ? 'file' : String(input);
    invariant(value === 'file' || value === 'directory', 'objectType must be file or directory');
    return value;
  }

  // Validates one remediation entry: a path, its current (risky) mode, the
  // hardened target mode, the object type, and optional metadata used in the
  // diff table and CSV export.
  function normalizeEntry(entry, index) {
    invariant(entry && typeof entry === 'object', 'entry ' + index + ' must be an object');
    const path = normalizePath(entry.path, 'entry ' + index + ' path');
    const currentMode = normalizeOctal(entry.currentMode, 'entry ' + index + ' currentMode');
    const targetMode = normalizeOctal(entry.targetMode, 'entry ' + index + ' targetMode');
    const objectType = normalizeObjectType(entry.objectType);
    const severity = typeof entry.severity === 'string' && entry.severity !== ''
      ? entry.severity
      : 'info';
    const findingCount = Number.isInteger(entry.findingCount) && entry.findingCount >= 0
      ? entry.findingCount
      : 0;
    const safePath = path.startsWith('-') ? './' + path : path;
    return Object.freeze({
      path,
      safePath,
      currentMode,
      currentOctal: formatOctal(currentMode),
      targetMode,
      targetOctal: formatOctal(targetMode),
      objectType,
      severity,
      findingCount,
      changed: currentMode !== targetMode
    });
  }

  function normalizeEntries(entriesInput) {
    invariant(Array.isArray(entriesInput), 'entries must be an array');
    invariant(entriesInput.length <= MAX_ENTRIES, 'too many entries, maximum is ' + MAX_ENTRIES);
    return entriesInput.map(normalizeEntry);
  }

  // Builds a single chmod command line for one entry. Directory targets that
  // hold SUID or SGID bits in the current mode but not in the target mode get
  // an explicit five-digit octal so GNU chmod clears those bits instead of
  // preserving them.
  function buildChmodLine(entry, mode, options) {
    const settings = options || {};
    const dryRun = settings.dryRun === true;
    const isDirectory = entry.objectType === 'directory';
    const specialBits = 0o6000;
    const needsExplicitClear = isDirectory &&
      (entry.currentMode & specialBits) !== 0 &&
      (mode & specialBits) === 0;
    const octalArg = needsExplicitClear ? '0' + formatOctal(mode) : formatOctal(mode);
    const verb = dryRun ? 'echo' : 'chmod';
    if (dryRun) {
      return 'echo ' + shellQuote('would chmod ' + octalArg + ' ' + entry.safePath);
    }
    return 'chmod ' + octalArg + ' ' + shellQuote(entry.safePath);
  }

  // Builds a complete POSIX /bin/sh remediation script. The script uses
  // set -eu so it aborts on the first failure, includes a header comment,
  // and supports a dry-run mode that echoes each command instead of running
  // it. Every path is shell-quoted so hostile filenames cannot inject.
  function buildRemediationScript(entriesInput, options) {
    const entries = normalizeEntries(entriesInput);
    const settings = options || {};
    const dryRun = settings.dryRun === true;
    const changed = entries.filter(function onlyChanged(entry) { return entry.changed; });

    const lines = [
      '#!/bin/sh',
      '# ChmodMap least-privilege remediation script',
      '# Generated ' + (dryRun ? 'in dry-run mode: no changes are applied.' : 'to apply hardened permission modes.'),
      '# Review every line before running.',
      'set -eu',
      ''
    ];

    if (changed.length === 0) {
      lines.push('echo ' + shellQuote('No changes needed: all entries already match their target modes.'));
    } else {
      for (const entry of changed) {
        lines.push('# ' + entry.currentOctal + ' -> ' + entry.targetOctal + '  ' + entry.path);
        lines.push(buildChmodLine(entry, entry.targetMode, { dryRun }));
      }
    }

    const script = lines.join('\n') + '\n';
    invariant(script.length <= MAX_SCRIPT_LENGTH, 'remediation script is too long');
    return script;
  }

  // Builds the exact undo script that restores every entry to its original
  // (pre-remediation) mode. Uses the same shell-quoting and dry-run support
  // as the remediation script so the pair is symmetric.
  function buildRollbackScript(entriesInput, options) {
    const entries = normalizeEntries(entriesInput);
    const settings = options || {};
    const dryRun = settings.dryRun === true;
    const changed = entries.filter(function onlyChanged(entry) { return entry.changed; });

    const lines = [
      '#!/bin/sh',
      '# ChmodMap rollback script: restores original modes',
      '# Generated ' + (dryRun ? 'in dry-run mode: no changes are applied.' : 'to undo the remediation script.'),
      '# Review every line before running.',
      'set -eu',
      ''
    ];

    if (changed.length === 0) {
      lines.push('echo ' + shellQuote('Nothing to roll back: no entries were changed.'));
    } else {
      // Roll back in reverse order so nested paths are restored leaf-first.
      for (let index = changed.length - 1; index >= 0; index -= 1) {
        const entry = changed[index];
        lines.push('# restore ' + entry.targetOctal + ' -> ' + entry.currentOctal + '  ' + entry.path);
        lines.push(buildChmodLine(entry, entry.currentMode, { dryRun }));
      }
    }

    const script = lines.join('\n') + '\n';
    invariant(script.length <= MAX_SCRIPT_LENGTH, 'rollback script is too long');
    return script;
  }

  // Builds the diff summary table data: one row per changed entry with
  // before/after octal, severity, and finding count. Used by the UI to render
  // the summary table and by the CSV export.
  function buildDiffRows(entriesInput) {
    const entries = normalizeEntries(entriesInput);
    return entries.filter(function onlyChanged(entry) { return entry.changed; }).map(function toRow(entry) {
      return Object.freeze({
        path: entry.path,
        beforeOctal: entry.currentOctal,
        afterOctal: entry.targetOctal,
        objectType: entry.objectType,
        severity: entry.severity,
        findingCount: entry.findingCount
      });
    });
  }

  // Builds an OWASP-safe CSV audit export of the remediation plan. Every cell
  // passes through csvNeutralize so spreadsheet formula injection via
  // hostile filenames is impossible.
  function buildCsvExport(entriesInput) {
    const entries = normalizeEntries(entriesInput);
    const rows = [
      ['rank', 'path', 'object_type', 'severity', 'findings', 'before_octal', 'after_octal', 'status']
    ];
    const changed = entries.filter(function onlyChanged(entry) { return entry.changed; });
    changed.forEach(function addRow(entry, index) {
      rows.push([
        String(index + 1),
        entry.path,
        entry.objectType,
        entry.severity,
        String(entry.findingCount),
        entry.currentOctal,
        entry.targetOctal,
        'remediate'
      ]);
    });
    const unchanged = entries.filter(function onlyUnchanged(entry) { return !entry.changed; });
    unchanged.forEach(function addRow(entry, index) {
      rows.push([
        String(changed.length + index + 1),
        entry.path,
        entry.objectType,
        entry.severity,
        String(entry.findingCount),
        entry.currentOctal,
        entry.targetOctal,
        'already-compliant'
      ]);
    });
    return rows.map(function rowToCsv(row) {
      return row.map(csvNeutralize).join(',');
    }).join('\n') + '\n';
  }

  // Convenience wrapper: takes the result of ChmodMapEngine.auditLsListing()
  // and returns a complete remediation plan with scripts, diff rows, and CSV.
  function planFromAudit(auditResult, options) {
    invariant(auditResult && typeof auditResult === 'object', 'auditResult must be an object');
    invariant(Array.isArray(auditResult.risks), 'auditResult.risks must be an array');
    const settings = options || {};
    const entries = auditResult.risks.map(function toEntry(risk) {
      return {
        path: risk.path,
        currentMode: risk.octal,
        targetMode: risk.fixedOctal,
        objectType: risk.objectType,
        severity: risk.severity,
        findingCount: Array.isArray(risk.findings) ? risk.findings.length : 0
      };
    });
    return Object.freeze({
      entries: normalizeEntries(entries),
      diffRows: buildDiffRows(entries),
      remediationScript: buildRemediationScript(entries, settings),
      rollbackScript: buildRollbackScript(entries, settings),
      csvExport: buildCsvExport(entries),
      changedCount: entries.filter(function onlyChanged(e) { return e.currentMode !== e.targetMode; }).length,
      totalCount: entries.length
    });
  }

  return Object.freeze({
    shellQuote,
    csvNeutralize,
    normalizeEntry,
    normalizeEntries,
    buildRemediationScript,
    buildRollbackScript,
    buildDiffRows,
    buildCsvExport,
    planFromAudit
  });
});
