(function attachChmodMapAclEngine(root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) {
    module.exports = api;
  }
  if (root) {
    root.ChmodMapAclEngine = api;
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function buildChmodMapAclEngine() {
  'use strict';

  const PERM_READ = 4;
  const PERM_WRITE = 2;
  const PERM_EXECUTE = 1;
  const PERM_ALL = 7;
  const PERM_NONE = 0;

  const TAG_USER = 'user';
  const TAG_GROUP = 'group';
  const TAG_MASK = 'mask';
  const TAG_OTHER = 'other';

  const VALID_TAGS = Object.freeze([TAG_USER, TAG_GROUP, TAG_MASK, TAG_OTHER]);
  const PERM_LETTERS = Object.freeze(['r', 'w', 'x']);
  const PERM_BITS = Object.freeze({ r: PERM_READ, w: PERM_WRITE, x: PERM_EXECUTE });

  const MAX_ENTRY_NAME_LENGTH = 64;
  const MAX_ACL_ENTRIES = 32;
  const MAX_TARGET_LENGTH = 240;

  function invariant(condition, message) {
    if (!condition) {
      throw new TypeError(message);
    }
  }

  function validatePerms(perms, label) {
    const name = label || 'perms';
    invariant(Number.isInteger(perms), name + ' must be an integer');
    invariant(perms >= PERM_NONE && perms <= PERM_ALL, name + ' must be between 0 and 7');
    return perms;
  }

  function parsePermText(text, label) {
    const name = label || 'perms';
    invariant(typeof text === 'string', name + ' must be a string');
    const trimmed = text.trim();
    invariant(trimmed.length === 3, name + ' must be exactly three characters');
    invariant(/^[r-][w-][x-]$/.test(trimmed), name + ' must use r, w, x, and - in rwx order');
    let perms = 0;
    if (trimmed[0] === 'r') perms |= PERM_READ;
    if (trimmed[1] === 'w') perms |= PERM_WRITE;
    if (trimmed[2] === 'x') perms |= PERM_EXECUTE;
    return perms;
  }

  function formatPermText(perms) {
    const valid = validatePerms(perms);
    return (valid & PERM_READ ? 'r' : '-') +
      (valid & PERM_WRITE ? 'w' : '-') +
      (valid & PERM_EXECUTE ? 'x' : '-');
  }

  function formatPermOctal(perms) {
    return validatePerms(perms).toString(8);
  }

  function normalizeQualifier(tag, qualifier) {
    if (tag === TAG_MASK || tag === TAG_OTHER) {
      invariant(qualifier === '' || qualifier === undefined, tag + ':: entry must have an empty qualifier');
      return '';
    }
    const text = qualifier === undefined ? '' : String(qualifier);
    invariant(text.length <= MAX_ENTRY_NAME_LENGTH, 'ACL entry name is too long');
    invariant(!/[\u0000-\u001f\u007f]/.test(text), 'ACL entry name contains control characters');
    invariant(!/[:,\s\\]/.test(text) || text === '', 'ACL entry name must not contain colons, commas, backslashes, or whitespace');
    return text;
  }

  function normalizeEntry(entry, index) {
    invariant(entry && typeof entry === 'object' && !Array.isArray(entry), 'ACL entry ' + index + ' must be an object');
    const tag = entry.tag;
    invariant(VALID_TAGS.includes(tag), 'ACL entry ' + index + ' has invalid tag ' + String(tag));
    const qualifier = normalizeQualifier(tag, entry.qualifier);
    const perms = validatePerms(entry.perms, 'ACL entry ' + index + ' perms');
    return Object.freeze({ tag, qualifier, perms });
  }

  function normalizeAcl(entriesInput) {
    invariant(Array.isArray(entriesInput), 'ACL must be an array of entries');
    invariant(entriesInput.length > 0, 'ACL must have at least one entry');
    invariant(entriesInput.length <= MAX_ACL_ENTRIES, 'ACL supports at most ' + MAX_ACL_ENTRIES + ' entries');
    const entries = entriesInput.map(function normalizeAt(entry, index) {
      return normalizeEntry(entry, index);
    });
    validateAclStructure(entries);
    return Object.freeze(entries);
  }

  function validateAclStructure(entries) {
    const seen = new Set();
    let hasUserObj = false;
    let hasGroupObj = false;
    let hasOther = false;
    let hasMask = false;
    let namedCount = 0;

    for (const entry of entries) {
      const key = entry.tag + ':' + entry.qualifier;
      invariant(!seen.has(key), 'duplicate ACL entry ' + key);
      seen.add(key);

      if (entry.tag === TAG_USER && entry.qualifier === '') hasUserObj = true;
      if (entry.tag === TAG_GROUP && entry.qualifier === '') hasGroupObj = true;
      if (entry.tag === TAG_OTHER) hasOther = true;
      if (entry.tag === TAG_MASK) hasMask = true;
      if ((entry.tag === TAG_USER || entry.tag === TAG_GROUP) && entry.qualifier !== '') namedCount += 1;
    }

    invariant(hasUserObj, 'ACL must contain a user:: entry');
    invariant(hasGroupObj, 'ACL must contain a group:: entry');
    invariant(hasOther, 'ACL must contain an other:: entry');
    if (namedCount > 0) {
      invariant(hasMask, 'ACL with named entries must contain a mask:: entry');
    }
  }

  function entryKey(entry) {
    return entry.tag + ':' + entry.qualifier;
  }

  function entryLabel(entry) {
    if (entry.tag === TAG_USER && entry.qualifier === '') return 'user::';
    if (entry.tag === TAG_GROUP && entry.qualifier === '') return 'group::';
    if (entry.tag === TAG_MASK) return 'mask::';
    if (entry.tag === TAG_OTHER) return 'other::';
    return entry.tag + ':' + entry.qualifier + ':';
  }

  function isMaskedEntry(entry) {
    if (entry.tag === TAG_MASK || entry.tag === TAG_OTHER) return false;
    if (entry.tag === TAG_USER && entry.qualifier === '') return false;
    return true;
  }

  function findEntry(entries, tag, qualifier) {
    return entries.find(function match(entry) {
      return entry.tag === tag && entry.qualifier === qualifier;
    }) || null;
  }

  function findMask(entries) {
    return findEntry(entries, TAG_MASK, '');
  }

  // Computes the effective permission bits for every entry. Named users, the
  // owning group, and named groups are clamped by mask::. user:: and other::
  // are never masked. The mask:: entry itself reports its own raw bits.
  function computeEffective(entriesInput) {
    const entries = normalizeAcl(entriesInput);
    const mask = findMask(entries);
    const maskPerms = mask ? mask.perms : PERM_ALL;

    return Object.freeze(entries.map(function effectiveFor(entry) {
      const masked = isMaskedEntry(entry);
      const effective = masked ? entry.perms & maskPerms : entry.perms;
      const clamped = masked && effective !== entry.perms;
      return Object.freeze({
        tag: entry.tag,
        qualifier: entry.qualifier,
        label: entryLabel(entry),
        perms: entry.perms,
        permsText: formatPermText(entry.perms),
        permsOctal: formatPermOctal(entry.perms),
        masked,
        maskPerms: masked ? maskPerms : null,
        maskPermsText: masked ? formatPermText(maskPerms) : null,
        effective,
        effectiveText: formatPermText(effective),
        effectiveOctal: formatPermOctal(effective),
        clamped,
        lostBits: clamped ? entry.perms & ~effective : 0,
        lostText: clamped ? formatPermText(entry.perms & ~effective) : '---'
      });
    }));
  }

  // Parses getfacl-style output lines like "user:deploy:rwx" or "mask::r-x".
  // Comment lines starting with # and blank lines are skipped. Trailing
  // #effective:rwx comments that getfacl appends to masked entries are
  // stripped before the entry regex runs.
  function parseAclText(text) {
    invariant(typeof text === 'string', 'ACL text must be a string');
    invariant(text.length <= 8192, 'ACL text is too long');
    const lines = text.split(/\r?\n/);
    const entries = [];
    for (const rawLine of lines) {
      const line = rawLine.replace(/\s+#effective:[rwx-]{3}\s*$/, '').trim();
      if (line === '' || line.startsWith('#')) continue;
      const match = /^(user|group|mask|other):([^:]*):([rwx-]{3})$/.exec(line);
      invariant(match !== null, 'invalid ACL line: ' + line);
      entries.push({
        tag: match[1],
        qualifier: match[2],
        perms: parsePermText(match[3], 'ACL line perms')
      });
    }
    invariant(entries.length > 0, 'ACL text contains no entries');
    return normalizeAcl(entries);
  }

  // Formats entries as canonical getfacl output lines without the header.
  function formatAclLines(entriesInput) {
    const entries = normalizeAcl(entriesInput);
    return entries.map(function toLine(entry) {
      return entry.tag + ':' + entry.qualifier + ':' + formatPermText(entry.perms);
    });
  }

  // Renders a full getfacl preview with header, entries, and effective-rights
  // comments, matching the style of getfacl --absolute-names --all-effective.
  function getfaclPreview(entriesInput, targetName) {
    const entries = normalizeAcl(entriesInput);
    const target = normalizeTargetName(targetName);
    const effective = computeEffective(entries);
    const lines = [
      '# file: ' + target,
      '# owner: owner',
      '# group: group'
    ];
    for (const row of effective) {
      let line = row.label + row.permsText;
      if (row.clamped) {
        line += ' #effective:' + row.effectiveText;
      }
      lines.push(line);
    }
    return lines.join('\n');
  }

  function normalizeTargetName(targetName) {
    if (targetName === undefined || targetName === null || targetName === '') return 'path';
    const text = String(targetName).slice(0, MAX_TARGET_LENGTH);
    invariant(!/[\u0000-\u001f\u007f]/.test(text), 'target name contains control characters');
    return text;
  }

  // Shell-quotes a single argument. Safe characters pass through bare;
  // everything else is single-quoted with embedded quotes escaped as '\''.
  function shellQuote(text) {
    const value = String(text);
    if (value === '') return "''";
    if (/^[A-Za-z0-9_./:@%+=,-]+$/.test(value)) return value;
    return "'" + value.replace(/'/g, "'\\''") + "'";
  }

  // Builds a copy-ready setfacl command that recreates the exact ACL.
  // Uses --set with comma-joined entry specs and a shell-quoted target.
  function setfaclCommand(entriesInput, targetName) {
    const entries = normalizeAcl(entriesInput);
    const target = normalizeTargetName(targetName);
    const specs = entries.map(function toSpec(entry) {
      return entry.tag + ':' + entry.qualifier + ':' + formatPermText(entry.perms);
    });
    const setArg = specs.join(',');
    const safeTarget = target.startsWith('-') ? './' + target : target;
    return 'setfacl --set=' + shellQuote(setArg) + ' ' + shellQuote(safeTarget);
  }

  // Builds individual setfacl -m commands, one per entry, which is the more
  // common incremental style admins use day to day.
  function setfaclModifyCommands(entriesInput, targetName) {
    const entries = normalizeAcl(entriesInput);
    const target = normalizeTargetName(targetName);
    const safeTarget = target.startsWith('-') ? './' + target : target;
    return entries.map(function toCommand(entry) {
      const spec = entry.tag + ':' + entry.qualifier + ':' + formatPermText(entry.perms);
      return 'setfacl -m ' + shellQuote(spec) + ' ' + shellQuote(safeTarget);
    });
  }

  // Simulates what the Linux kernel does when chmod touches the group class
  // on a file that has an extended ACL. The st_mode group bits map to mask::,
  // not group::, so chmod g-w silently rewrites mask:: and clamps every named
  // user, named group, and the owning group. group:: itself is left unchanged.
  //
  // operation: { operator: '+'|'-'|'=', perms: 0-7 }
  function applyChmodGroup(entriesInput, operation) {
    const entries = normalizeAcl(entriesInput);
    invariant(operation && typeof operation === 'object', 'operation must be an object');
    const operator = operation.operator;
    invariant(operator === '+' || operator === '-' || operator === '=', 'operator must be +, -, or =');
    const perms = validatePerms(operation.perms, 'operation perms');

    const mask = findMask(entries);
    invariant(mask !== null, 'chmod group simulation requires a mask:: entry (extended ACL)');

    let newMaskPerms;
    if (operator === '+') {
      newMaskPerms = mask.perms | perms;
    } else if (operator === '-') {
      newMaskPerms = mask.perms & ~perms;
    } else {
      newMaskPerms = perms;
    }
    newMaskPerms &= PERM_ALL;

    const before = computeEffective(entries);
    const updated = entries.map(function updateMask(entry) {
      if (entry.tag === TAG_MASK) {
        return Object.freeze({ tag: entry.tag, qualifier: entry.qualifier, perms: newMaskPerms });
      }
      return entry;
    });
    const after = computeEffective(updated);

    const clamped = [];
    for (let index = 0; index < before.length; index += 1) {
      const prior = before[index];
      const next = after[index];
      if (prior.effective !== next.effective) {
        clamped.push(Object.freeze({
          label: prior.label,
          beforeEffective: prior.effective,
          beforeText: prior.effectiveText,
          afterEffective: next.effective,
          afterText: next.effectiveText,
          lostBits: prior.effective & ~next.effective,
          lostText: formatPermText(prior.effective & ~next.effective),
          gainedBits: next.effective & ~prior.effective,
          gainedText: formatPermText(next.effective & ~prior.effective)
        }));
      }
    }

    const groupEntry = findEntry(entries, TAG_GROUP, '');
    return Object.freeze({
      operation: Object.freeze({ operator, perms, permsText: formatPermText(perms) }),
      beforeMask: Object.freeze({ perms: mask.perms, text: formatPermText(mask.perms) }),
      afterMask: Object.freeze({ perms: newMaskPerms, text: formatPermText(newMaskPerms) }),
      maskChanged: mask.perms !== newMaskPerms,
      groupEntryUnchanged: groupEntry !== null,
      groupEntryPerms: groupEntry ? groupEntry.perms : null,
      groupEntryText: groupEntry ? formatPermText(groupEntry.perms) : null,
      entries: Object.freeze(updated),
      effectiveBefore: before,
      effectiveAfter: after,
      clampedEntries: Object.freeze(clamped),
      trapSprung: clamped.length > 0,
      summary: buildTrapSummary(operator, perms, mask.perms, newMaskPerms, clamped, groupEntry)
    });
  }

  function permLetters(perms) {
    const valid = validatePerms(perms);
    return (valid & PERM_READ ? 'r' : '') +
      (valid & PERM_WRITE ? 'w' : '') +
      (valid & PERM_EXECUTE ? 'x' : '');
  }

  function buildTrapSummary(operator, perms, oldMask, newMask, clamped, groupEntry) {
    const opText = 'g' + operator + permLetters(perms);
    if (clamped.length === 0) {
      return 'chmod ' + opText + ' changed mask:: from ' + formatPermText(oldMask) + ' to ' + formatPermText(newMask) + ' but no effective permissions changed.';
    }
    const names = clamped.map(function toName(row) { return row.label; }).join(', ');
    const groupNote = groupEntry
      ? ' The group:: entry still reads ' + formatPermText(groupEntry.perms) + ', so getfacl makes the change easy to miss.'
      : '';
    return 'chmod ' + opText + ' rewrote mask:: from ' + formatPermText(oldMask) + ' to ' + formatPermText(newMask) +
      ', silently clamping effective rights for ' + names + '.' + groupNote;
  }

  // Parses a chmod-style group operation string like "g-w", "g+rx", "g=r".
  function parseGroupOperation(text) {
    invariant(typeof text === 'string', 'group operation must be a string');
    const match = /^g([+=-])([rwx]{0,3})$/.exec(text.trim());
    invariant(match !== null, 'group operation must look like g-w, g+rx, or g=r');
    let perms = 0;
    for (const letter of match[2]) {
      perms |= PERM_BITS[letter];
    }
    return Object.freeze({ operator: match[1], perms });
  }

  // Recalculates what mask:: should be from the union of all masked entries,
  // which is what setfacl -m m:: or a manual recalculation would produce.
  function recalculateMask(entriesInput) {
    const entries = normalizeAcl(entriesInput);
    let union = 0;
    for (const entry of entries) {
      if (isMaskedEntry(entry)) {
        union |= entry.perms;
      }
    }
    const mask = findMask(entries);
    const current = mask ? mask.perms : null;
    return Object.freeze({
      currentMask: current,
      currentText: current === null ? null : formatPermText(current),
      recalculatedMask: union,
      recalculatedText: formatPermText(union),
      needsUpdate: current !== null && current !== union,
      entries: Object.freeze(entries.map(function update(entry) {
        if (entry.tag === TAG_MASK) {
          return Object.freeze({ tag: entry.tag, qualifier: entry.qualifier, perms: union });
        }
        return entry;
      }))
    });
  }

  const ACL_PRESETS = Object.freeze([
    Object.freeze({
      id: 'deploy-bot-shared-release',
      title: 'Deploy Bot Shared Release Dir',
      targetName: '/srv/releases/current',
      description: 'A deployment bot and the release manager share a directory. The bot needs write to publish artifacts, the manager needs full control, and auditors get read-only traverse.',
      entries: Object.freeze([
        Object.freeze({ tag: 'user', qualifier: '', perms: 0o7 }),
        Object.freeze({ tag: 'user', qualifier: 'deploybot', perms: 0o7 }),
        Object.freeze({ tag: 'user', qualifier: 'releasemgr', perms: 0o7 }),
        Object.freeze({ tag: 'group', qualifier: '', perms: 0o5 }),
        Object.freeze({ tag: 'group', qualifier: 'auditors', perms: 0o5 }),
        Object.freeze({ tag: 'mask', qualifier: '', perms: 0o7 }),
        Object.freeze({ tag: 'other', qualifier: '', perms: 0o0 })
      ])
    }),
    Object.freeze({
      id: 'chmod-gw-mask-clamp-trap',
      title: 'Classic chmod g-w Mask-Clamp Trap',
      targetName: '/srv/releases/current',
      description: 'An admin runs chmod g-w to strip write from the owning group. On Linux the group bits map to mask::, so the command silently strips write from every named user too. The group:: entry still reads r-x, hiding the damage.',
      entries: Object.freeze([
        Object.freeze({ tag: 'user', qualifier: '', perms: 0o7 }),
        Object.freeze({ tag: 'user', qualifier: 'deploybot', perms: 0o7 }),
        Object.freeze({ tag: 'group', qualifier: '', perms: 0o5 }),
        Object.freeze({ tag: 'group', qualifier: 'developers', perms: 0o7 }),
        Object.freeze({ tag: 'mask', qualifier: '', perms: 0o7 }),
        Object.freeze({ tag: 'other', qualifier: '', perms: 0o0 })
      ]),
      trapOperation: Object.freeze({ operator: '-', perms: 0o2 })
    }),
    Object.freeze({
      id: 'web-root-readonly-auditor',
      title: 'Web Root Read-Only Auditor',
      targetName: '/var/www/html',
      description: 'A security auditor needs read and traverse on the web root without any write access. Named user auditor gets r-x, clamped by a mask that also guards the www-data group.',
      entries: Object.freeze([
        Object.freeze({ tag: 'user', qualifier: '', perms: 0o7 }),
        Object.freeze({ tag: 'user', qualifier: 'auditor', perms: 0o5 }),
        Object.freeze({ tag: 'group', qualifier: '', perms: 0o5 }),
        Object.freeze({ tag: 'group', qualifier: 'www-data', perms: 0o5 }),
        Object.freeze({ tag: 'mask', qualifier: '', perms: 0o5 }),
        Object.freeze({ tag: 'other', qualifier: '', perms: 0o0 })
      ])
    }),
    Object.freeze({
      id: 'sudoers-backup-lockout',
      title: 'Sudoers Backup Lockout',
      targetName: '/etc/sudoers.d/backup',
      description: 'A backup service account had read access to a sudoers fragment. An admin tightened the mask to remove all access, lockout the backup account without touching user:: or other::.',
      entries: Object.freeze([
        Object.freeze({ tag: 'user', qualifier: '', perms: 0o4 }),
        Object.freeze({ tag: 'user', qualifier: 'backupsvc', perms: 0o4 }),
        Object.freeze({ tag: 'group', qualifier: '', perms: 0o4 }),
        Object.freeze({ tag: 'mask', qualifier: '', perms: 0o0 }),
        Object.freeze({ tag: 'other', qualifier: '', perms: 0o0 })
      ])
    }),
    Object.freeze({
      id: 'ci-runner-cache-poisoning',
      title: 'CI Runner Cache Poisoning',
      targetName: '/var/cache/ci-runner',
      description: 'A shared CI cache directory where the runner group can write but a compromised build agent should not. The mask clamps the buildagent named user to read-only while the runner group keeps full access.',
      entries: Object.freeze([
        Object.freeze({ tag: 'user', qualifier: '', perms: 0o7 }),
        Object.freeze({ tag: 'user', qualifier: 'buildagent', perms: 0o7 }),
        Object.freeze({ tag: 'group', qualifier: '', perms: 0o7 }),
        Object.freeze({ tag: 'group', qualifier: 'ci-runners', perms: 0o7 }),
        Object.freeze({ tag: 'mask', qualifier: '', perms: 0o5 }),
        Object.freeze({ tag: 'other', qualifier: '', perms: 0o0 })
      ])
    })
  ]);

  function aclPresetById(id) {
    return ACL_PRESETS.find(function match(preset) { return preset.id === id; }) || null;
  }

  // Full simulation result for the UI: effective rights table, getfacl preview,
  // setfacl commands, and optional chmod group trap analysis.
  function simulateAcl(input) {
    const settings = input || {};
    const entries = normalizeAcl(settings.entries || []);
    const targetName = normalizeTargetName(settings.targetName);
    const effective = computeEffective(entries);
    const mask = findMask(entries);
    const groupOp = settings.groupOperation
      ? (typeof settings.groupOperation === 'string'
        ? parseGroupOperation(settings.groupOperation)
        : settings.groupOperation)
      : null;

    let trap = null;
    if (groupOp && mask) {
      trap = applyChmodGroup(entries, groupOp);
    }

    // When a group operation is simulated, the getfacl preview must reflect the
    // post-operation entries (with the rewritten mask::) so clamped entries show
    // their real #effective: comments. baselineGetfacl preserves the pre-op view.
    const baselineGetfacl = getfaclPreview(entries, targetName);
    const previewEntries = trap ? trap.entries : entries;

    return Object.freeze({
      entries,
      targetName,
      effective,
      mask: mask ? Object.freeze({ perms: mask.perms, text: formatPermText(mask.perms) }) : null,
      getfacl: getfaclPreview(previewEntries, targetName),
      baselineGetfacl,
      setfaclSet: setfaclCommand(entries, targetName),
      setfaclModify: Object.freeze(setfaclModifyCommands(entries, targetName)),
      maskRecalculation: recalculateMask(entries),
      trap
    });
  }

  return Object.freeze({
    PERM_READ,
    PERM_WRITE,
    PERM_EXECUTE,
    PERM_ALL,
    PERM_NONE,
    TAG_USER,
    TAG_GROUP,
    TAG_MASK,
    TAG_OTHER,
    VALID_TAGS,
    ACL_PRESETS,
    validatePerms,
    parsePermText,
    formatPermText,
    formatPermOctal,
    permLetters,
    normalizeEntry,
    normalizeAcl,
    entryKey,
    entryLabel,
    isMaskedEntry,
    findEntry,
    findMask,
    computeEffective,
    parseAclText,
    formatAclLines,
    getfaclPreview,
    shellQuote,
    setfaclCommand,
    setfaclModifyCommands,
    applyChmodGroup,
    parseGroupOperation,
    recalculateMask,
    aclPresetById,
    simulateAcl
  });
});
