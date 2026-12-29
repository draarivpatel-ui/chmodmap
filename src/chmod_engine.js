(function attachChmodMapEngine(root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) {
    module.exports = api;
  }
  if (root) {
    root.ChmodMapEngine = api;
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function buildChmodMapEngine() {
  'use strict';

  const MODE_MAX = 0o7777;
  const GROUP_OTHER_BITS = 0o077;
  const UMASK_MAX = 0o777;
  const SUID_BIT = 0o4000;
  const SGID_BIT = 0o2000;
  const STICKY_BIT = 0o1000;
  const ALL_PERMISSION_BITS = 0o777;
  const ALL_EXECUTE_BITS = 0o111;
  const FILE_CREATION_BASE = 0o666;
  const DIRECTORY_CREATION_BASE = 0o777;

  const ACTORS = Object.freeze(['root', 'owner', 'group_member', 'other']);
  const ACTIONS = Object.freeze(['read', 'write', 'execute_or_traverse', 'delete_child_entry']);
  const ACTOR_LABELS = Object.freeze({
    root: 'root',
    owner: 'owner',
    group_member: 'group member',
    other: 'other'
  });
  const ACTION_LABELS = Object.freeze({
    read: 'read',
    write: 'write',
    execute_or_traverse: 'execute or traverse',
    delete_child_entry: 'delete child entry'
  });

  const BIT_DEFINITIONS = Object.freeze([
    Object.freeze({ position: 0, key: 'suid', label: 'SUID', className: 'special', permission: 'set user id', bit: SUID_BIT }),
    Object.freeze({ position: 1, key: 'sgid', label: 'SGID', className: 'special', permission: 'set group id', bit: SGID_BIT }),
    Object.freeze({ position: 2, key: 'sticky', label: 'Sticky', className: 'special', permission: 'restricted deletion', bit: STICKY_BIT }),
    Object.freeze({ position: 3, key: 'ur', label: 'User read', className: 'user', permission: 'read', bit: 0o400 }),
    Object.freeze({ position: 4, key: 'uw', label: 'User write', className: 'user', permission: 'write', bit: 0o200 }),
    Object.freeze({ position: 5, key: 'ux', label: 'User execute', className: 'user', permission: 'execute', bit: 0o100 }),
    Object.freeze({ position: 6, key: 'gr', label: 'Group read', className: 'group', permission: 'read', bit: 0o040 }),
    Object.freeze({ position: 7, key: 'gw', label: 'Group write', className: 'group', permission: 'write', bit: 0o020 }),
    Object.freeze({ position: 8, key: 'gx', label: 'Group execute', className: 'group', permission: 'execute', bit: 0o010 }),
    Object.freeze({ position: 9, key: 'or', label: 'Other read', className: 'other', permission: 'read', bit: 0o004 }),
    Object.freeze({ position: 10, key: 'ow', label: 'Other write', className: 'other', permission: 'write', bit: 0o002 }),
    Object.freeze({ position: 11, key: 'ox', label: 'Other execute', className: 'other', permission: 'execute', bit: 0o001 })
  ]);

  const CLASS_BITS = Object.freeze({
    user: Object.freeze({ read: 0o400, write: 0o200, execute: 0o100, all: 0o700 }),
    group: Object.freeze({ read: 0o040, write: 0o020, execute: 0o010, all: 0o070 }),
    other: Object.freeze({ read: 0o004, write: 0o002, execute: 0o001, all: 0o007 })
  });

  const SSH_PRIVATE_KEY_PATTERN = /^id_(ed25519|rsa|ecdsa|ecdsa_sk|ed25519_sk|dsa)$/;
  const SHARED_TEMP_BASENAMES = Object.freeze(['tmp', 'temp']);
  const SHARED_TEMP_PATHS = Object.freeze(['/dev/shm']);
  const SEVERITY_ORDER = Object.freeze(['critical', 'high', 'warning', 'info']);
  const LISTING_MAX_LENGTH = 500000;
  const LISTING_MAX_LINE_LENGTH = 2048;
  const WORKSPACE_VERSION = 1;
  const WORKSPACE_KEYS = Object.freeze([
    'version',
    'mode',
    'objectType',
    'umask',
    'symbolic',
    'targetName',
    'childOwnedByActor',
    'theme',
    'presetId'
  ]);

  function invariant(condition, message) {
    if (!condition) {
      throw new TypeError(message);
    }
  }

  function validateModeInteger(mode, label) {
    const name = label || 'mode';
    invariant(Number.isInteger(mode), name + ' must be an integer');
    invariant(mode >= 0 && mode <= MODE_MAX, name + ' must be between 0000 and 7777 octal');
    return mode;
  }

  function parseOctalMode(value, label) {
    const name = label || 'mode';
    if (typeof value === 'number') {
      return validateModeInteger(value, name);
    }
    invariant(typeof value === 'string', name + ' must be an octal string or integer bit mask');
    const text = value.trim();
    invariant(/^[0-7]{1,4}$/.test(text), name + ' must contain one to four octal digits');
    return parseInt(text, 8);
  }

  function parseUmask(value) {
    const parsed = parseOctalMode(value === undefined ? 0 : value, 'umask');
    invariant(parsed <= UMASK_MAX, 'umask must be between 000 and 777 octal');
    return parsed;
  }

  function formatOctal(mode) {
    return validateModeInteger(mode).toString(8).padStart(4, '0');
  }

  function formatUmask(umask) {
    return parseUmask(umask).toString(8).padStart(4, '0');
  }

  function modeToBinary(mode) {
    return validateModeInteger(mode).toString(2).padStart(12, '0');
  }

  function formatBinaryGroups(binary) {
    invariant(typeof binary === 'string', 'binary mode must be a string');
    invariant(/^[01]{12}$/.test(binary), 'binary mode must contain exactly 12 binary digits');
    return binary.match(/.{3}/g).join(' ');
  }

  function binaryToMode(binary) {
    invariant(typeof binary === 'string', 'binary mode must be a string');
    invariant(/^[01]{12}$/.test(binary), 'binary mode must contain exactly 12 binary digits');
    return parseInt(binary, 2);
  }

  function bitBreakdown(mode) {
    const validMode = validateModeInteger(mode);
    return BIT_DEFINITIONS.map(function mapBit(definition) {
      return Object.freeze({
        position: definition.position,
        key: definition.key,
        label: definition.label,
        className: definition.className,
        permission: definition.permission,
        bit: definition.bit,
        octalWeight: definition.bit.toString(8).padStart(4, '0'),
        set: (validMode & definition.bit) !== 0
      });
    });
  }

  function classPermissionBits(mode) {
    const validMode = validateModeInteger(mode);
    return {
      user: {
        read: (validMode & CLASS_BITS.user.read) !== 0,
        write: (validMode & CLASS_BITS.user.write) !== 0,
        execute: (validMode & CLASS_BITS.user.execute) !== 0
      },
      group: {
        read: (validMode & CLASS_BITS.group.read) !== 0,
        write: (validMode & CLASS_BITS.group.write) !== 0,
        execute: (validMode & CLASS_BITS.group.execute) !== 0
      },
      other: {
        read: (validMode & CLASS_BITS.other.read) !== 0,
        write: (validMode & CLASS_BITS.other.write) !== 0,
        execute: (validMode & CLASS_BITS.other.execute) !== 0
      },
      special: {
        suid: (validMode & SUID_BIT) !== 0,
        sgid: (validMode & SGID_BIT) !== 0,
        sticky: (validMode & STICKY_BIT) !== 0
      }
    };
  }

  function normalizeObjectType(value) {
    const type = value === undefined ? 'file' : value;
    if (type === 'file' || type === 'f' || type === '-') return 'file';
    if (type === 'directory' || type === 'dir' || type === 'd') return 'directory';
    throw new TypeError('objectType must be file or directory');
  }

  function normalizeActor(actor) {
    invariant(ACTORS.includes(actor), 'actor must be root, owner, group_member, or other');
    return actor;
  }

  function normalizeAction(action) {
    invariant(ACTIONS.includes(action), 'unsupported action ' + String(action));
    return action;
  }

  function modeToLsString(mode, objectType) {
    const validMode = validateModeInteger(mode);
    const type = normalizeObjectType(objectType);
    const typeChar = type === 'directory' ? 'd' : '-';

    function regularChar(bit, char) {
      return (validMode & bit) !== 0 ? char : '-';
    }

    function specialExecChar(execBit, specialBit, lower, upper) {
      const hasExec = (validMode & execBit) !== 0;
      const hasSpecial = (validMode & specialBit) !== 0;
      if (hasSpecial) return hasExec ? lower : upper;
      return hasExec ? 'x' : '-';
    }

    return typeChar +
      regularChar(CLASS_BITS.user.read, 'r') +
      regularChar(CLASS_BITS.user.write, 'w') +
      specialExecChar(CLASS_BITS.user.execute, SUID_BIT, 's', 'S') +
      regularChar(CLASS_BITS.group.read, 'r') +
      regularChar(CLASS_BITS.group.write, 'w') +
      specialExecChar(CLASS_BITS.group.execute, SGID_BIT, 's', 'S') +
      regularChar(CLASS_BITS.other.read, 'r') +
      regularChar(CLASS_BITS.other.write, 'w') +
      specialExecChar(CLASS_BITS.other.execute, STICKY_BIT, 't', 'T');
  }

  // POSIX ls file type indicators mapped to accurate object classifications.
  const LS_TYPE_OBJECT_TYPES = Object.freeze({
    '-': 'file',
    d: 'directory',
    l: 'symlink',
    b: 'block',
    c: 'char',
    p: 'fifo',
    s: 'socket'
  });

  function parseLsString(text) {
    invariant(typeof text === 'string', 'ls string must be text');
    const match = /^([-bcdlps])([r-])([w-])([xsS-])([r-])([w-])([xsS-])([r-])([w-])([xtT-])$/.exec(text);
    invariant(match !== null, 'ls string must be exactly one type character plus nine permission characters');
    let mode = 0;
    if (match[2] === 'r') mode |= CLASS_BITS.user.read;
    if (match[3] === 'w') mode |= CLASS_BITS.user.write;
    if (match[4] === 'x') mode |= CLASS_BITS.user.execute;
    if (match[4] === 's') mode |= CLASS_BITS.user.execute | SUID_BIT;
    if (match[4] === 'S') mode |= SUID_BIT;
    if (match[5] === 'r') mode |= CLASS_BITS.group.read;
    if (match[6] === 'w') mode |= CLASS_BITS.group.write;
    if (match[7] === 'x') mode |= CLASS_BITS.group.execute;
    if (match[7] === 's') mode |= CLASS_BITS.group.execute | SGID_BIT;
    if (match[7] === 'S') mode |= SGID_BIT;
    if (match[8] === 'r') mode |= CLASS_BITS.other.read;
    if (match[9] === 'w') mode |= CLASS_BITS.other.write;
    if (match[10] === 'x') mode |= CLASS_BITS.other.execute;
    if (match[10] === 't') mode |= CLASS_BITS.other.execute | STICKY_BIT;
    if (match[10] === 'T') mode |= STICKY_BIT;
    return {
      typeChar: match[1],
      objectType: LS_TYPE_OBJECT_TYPES[match[1]],
      mode
    };
  }

  function expandWho(whoText) {
    const source = whoText === '' ? 'ugo' : whoText;
    const classes = [];
    if (source.includes('a') || source.includes('u')) classes.push('user');
    if (source.includes('a') || source.includes('g')) classes.push('group');
    if (source.includes('a') || source.includes('o')) classes.push('other');
    return classes;
  }

  function parseSymbolicMode(symbolic) {
    invariant(typeof symbolic === 'string', 'symbolic mode must be a string');
    const text = symbolic.trim();
    invariant(text.length > 0, 'symbolic mode must not be empty');
    invariant(text.length <= 500, 'symbolic mode is too long');
    const rawClauses = text.split(',');
    invariant(rawClauses.every(function nonEmpty(clause) { return clause.length > 0; }), 'symbolic mode contains an empty clause');
    return rawClauses.map(function parseClause(raw) {
      const match = /^([ugoa]*)((?:[-+=][rwxXst]*)+)$/.exec(raw);
      invariant(match !== null, 'invalid symbolic clause ' + raw);
      const actionText = match[2];
      const operations = [];
      const operationPattern = /([-+=])([rwxXst]*)/g;
      let operationMatch;
      let consumed = '';
      while ((operationMatch = operationPattern.exec(actionText)) !== null) {
        operations.push(Object.freeze({ operator: operationMatch[1], permissions: operationMatch[2] }));
        consumed += operationMatch[0];
      }
      invariant(consumed === actionText, 'invalid symbolic operation sequence in ' + raw);
      return Object.freeze({
        raw,
        who: match[1],
        impliedWho: match[1] === '',
        classes: Object.freeze(expandWho(match[1])),
        operations: Object.freeze(operations)
      });
    });
  }

  function whoImplies(whoText, classLetter) {
    return whoText === '' || whoText.includes('a') || whoText.includes(classLetter);
  }

  function stickyApplies(whoText) {
    return whoText === '' || whoText.includes('a') || whoText.includes('o');
  }

  function permissionMaskForOperation(clause, operation, conditionalXActive) {
    let permissionMask = 0;
    let specialMask = 0;
    for (const permission of operation.permissions) {
      if (permission === 'r' || permission === 'w' || permission === 'x' || permission === 'X') {
        if (permission === 'X' && !conditionalXActive) continue;
        const permissionKey = permission === 'r' ? 'read' : permission === 'w' ? 'write' : 'execute';
        for (const className of clause.classes) {
          permissionMask |= CLASS_BITS[className][permissionKey];
        }
        continue;
      }
      if (permission === 's') {
        if (whoImplies(clause.who, 'u')) specialMask |= SUID_BIT;
        if (whoImplies(clause.who, 'g')) specialMask |= SGID_BIT;
        continue;
      }
      if (permission === 't' && stickyApplies(clause.who)) {
        specialMask |= STICKY_BIT;
      }
    }
    return { permissionMask, specialMask };
  }

  // POSIX/GNU chmod parity note (verified against real chmod(1)): when the
  // '=' assignment operator is used with only special bits and no r/w/x
  // permissions (e.g. 'u=s', 'g=s', 'o=t'), real chmod clears ALL permission
  // bits for the named class before setting the special bit. For example,
  // 'chmod 0755 file && chmod u=s file' yields mode 4055 (SUID + r-x, write
  // cleared), 'g=s' yields 2705, and 'o=t' yields 1750. This matches the
  // clearMaskForAssignment behavior below exactly: the assignment clears the
  // full class bit set (rwx + special) and then sets only the bits named in
  // the operation. Do not "fix" this to preserve rwx bits; that would diverge
  // from POSIX. The comma-separated form 'u=rwx,s' is rejected by real chmod
  // as an invalid file mode, so parseSymbolicMode correctly rejects it too.
  function clearMaskForAssignment(clause, operation) {
    let clearMask = 0;
    for (const className of clause.classes) {
      clearMask |= CLASS_BITS[className].all;
    }

    const affectsSuid = whoImplies(clause.who, 'u');
    const affectsSgid = whoImplies(clause.who, 'g');

    if (affectsSuid) clearMask |= SUID_BIT;
    if (affectsSgid) clearMask |= SGID_BIT;

    if (stickyApplies(clause.who)) clearMask |= STICKY_BIT;
    return clearMask;
  }

  function applySymbolicMode(mode, symbolic, options) {
    const originalMode = validateModeInteger(mode);
    const settings = options || {};
    const objectType = normalizeObjectType(settings.objectType || settings.type || 'file');
    const umask = parseUmask(settings.umask === undefined ? 0 : settings.umask);
    const clauses = typeof symbolic === 'string' ? parseSymbolicMode(symbolic) : symbolic;
    invariant(Array.isArray(clauses), 'symbolic clauses must be an array or string');

    const conditionalXActive = objectType === 'directory' || (originalMode & ALL_EXECUTE_BITS) !== 0;
    let current = originalMode;

    for (const clause of clauses) {
      for (const operation of clause.operations) {
        const masks = permissionMaskForOperation(clause, operation, conditionalXActive);
        let mask = masks.permissionMask | masks.specialMask;
        if (clause.impliedWho) {
          const filteredPermissionMask = masks.permissionMask & ~umask;
          mask = filteredPermissionMask | masks.specialMask;
        }

        if (operation.operator === '+') {
          current |= mask;
        } else if (operation.operator === '-') {
          current &= ~mask;
        } else {
          const clearMask = clearMaskForAssignment(clause, operation);
          current &= ~clearMask;
          current |= mask;
        }
        current &= MODE_MAX;
      }
    }

    return current;
  }

  function symbolicClassText(bits) {
    return (bits.read ? 'r' : '') + (bits.write ? 'w' : '') + (bits.execute ? 'x' : '');
  }

  function symbolicAbsoluteMode(mode) {
    const validMode = validateModeInteger(mode);
    const parts = ['a='];
    const bits = classPermissionBits(validMode);
    parts.push('u=' + symbolicClassText(bits.user));
    parts.push('g=' + symbolicClassText(bits.group));
    parts.push('o=' + symbolicClassText(bits.other));
    if (bits.special.suid) parts.push('u+s');
    if (bits.special.sgid) parts.push('g+s');
    if (bits.special.sticky) parts.push('+t');
    return parts.join(',');
  }

  function shellQuote(text) {
    const value = String(text);
    if (/^[A-Za-z0-9_./:@%+=,-]+$/.test(value)) return value;
    return "'" + value.replace(/'/g, "'\\''") + "'";
  }

  // GNU chmod keeps SUID and SGID on a directory unless a numeric mode has five
  // or more digits or a symbolic mode names the bits, so directory commands must
  // clear them explicitly. With a known originalMode, only do so when needed.
  function chmodCommands(mode, target, options) {
    const validMode = validateModeInteger(mode);
    const settings = options || {};
    const objectType = normalizeObjectType(settings.objectType);
    const rawName = target === undefined || target === '' ? 'path' : String(target);
    const targetName = rawName.startsWith('-') ? './' + rawName : rawName;
    const possibleBits = settings.originalMode === undefined
      ? SUID_BIT | SGID_BIT
      : validateModeInteger(settings.originalMode, 'originalMode');
    const bitsToClear = objectType === 'directory' ? possibleBits & (SUID_BIT | SGID_BIT) & ~validMode : 0;
    let symbolic = symbolicAbsoluteMode(validMode);
    if ((bitsToClear & SUID_BIT) !== 0) symbolic += ',u-s';
    if ((bitsToClear & SGID_BIT) !== 0) symbolic += ',g-s';
    return {
      octal: 'chmod ' + (bitsToClear !== 0 ? '0' : '') + formatOctal(validMode) + ' ' + shellQuote(targetName),
      symbolic: 'chmod ' + shellQuote(symbolic) + ' ' + shellQuote(targetName)
    };
  }

  function umaskCreation(umaskInput) {
    const umask = parseUmask(umaskInput);
    const inverseUmask = (~umask) & ALL_PERMISSION_BITS;
    const fileMode = FILE_CREATION_BASE & ~umask;
    const directoryMode = DIRECTORY_CREATION_BASE & ~umask;
    return {
      umask,
      umaskOctal: formatUmask(umask),
      umaskBinary: umask.toString(2).padStart(9, '0'),
      inverseUmask,
      inverseUmaskOctal: inverseUmask.toString(8).padStart(4, '0'),
      inverseUmaskBinary: inverseUmask.toString(2).padStart(9, '0'),
      fileBase: FILE_CREATION_BASE,
      fileBaseOctal: FILE_CREATION_BASE.toString(8).padStart(4, '0'),
      fileBaseBinary: FILE_CREATION_BASE.toString(2).padStart(9, '0'),
      directoryBase: DIRECTORY_CREATION_BASE,
      directoryBaseOctal: DIRECTORY_CREATION_BASE.toString(8).padStart(4, '0'),
      directoryBaseBinary: DIRECTORY_CREATION_BASE.toString(2).padStart(9, '0'),
      fileMode,
      fileModeOctal: fileMode.toString(8).padStart(4, '0'),
      fileModeBinary: fileMode.toString(2).padStart(9, '0'),
      directoryMode,
      directoryModeOctal: directoryMode.toString(8).padStart(4, '0'),
      directoryModeBinary: directoryMode.toString(2).padStart(9, '0'),
      formula: 'created mode = base mode bitwise-AND bitwise-NOT umask',
      subtractionWarning: 'umask is a bitwise gate, not octal subtraction'
    };
  }

  const UMASK_PRESETS = Object.freeze([
    Object.freeze({
      id: 'default-0022',
      label: '0022 default',
      umask: 0o022,
      description: 'Standard multi-user default. Files 0644, directories 0755.'
    }),
    Object.freeze({
      id: 'team-private-0027',
      label: '0027 team-private',
      umask: 0o027,
      description: 'Team collaboration. Files 0640, directories 0750. Group read, no other access.'
    }),
    Object.freeze({
      id: 'strict-private-0077',
      label: '0077 strict-private',
      umask: 0o077,
      description: 'Owner only. Files 0600, directories 0700. No group or other access.'
    }),
    Object.freeze({
      id: 'collaborative-0002',
      label: '0002 collaborative',
      umask: 0o002,
      description: 'Group collaboration. Files 0664, directories 0775. Group write enabled.'
    })
  ]);

  function umaskPresetById(id) {
    return UMASK_PRESETS.find(function match(preset) { return preset.id === id; }) || null;
  }

  function umaskSecurityVerdict(umaskInput) {
    const creation = umaskCreation(umaskInput);
    const fileMode = creation.fileMode;
    const dirMode = creation.directoryMode;
    const otherWrite = (fileMode & CLASS_BITS.other.write) !== 0 || (dirMode & CLASS_BITS.other.write) !== 0;
    const otherRead = (fileMode & CLASS_BITS.other.read) !== 0 || (dirMode & CLASS_BITS.other.read) !== 0;
    const groupWrite = (fileMode & CLASS_BITS.group.write) !== 0 || (dirMode & CLASS_BITS.group.write) !== 0;
    const groupRead = (fileMode & CLASS_BITS.group.read) !== 0 || (dirMode & CLASS_BITS.group.read) !== 0;

    if (otherWrite) {
      return Object.freeze({
        level: 'critical',
        text: 'World-writable: every local user can modify newly created files and directories. Remove other-write bits from the umask.'
      });
    }
    if (groupWrite && otherRead) {
      return Object.freeze({
        level: 'high',
        text: 'Group-writable and world-readable: team members can edit new items and any local user can read them.'
      });
    }
    if (otherRead) {
      return Object.freeze({
        level: 'warning',
        text: 'World-readable: any local user can read newly created files and list newly created directories.'
      });
    }
    if (groupWrite || groupRead) {
      return Object.freeze({
        level: 'good',
        text: 'Team-private: group members have access but other users have none. Suitable for shared project work.'
      });
    }
    return Object.freeze({
      level: 'strict',
      text: 'Owner-only: no group or other access on newly created items. Maximum privacy for personal files.'
    });
  }

  // Share hash format: #mode=NNNN[&umask=NNNN][&type=f|d][&target=ENCODED][&child=0|1]
  // mode is required and always first. All other fields are optional and may
  // appear in any order after mode. The target value is URL-encoded with
  // encodeURIComponent so hostile or spaced filenames round-trip safely.
  const SHARE_HASH_PATTERN = /^#[a-z]+=[^&\s]*(&[a-z]+=[^&\s]*)*$/;
  const SHARE_HASH_KNOWN_KEYS = Object.freeze(['mode', 'umask', 'type', 'target', 'child']);
  const SHARE_HASH_KEY_PATTERN = /^[a-z]+$/;
  const SHARE_HASH_MAX_LENGTH = 2048;

  function encodeShareHash(modeInput, umaskInput, options) {
    const mode = parseOctalMode(modeInput, 'mode');
    const settings = options || {};
    const parts = ['mode=' + formatOctal(mode)];

    if (umaskInput !== undefined && umaskInput !== null) {
      const umask = parseUmask(umaskInput);
      parts.push('umask=' + formatUmask(umask));
    }

    if (settings.objectType !== undefined && settings.objectType !== null) {
      const objectType = normalizeObjectType(settings.objectType);
      parts.push('type=' + (objectType === 'directory' ? 'd' : 'f'));
    }

    if (settings.targetName !== undefined && settings.targetName !== null && settings.targetName !== '') {
      const rawTarget = String(settings.targetName);
      invariant(rawTarget.length <= 240, 'target name is too long');
      invariant(!/[\x00-\x1f\x7f]/.test(rawTarget), 'target name contains control characters');
      const targetName = normalizeTargetName(rawTarget);
      if (targetName !== '') {
        parts.push('target=' + encodeURIComponent(targetName));
      }
    }

    if (settings.childOwnedByActor !== undefined && settings.childOwnedByActor !== null) {
      parts.push('child=' + (settings.childOwnedByActor ? '1' : '0'));
    }

    const hash = '#' + parts.join('&');
    invariant(hash.length <= SHARE_HASH_MAX_LENGTH, 'share hash is too long');
    return hash;
  }

  function decodeShareHash(hash) {
    if (hash === undefined || hash === null) return null;
    invariant(typeof hash === 'string', 'share hash must be a string');
    const text = hash;
    if (text === '' || text === '#') return null;
    invariant(text.length <= SHARE_HASH_MAX_LENGTH, 'share hash is too long');
    invariant(text.startsWith('#'), 'share hash must start with #');
    invariant(!/[\s\x00-\x1f\x7f]/.test(text), 'share hash contains forbidden characters');
    invariant(SHARE_HASH_PATTERN.test(text), 'share hash must use key=value pairs separated by &');

    const body = text.slice(1);
    const pairs = body.split('&');
    invariant(pairs.length > 0 && pairs.every(function nonEmpty(pair) { return pair.length > 0; }), 'share hash contains an empty pair');

    const params = {};
    for (const pair of pairs) {
      const eqIndex = pair.indexOf('=');
      invariant(eqIndex > 0, 'share hash pair must use key=value format');
      const key = pair.slice(0, eqIndex);
      const value = pair.slice(eqIndex + 1);
      invariant(SHARE_HASH_KEY_PATTERN.test(key), 'invalid share hash key ' + key);
      invariant(SHARE_HASH_KNOWN_KEYS.includes(key), 'unknown share hash key ' + key);
      invariant(params[key] === undefined, 'duplicate share hash key ' + key);
      params[key] = value;
    }

    invariant(params.mode !== undefined, 'share hash must include mode');
    invariant(pairs[0].startsWith('mode='), 'share hash mode must be the first field');
    invariant(/^[0-7]{4}$/.test(params.mode), 'mode must be exactly four octal digits');
    const mode = parseOctalMode(params.mode, 'hash mode');

    let umask = null;
    if (params.umask !== undefined) {
      invariant(/^[0-7]{4}$/.test(params.umask), 'umask must be exactly four octal digits');
      umask = parseUmask(params.umask);
    }

    let objectType = null;
    if (params.type !== undefined) {
      invariant(params.type === 'f' || params.type === 'd', 'type must be f or d');
      objectType = params.type === 'd' ? 'directory' : 'file';
    }

    let targetName = null;
    if (params.target !== undefined) {
      invariant(params.target.length <= 1000, 'target value is too long');
      try {
        targetName = decodeURIComponent(params.target);
      } catch (error) {
        throw new TypeError('target is not valid URL encoding');
      }
      invariant(targetName.length <= 240, 'target name is too long');
      invariant(!/[\x00-\x1f\x7f]/.test(targetName), 'target name contains control characters');
    }

    let childOwnedByActor = null;
    if (params.child !== undefined) {
      invariant(params.child === '0' || params.child === '1', 'child must be 0 or 1');
      childOwnedByActor = params.child === '1';
    }

    return { mode, umask, objectType, targetName, childOwnedByActor };
  }

  function actorClass(actor) {
    if (actor === 'owner') return 'user';
    if (actor === 'group_member') return 'group';
    if (actor === 'other') return 'other';
    return null;
  }

  function classAllows(mode, className, permissionKey) {
    return (validateModeInteger(mode) & CLASS_BITS[className][permissionKey]) !== 0;
  }

  function evaluateAccess(modeInput, actorInput, actionInput, options) {
    const mode = validateModeInteger(modeInput);
    const actor = normalizeActor(actorInput);
    const action = normalizeAction(actionInput);
    const settings = options || {};
    const objectType = normalizeObjectType(settings.objectType || settings.type || 'file');
    const className = actorClass(actor);
    const classLabel = className || 'privilege';

    if (action === 'delete_child_entry') {
      if (objectType !== 'directory') {
        return {
          actor,
          action,
          objectType,
          className,
          allowed: false,
          reason: 'delete child entry applies only to directories'
        };
      }
      if (actor === 'root') {
        return {
          actor,
          action,
          objectType,
          className,
          allowed: true,
          reason: 'root bypasses directory permission and sticky deletion checks'
        };
      }
      const canWrite = classAllows(mode, className, 'write');
      const canTraverse = classAllows(mode, className, 'execute');
      if (!canWrite || !canTraverse) {
        return {
          actor,
          action,
          objectType,
          className,
          allowed: false,
          reason: 'deleting a child entry needs write and execute on the parent directory'
        };
      }
      if ((mode & STICKY_BIT) !== 0) {
        if (actor === 'owner') {
          return {
            actor,
            action,
            objectType,
            className,
            allowed: true,
            reason: 'the directory owner may delete entries in a sticky directory'
          };
        }
        if (settings.childOwnedByActor === true) {
          return {
            actor,
            action,
            objectType,
            className,
            allowed: true,
            reason: 'sticky directory allows deletion because the actor owns the child entry'
          };
        }
        return {
          actor,
          action,
          objectType,
          className,
          allowed: false,
          reason: 'sticky directory blocks deletion of another user\'s child entry'
        };
      }
      return {
        actor,
        action,
        objectType,
        className,
        allowed: true,
        reason: 'write and execute on the parent directory permit deletion'
      };
    }

    if (actor === 'root') {
      if (action === 'execute_or_traverse') {
        const allowed = objectType === 'directory' || (mode & ALL_EXECUTE_BITS) !== 0;
        return {
          actor,
          action,
          objectType,
          className,
          allowed,
          reason: allowed
            ? objectType === 'directory' ? 'root can traverse directories' : 'root can execute a file when any execute bit is set'
            : 'root cannot execute a regular file with no execute bit set'
        };
      }
      return {
        actor,
        action,
        objectType,
        className,
        allowed: true,
        reason: 'root bypasses file permission read and write checks'
      };
    }

    const permissionKey = action === 'read' ? 'read' : action === 'write' ? 'write' : 'execute';
    const allowed = classAllows(mode, className, permissionKey);
    const actionName = action === 'execute_or_traverse'
      ? objectType === 'directory' ? 'traverse' : 'execute'
      : action;
    return {
      actor,
      action,
      objectType,
      className,
      allowed,
      reason: allowed
        ? classLabel + ' ' + permissionKey + ' bit permits ' + actionName
        : 'POSIX precedence checks only the ' + classLabel + ' class and its ' + permissionKey + ' bit is clear'
    };
  }

  function accessMatrix(modeInput, options) {
    const mode = validateModeInteger(modeInput);
    const settings = options || {};
    return ACTORS.map(function rowForActor(actor) {
      const actions = {};
      for (const action of ACTIONS) {
        actions[action] = evaluateAccess(mode, actor, action, settings);
      }
      return {
        actor,
        label: ACTOR_LABELS[actor],
        actions
      };
    });
  }

  function normalizeTargetName(targetName) {
    if (targetName === undefined || targetName === null) return '';
    return String(targetName).slice(0, 240);
  }

  function targetBasename(targetName) {
    const normalized = String(targetName || '').replace(/\\/g, '/');
    const pieces = normalized.split('/').filter(Boolean);
    return pieces.length === 0 ? '' : pieces[pieces.length - 1].toLowerCase();
  }

  function sshTargetKind(modeInput, options) {
    const settings = options || {};
    const objectType = normalizeObjectType(settings.objectType || settings.type || 'file');
    const targetName = String(settings.targetName || settings.name || settings.path || '');
    const base = targetBasename(targetName);
    const normalizedPath = targetName.replace(/\\/g, '/').toLowerCase();
    if (objectType === 'directory' && (base === '.ssh' || normalizedPath.endsWith('/.ssh'))) return 'sshDirectory';
    if (objectType === 'file' && SSH_PRIVATE_KEY_PATTERN.test(base)) return 'sshPrivateKey';
    return null;
  }

  function isSharedTempDirectory(options) {
    const settings = options || {};
    if (normalizeObjectType(settings.objectType || settings.type || 'file') !== 'directory') return false;
    const targetName = String(settings.targetName || settings.name || settings.path || '');
    const normalizedPath = targetName.replace(/\\/g, '/').replace(/\/+/g, '/').replace(/\/+$/, '').toLowerCase();
    return SHARED_TEMP_BASENAMES.includes(targetBasename(targetName)) || SHARED_TEMP_PATHS.includes(normalizedPath);
  }

  function addFinding(findings, id, severity, title, detail, remediation) {
    findings.push({
      id,
      severity,
      title,
      detail,
      remediation
    });
  }

  function analyzeSecurity(modeInput, options) {
    const mode = validateModeInteger(modeInput);
    const settings = options || {};
    const objectType = normalizeObjectType(settings.objectType || settings.type || 'file');
    const findings = [];
    const bits = classPermissionBits(mode);
    const lowPermissionBits = mode & ALL_PERMISSION_BITS;
    const stickyProtectsDirectory = objectType === 'directory' && bits.special.sticky;
    const sshKind = sshTargetKind(mode, settings);
    const openTempDirectory = isSharedTempDirectory(settings) && bits.other.write && !bits.special.sticky;

    if (openTempDirectory) {
      addFinding(
        findings,
        'temp-dir-missing-sticky',
        'high',
        'Shared temp directory is missing the sticky bit',
        'Without the sticky bit, any user who can write here can delete or rename files that belong to other users.',
        'Add the sticky bit with chmod +t, which makes 0777 into 1777. Keep other-write so every user can still create temp files.'
      );
    } else if (bits.other.write && !stickyProtectsDirectory) {
      addFinding(
        findings,
        'world-writable',
        'high',
        'World writable without sticky protection',
        objectType === 'directory'
          ? 'The other-write bit lets any local user who can enter this directory create, rename, or delete entries.'
          : 'The other-write bit lets any local user who can reach this file change its contents.',
        sshKind
          ? 'Remove all group and other access.'
          : objectType === 'directory'
            ? 'Remove other-write with chmod o-w, or add the sticky bit if every user truly needs to create files here.'
            : 'Remove other-write with chmod o-w unless every user truly needs write access.'
      );
    }

    if (lowPermissionBits === 0o777 && !stickyProtectsDirectory && !openTempDirectory) {
      addFinding(
        findings,
        'mode-0777',
        'critical',
        '0777 grants every action to everyone',
        'Read, write, and execute are open to owner, group, and other at the same time.',
        sshKind
          ? 'Keep SSH private keys and the .ssh directory owner-only.'
          : objectType === 'directory'
            ? 'Use the least privilege needed, commonly 0755 for directories.'
            : 'Use the least privilege needed, commonly 0755 for executables or 0644 for data files.'
      );
    }

    if (objectType === 'file' && (bits.special.suid || bits.special.sgid) && (bits.group.write || bits.other.write)) {
      addFinding(
        findings,
        'special-bit-writable',
        'critical',
        'SUID or SGID target is group or world writable',
        'A writable privileged binary can be replaced or edited, creating a direct privilege-escalation path.',
        'Remove group and other write bits before keeping SUID or SGID enabled.'
      );
    }

    if (sshKind === 'sshPrivateKey' && (mode & GROUP_OTHER_BITS) !== 0) {
      addFinding(
        findings,
        'ssh-private-key-mode',
        'high',
        'SSH private key is open to group or other',
        'OpenSSH ignores a private key when group or other has any access to it.',
        'Remove all group and other access. Both 0600 and 0400 are safe.'
      );
    }
    if (sshKind === 'sshDirectory' && (mode & GROUP_OTHER_BITS) !== 0) {
      const othersCanWrite = (mode & (CLASS_BITS.group.write | CLASS_BITS.other.write)) !== 0;
      addFinding(
        findings,
        'ssh-directory-mode',
        othersCanWrite ? 'high' : 'warning',
        'SSH directory is open to group or other',
        othersCanWrite
          ? 'Another user could add or swap files such as authorized_keys, and sshd with StrictModes refuses key login when group or other can write here.'
          : 'Other users can list or enter the directory that holds key material and configuration.',
        'Remove all group and other access. 0700 is the usual mode.'
      );
    }

    if (objectType === 'directory') {
      const classes = ['user', 'group', 'other'];
      for (const className of classes) {
        const classBits = bits[className];
        if (classBits.read && !classBits.execute) {
          addFinding(
            findings,
            'directory-r-without-x-' + className,
            'warning',
            className + ' read bit is trapped without execute',
            'Names may be visible, but entries cannot be opened or statted because the matching execute bit is missing.',
            'Add execute for that class when directory access is intended.'
          );
        }
        if (classBits.execute && !classBits.read) {
          addFinding(
            findings,
            'directory-x-without-r-' + className,
            'info',
            className + ' execute bit cannot list names',
            'The class can traverse to known names, but cannot enumerate the directory because read is missing.',
            'Add read when listing is intended, or keep this deliberate blind-traversal shape documented.'
          );
        }
      }
    }

    return findings;
  }

  function hardeningPlan(modeInput, options) {
    const originalMode = validateModeInteger(modeInput);
    const settings = options || {};
    const objectType = normalizeObjectType(settings.objectType || settings.type || 'file');
    const bits = classPermissionBits(originalMode);
    const sshKind = sshTargetKind(originalMode, settings);
    let hardened = originalMode;
    const actions = [];

    function note(id, text) {
      if (!actions.some(function same(action) { return action.id === id; })) {
        actions.push({ id, text });
      }
    }

    // SSH targets only ever lose bits, so a stricter mode such as 0400 is never loosened.
    if (sshKind === 'sshPrivateKey') {
      if ((hardened & GROUP_OTHER_BITS) !== 0) {
        hardened &= 0o600;
        note('ssh-key-owner-only', 'Remove group and other access from the private key.');
      }
    } else if (sshKind === 'sshDirectory') {
      if ((hardened & GROUP_OTHER_BITS) !== 0) {
        hardened &= 0o700;
        note('ssh-dir-owner-only', 'Remove group and other access from the .ssh directory.');
      }
    } else if (isSharedTempDirectory(settings) && (hardened & CLASS_BITS.other.write) !== 0) {
      if ((hardened & STICKY_BIT) === 0) {
        hardened |= STICKY_BIT;
        note('add-sticky-bit', 'Add the sticky bit and keep the directory writable for everyone.');
      }
    } else {
      const stickyProtectsDirectory = objectType === 'directory' && (hardened & STICKY_BIT) !== 0;
      const wasFullyOpen = (hardened & ALL_PERMISSION_BITS) === 0o777;
      const specialWritableInitially = objectType === 'file' && (hardened & (SUID_BIT | SGID_BIT)) !== 0 && (hardened & (CLASS_BITS.group.write | CLASS_BITS.other.write)) !== 0;
      if ((hardened & CLASS_BITS.other.write) !== 0 && !stickyProtectsDirectory) {
        hardened &= ~CLASS_BITS.other.write;
        note('remove-other-write', 'Remove other-write.');
      }
      if (wasFullyOpen && !stickyProtectsDirectory) {
        hardened &= ~CLASS_BITS.group.write;
        note('remove-open-group-write', 'Remove group-write from the fully open target.');
      }
      if (specialWritableInitially) {
        hardened &= ~(CLASS_BITS.group.write | CLASS_BITS.other.write);
        note('remove-special-writes', 'Remove group and other write from the privileged target.');
      }
    }

    if (objectType === 'directory' && settings.repairTraversal !== false) {
      const current = classPermissionBits(hardened);
      for (const className of ['user', 'group', 'other']) {
        if (current[className].read && !current[className].execute) {
          hardened |= CLASS_BITS[className].execute;
          note('repair-directory-traverse-' + className, 'Add ' + className + ' execute so read can be used.');
        }
      }
    }

    const changed = hardened !== originalMode;
    return {
      originalMode,
      originalOctal: formatOctal(originalMode),
      hardenedMode: hardened,
      hardenedOctal: formatOctal(hardened),
      changed,
      actions,
      commands: chmodCommands(hardened, settings.targetName || settings.name || 'path', { objectType, originalMode })
    };
  }

  function compareSeverity(first, second) {
    return SEVERITY_ORDER.indexOf(first) - SEVERITY_ORDER.indexOf(second);
  }

  const LISTING_SIZE = '(?:\\d+,\\s*\\d+|0x[0-9a-f]+|\\d[\\d.,]*[BKMGTPE]?i?)';
  const LISTING_CLOCK = '(?:\\d{1,2}:\\d{2}(?::\\d{2}(?:\\s+\\d{4})?)?|\\d{4})';
  const LISTING_MONTH = '[^\\s\\d]\\S{0,11}';
  const LISTING_DATE = '(?:' + [
    LISTING_MONTH + '\\s+\\d{1,2}\\s+' + LISTING_CLOCK,
    '\\d{1,2}\\.?\\s+' + LISTING_MONTH + '\\s+' + LISTING_CLOCK,
    '\\d{4}-\\d{2}-\\d{2}(?:\\s+\\d{2}:\\d{2}(?::\\d{2}(?:\\.\\d+)?)?(?:\\s+[+-]\\d{4})?)?',
    '\\d{2}-\\d{2}\\s+\\d{2}:\\d{2}'
  ].join('|') + ')';
  const LISTING_ENTRY_PATTERN = new RegExp(
    '^\\s*(?:\\d[\\d.,]*[KMGTPE]?\\s+){0,2}([-bcdlps][-rwxsStT]{9})[@+.]?\\s+\\d+\\s+(?:.+?\\s+)?' +
    LISTING_SIZE + '\\s+' + LISTING_DATE + ' (.+)$'
  );
  const LISTING_TOTAL_PATTERN = /^\S+\s+\d[\d.,]*[KMGTPE]?$/;
  const SKIPPED_TYPE_REASONS = Object.freeze({
    l: 'symbolic link, its own mode is not used for access',
    b: 'block device, not audited',
    c: 'character device, not audited',
    p: 'named pipe, not audited',
    s: 'socket, not audited'
  });

  function parseLsListing(text) {
    invariant(typeof text === 'string', 'ls listing must be text');
    invariant(text.length <= LISTING_MAX_LENGTH, 'ls listing is too long, paste fewer files at once');
    const lines = text.split(/\r?\n/);
    const entries = [];
    const skipped = [];
    const seen = new Set();
    let folder = '';
    let folderReadable = true;

    function skip(index, reason) {
      skipped.push({ line: index + 1, text: lines[index].trim().slice(0, 200), reason });
    }

    const matches = lines.map(function matchLine(line) {
      return line.length <= LISTING_MAX_LINE_LENGTH ? LISTING_ENTRY_PATTERN.exec(line) : null;
    });
    // Skip names that could be ambiguous between literal characters and GNU ls quoting or -F markers
    // so Bulk Audit never generates a chmod command targeting the wrong file.
    lines.forEach(function readLine(line, index) {
      if (line.trim() === '') return;
      const match = matches[index];
      if (match === null) {
        const next = lines[index + 1];
        if (line.endsWith(':') && next !== undefined && LISTING_TOTAL_PATTERN.test(next.trim())) {
          const rawFolder = line.slice(0, -1);
          if (/^(?:['"]|\$')/.test(rawFolder) || /[\u0000-\u001f\u007f]/.test(rawFolder)) {
            folderReadable = false;
            folder = '';
            return;
          }
          folderReadable = true;
          folder = rawFolder;
          return;
        }
        if (LISTING_TOTAL_PATTERN.test(line.trim())) return;
        skip(index, 'not an ls -l line');
        return;
      }

      let parsed;
      try {
        parsed = parseLsString(match[1]);
      } catch (error) {
        skip(index, 'permission field is not valid');
        return;
      }
      if (parsed.typeChar !== '-' && parsed.typeChar !== 'd') {
        skip(index, SKIPPED_TYPE_REASONS[parsed.typeChar]);
        return;
      }

      const listedName = match[2];
      if (/^(?:['"]|\$')/.test(listedName)) {
        skip(index, 'quoted file name is ambiguous, paste plain ls -l output or check it by hand');
        return;
      }
      if (listedName === '' || /[\u0000-\u001f\u007f]/.test(listedName)) {
        skip(index, 'file name uses escapes or control characters, check it by hand');
        return;
      }
      if (!folderReadable) {
        skip(index, 'folder name uses quoting or escapes, check it by hand');
        return;
      }
      const name = parsed.objectType === 'directory' && listedName.length > 1
        ? listedName.replace(/\/$/, '')
        : listedName;
      if (name === '..' || (name === '.' && (folder === '' || folder === '.'))) {
        skip(index, 'full path is not shown, use ls -ld with the full path');
        return;
      }

      let path = name;
      if (name === '.') path = folder;
      else if (folder !== '' && !name.startsWith('/')) path = folder.replace(/\/$/, '') + '/' + name;
      // ls -laR lists a folder in its parent and again as '.' in its own section.
      const key = match[1] + path.replace(/^(?:\.\/)+/, '');
      if (seen.has(key)) return;
      seen.add(key);
      entries.push({
        line: index + 1,
        name,
        path,
        objectType: parsed.objectType,
        mode: parsed.mode,
        octal: formatOctal(parsed.mode),
        ls: match[1]
      });
    });
    return { entries, skipped };
  }

  // Ranked by worst severity, then number of findings, then pasted order.
  // Directory read or execute traps are usability notes, not exposure, so they
  // are left out here and the fix never adds execute bits.
  function auditLsListing(text) {
    const listing = parseLsListing(text);
    const risks = [];
    for (const entry of listing.entries) {
      const findings = analyzeSecurity(entry.mode, { objectType: entry.objectType, targetName: entry.path })
        .filter(function isExposure(finding) { return !/^directory-/.test(finding.id); })
        .sort(function worstFirst(first, second) { return compareSeverity(first.severity, second.severity); });
      if (findings.length === 0) continue;
      const plan = hardeningPlan(entry.mode, {
        objectType: entry.objectType,
        targetName: entry.path,
        repairTraversal: false
      });
      risks.push(Object.assign({}, entry, {
        severity: findings[0].severity,
        findings,
        fixedOctal: plan.hardenedOctal,
        command: plan.commands.octal
      }));
    }
    risks.sort(function rank(first, second) {
      return compareSeverity(first.severity, second.severity) ||
        second.findings.length - first.findings.length ||
        first.line - second.line;
    });
    risks.forEach(function number(risk, index) { risk.rank = index + 1; });
    return {
      checkedCount: listing.entries.length,
      riskyCount: risks.length,
      safeCount: listing.entries.length - risks.length,
      risks,
      skipped: listing.skipped
    };
  }

  // OWASP CSV injection neutralization: prefix a single quote when a cell
  // begins with any character a spreadsheet program could interpret as a
  // formula trigger. Covers equals, plus, minus, at, tab, carriage return,
  // and line feed, with optional leading whitespace before the trigger.
  // Also covers the full-width equivalents U+FF0B (full-width plus), U+FF0D
  // (full-width minus), U+FF1D (full-width equals), and U+FF20 (full-width
  // at) so locale-configured spreadsheet programs cannot be triggered either.
  const CSV_FORMULA_TRIGGER = /^\s*[=+\-@\t\r\n\uff0b\uff0d\uff1d\uff20]/;

  function csvEscape(value) {
    let text = value === undefined || value === null ? '' : String(value);
    if (CSV_FORMULA_TRIGGER.test(text)) {
      text = "'" + text;
    }
    if (/[",\r\n]/.test(text)) {
      return '"' + text.replace(/"/g, '""') + '"';
    }
    return text;
  }

  function csvRows(input) {
    const settings = input || {};
    const mode = parseOctalMode(settings.mode === undefined ? 0o644 : settings.mode, 'mode');
    const objectType = normalizeObjectType(settings.objectType || settings.type || 'file');
    const umask = parseUmask(settings.umask === undefined ? 0 : settings.umask);
    const targetName = normalizeTargetName(settings.targetName || 'path');
    const creation = umaskCreation(umask);
    const findings = analyzeSecurity(mode, { objectType, targetName });
    const rows = [
      ['section', 'key', 'value', 'detail'],
      ['summary', 'tool', 'ChmodMap', 'POSIX permission simulation'],
      ['summary', 'mode_octal', formatOctal(mode), 'canonical four digit octal'],
      ['summary', 'mode_binary', modeToBinary(mode), '12 bits ordered as suid sgid sticky then user group other'],
      ['summary', 'object_type', objectType, targetName],
      ['summary', 'ls_string', modeToLsString(mode, objectType), 'ls long-listing permission field'],
      ['umask', 'umask', creation.umaskOctal, creation.umaskBinary],
      ['umask', 'file_create', creation.fileModeOctal, '0o666 bitwise-AND bitwise-NOT umask'],
      ['umask', 'directory_create', creation.directoryModeOctal, '0o777 bitwise-AND bitwise-NOT umask'],
      ['bits', 'position,key,label,class,set,octal_weight', '', '']
    ];

    for (const bit of bitBreakdown(mode)) {
      rows.push(['bit', String(bit.position), bit.key + '|' + bit.label + '|' + bit.className + '|' + (bit.set ? 'set' : 'clear') + '|' + bit.octalWeight, bit.permission]);
    }

    rows.push(['access', 'actor,action,allowed,reason', '', '']);
    for (const row of accessMatrix(mode, settings)) {
      for (const action of ACTIONS) {
        const result = row.actions[action];
        rows.push(['access', row.actor, action, (result.allowed ? 'allowed' : 'denied') + '|' + result.reason]);
      }
    }

    rows.push(['findings', 'severity,id,title,remediation', '', '']);
    if (findings.length === 0) {
      rows.push(['finding', 'info', 'none', 'No security findings in this ruleset']);
    } else {
      for (const finding of findings) {
        rows.push(['finding', finding.severity, finding.id + '|' + finding.title, finding.remediation]);
      }
    }
    return rows;
  }

  function generateCsvReport(input) {
    return csvRows(input).map(function rowToCsv(row) {
      return row.map(csvEscape).join(',');
    }).join('\n') + '\n';
  }

  function markdownEscape(text) {
    return String(text).replace(/\|/g, '\\|');
  }

  // Inline code span fence that survives hostile target names: newlines are
  // flattened to spaces, HTML metacharacters (<, >, &) are entity-escaped so
  // raw HTML in a name can never inject tags into Markdown renderers that
  // allow raw HTML inside code spans, and the fence widens past any backtick
  // run in the content, so a name can never break out of the span or inject
  // Markdown. Names without backticks, newlines, or HTML metacharacters
  // render byte-identical to raw insertion.
  function markdownInlineCode(text) {
    const flattened = String(text)
      .replace(/[\r\n]+/g, ' ')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;');
    const runs = flattened.match(/`+/g);
    const longest = runs ? runs.reduce(function longestRun(max, run) {
      return Math.max(max, run.length);
    }, 0) : 0;
    const fence = '`'.repeat(longest + 1);
    const padded = longest > 0 && (/^[` ]/.test(flattened) || /[` ]$/.test(flattened))
      ? ' ' + flattened + ' '
      : flattened;
    return fence + padded + fence;
  }

  function generateMarkdownBrief(input) {
    const settings = input || {};
    const mode = parseOctalMode(settings.mode === undefined ? 0o644 : settings.mode, 'mode');
    const objectType = normalizeObjectType(settings.objectType || settings.type || 'file');
    const umask = parseUmask(settings.umask === undefined ? 0 : settings.umask);
    const targetName = normalizeTargetName(settings.targetName || 'path');
    const creation = umaskCreation(umask);
    const commands = chmodCommands(mode, targetName, { objectType });
    const findings = analyzeSecurity(mode, { objectType, targetName });
    const lines = [
      '# ChmodMap permissions brief',
      '',
      '## Mode',
      '',
      '- Target: ' + markdownInlineCode(targetName),
      '- Object type: `' + objectType + '`',
      '- Octal: `' + formatOctal(mode) + '`',
      '- Binary: `' + modeToBinary(mode) + '`',
      '- ls field: `' + modeToLsString(mode, objectType) + '`',
      '- Symbolic reconstruction: `' + symbolicAbsoluteMode(mode) + '`',
      '',
      '## Copy-ready commands',
      '',
      markdownInlineCode(commands.octal),
      '',
      markdownInlineCode(commands.symbolic),
      '',
      '## umask creation math',
      '',
      '- umask: `' + creation.umaskOctal + '`',
      '- New file: `0o666 & ~' + creation.umaskOctal + ' = ' + creation.fileModeOctal + '`',
      '- New directory: `0o777 & ~' + creation.umaskOctal + ' = ' + creation.directoryModeOctal + '`',
      '- Rule: umask uses bitwise AND-NOT, never arithmetic subtraction.',
      '',
      '## Actor access matrix',
      '',
      '| Actor | Read | Write | Execute or traverse | Delete child |',
      '| --- | --- | --- | --- | --- |'
    ];

    for (const row of accessMatrix(mode, settings)) {
      lines.push('| ' + markdownEscape(row.label) + ' | ' + ACTIONS.map(function cell(action) {
        return row.actions[action].allowed ? 'allowed' : 'denied';
      }).join(' | ') + ' |');
    }

    lines.push('', '## Security findings', '');
    if (findings.length === 0) {
      lines.push('No findings in the built-in ruleset.');
    } else {
      for (const finding of findings) {
        lines.push('- **' + finding.severity + '** `' + finding.id + '`: ' + finding.title + ' ' + finding.remediation);
      }
    }
    lines.push('');
    return lines.join('\n');
  }

  const STARTER_PRESETS = Object.freeze([
    Object.freeze({
      id: 'ssh-private-key',
      title: 'SSH Private Key',
      mode: 0o644,
      objectType: 'file',
      umask: 0o022,
      targetName: 'id_ed25519',
      compareMode: 0o600,
      summary: '0644 is rejected because only the owner may have access. 0600 and 0400 both work.'
    }),
    Object.freeze({
      id: 'shared-tmp-sticky',
      title: 'Shared /tmp Sticky Directory',
      mode: 0o1777,
      objectType: 'directory',
      umask: 0o022,
      targetName: '/tmp',
      compareMode: 0o777,
      summary: '1777 lets everyone create entries while restricting deletion to owners and root.'
    }),
    Object.freeze({
      id: 'world-writable-deploy',
      title: 'World-Writable Deployment Disaster',
      mode: 0o777,
      objectType: 'file',
      umask: 0o022,
      targetName: 'deploy.sh',
      compareMode: 0o755,
      summary: '0777 lets every local user rewrite and execute the deployment script.'
    }),
    Object.freeze({
      id: 'suid-writable-trap',
      title: 'SUID Writable Privilege-Escalation Trap',
      mode: 0o4777,
      objectType: 'file',
      umask: 0o022,
      targetName: 'helper-binary',
      compareMode: 0o4755,
      summary: 'SUID plus write permission turns a privileged executable into an editable target.'
    }),
    Object.freeze({
      id: 'owner-precedence-gotcha',
      title: 'POSIX Owner-Precedence Gotcha',
      mode: 0o070,
      objectType: 'file',
      umask: 0o022,
      targetName: 'team-data.txt',
      compareMode: 0o770,
      summary: '0070 allows the group while denying the owner because class precedence is exact.'
    }),
    Object.freeze({
      id: 'team-umask-0027',
      title: 'Team Project umask 0027',
      mode: 0o640,
      objectType: 'file',
      umask: 0o027,
      targetName: 'team-notes.txt',
      compareMode: 0o750,
      summary: 'Files are created 0640 and directories 0750 when the creation mask is 0027.'
    })
  ]);

  function presetById(id) {
    return STARTER_PRESETS.find(function match(preset) { return preset.id === id; }) || null;
  }

  function validateWorkspace(candidate) {
    invariant(candidate && typeof candidate === 'object' && !Array.isArray(candidate), 'workspace must be an object');
    const keys = Object.keys(candidate);
    invariant(keys.length === WORKSPACE_KEYS.length, 'workspace key count does not match version 1 schema');
    for (const key of keys) {
      invariant(WORKSPACE_KEYS.includes(key), 'workspace contains unknown key ' + key);
    }
    invariant(candidate.version === WORKSPACE_VERSION, 'workspace version must be 1');
    const mode = parseOctalMode(candidate.mode, 'workspace mode');
    const objectType = normalizeObjectType(candidate.objectType);
    const umask = parseUmask(candidate.umask);
    invariant(typeof candidate.symbolic === 'string' && candidate.symbolic.length <= 500, 'workspace symbolic must be a string under 500 characters');
    if (candidate.symbolic.trim() !== '') parseSymbolicMode(candidate.symbolic);
    invariant(typeof candidate.targetName === 'string' && candidate.targetName.length <= 240, 'workspace targetName must be a string under 240 characters');
    invariant(typeof candidate.childOwnedByActor === 'boolean', 'workspace childOwnedByActor must be boolean');
    invariant(candidate.theme === 'light' || candidate.theme === 'dark', 'workspace theme must be light or dark');
    invariant(candidate.presetId === null || presetById(candidate.presetId) !== null, 'workspace presetId is not a starter preset');
    return {
      version: WORKSPACE_VERSION,
      mode: formatOctal(mode),
      objectType,
      umask: formatUmask(umask),
      symbolic: candidate.symbolic,
      targetName: candidate.targetName,
      childOwnedByActor: candidate.childOwnedByActor,
      theme: candidate.theme,
      presetId: candidate.presetId
    };
  }

  function exportWorkspace(input) {
    const settings = input || {};
    const candidate = {
      version: WORKSPACE_VERSION,
      mode: formatOctal(parseOctalMode(settings.mode === undefined ? 0o644 : settings.mode, 'mode')),
      objectType: normalizeObjectType(settings.objectType || settings.type || 'file'),
      umask: formatUmask(settings.umask === undefined ? 0o022 : settings.umask),
      symbolic: typeof settings.symbolic === 'string' ? settings.symbolic : '',
      targetName: normalizeTargetName(settings.targetName || 'path'),
      childOwnedByActor: settings.childOwnedByActor === true,
      theme: settings.theme === 'dark' ? 'dark' : 'light',
      presetId: settings.presetId === undefined ? null : settings.presetId
    };
    return validateWorkspace(candidate);
  }

  function serializeWorkspace(input) {
    return JSON.stringify(exportWorkspace(input), null, 2) + '\n';
  }

  function restoreWorkspace(payload) {
    let parsed = payload;
    if (typeof payload === 'string') {
      try {
        parsed = JSON.parse(payload);
      } catch (error) {
        throw new TypeError('workspace JSON is not parseable');
      }
    }
    return validateWorkspace(parsed);
  }

  function simulate(input) {
    const settings = input || {};
    const mode = parseOctalMode(settings.mode === undefined ? 0o644 : settings.mode, 'mode');
    const objectType = normalizeObjectType(settings.objectType || settings.type || 'file');
    const umask = parseUmask(settings.umask === undefined ? 0o022 : settings.umask);
    const targetName = normalizeTargetName(settings.targetName || 'path');
    const options = {
      objectType,
      targetName,
      childOwnedByActor: settings.childOwnedByActor === true
    };
    const findings = analyzeSecurity(mode, options);
    return {
      mode,
      octal: formatOctal(mode),
      binary: modeToBinary(mode),
      objectType,
      targetName,
      ls: modeToLsString(mode, objectType),
      symbolic: symbolicAbsoluteMode(mode),
      bits: bitBreakdown(mode),
      classes: classPermissionBits(mode),
      umask: umaskCreation(umask),
      access: accessMatrix(mode, options),
      findings,
      hardening: hardeningPlan(mode, options),
      commands: chmodCommands(mode, targetName, { objectType })
    };
  }

  // Parses a chmod command string into either an octal mode or symbolic clauses.
  // Accepts: "0755", "u+s,g+w,o-rwx", "chmod 0755 file", "chmod u+x file".
  // Returns { kind: 'octal'|'symbolic', mode?, symbolic?, target? } or throws.
  function parseChmodCommand(input) {
    invariant(typeof input === 'string', 'chmod command must be a string');
    invariant(input.length <= 500, 'chmod command is too long');

    // Reject shell metacharacters, control characters, and Unicode format/separator
    // characters on the RAW input before any trimming occurs.
    invariant(!/[;&|`$<>\\\n\r\x00-\x1f\x7f\u2028\u2029\ufeff\uffff]/.test(input), 'chmod command contains forbidden characters');

    const text = input.trim();
    invariant(text.length > 0, 'chmod command must not be empty');

    // Strip optional "chmod" prefix and trailing target
    let body = text;
    const chmodPrefix = /^chmod\s+/.exec(body);
    if (chmodPrefix) {
      body = body.slice(chmodPrefix[0].length);
    }

    // Split off target: everything after the first space that is not part of the mode
    const firstSpace = body.indexOf(' ');
    let modePart = body;
    let target = '';
    if (firstSpace !== -1) {
      modePart = body.slice(0, firstSpace);
      target = body.slice(firstSpace + 1).trim();
      // Target must not contain additional spaces (would indicate injected commands)
      invariant(!/\s/.test(target), 'chmod target contains unexpected whitespace');
    }

    // Try octal first
    if (/^[0-7]{1,4}$/.test(modePart)) {
      return {
        kind: 'octal',
        mode: parseInt(modePart, 8),
        octal: modePart.padStart(4, '0'),
        target
      };
    }

    // Otherwise treat as symbolic
    const clauses = parseSymbolicMode(modePart);
    return {
      kind: 'symbolic',
      symbolic: modePart,
      clauses,
      target
    };
  }

  // Computes clause-by-clause diff showing exactly which bits change at each step.
  function computeClauseDiff(beforeModeInput, chmodInput, options) {
    const beforeMode = validateModeInteger(beforeModeInput);
    const settings = options || {};
    const objectType = normalizeObjectType(settings.objectType || settings.type || 'file');
    const umask = parseUmask(settings.umask === undefined ? 0 : settings.umask);

    const parsed = typeof chmodInput === 'string' ? parseChmodCommand(chmodInput) : chmodInput;
    let current = beforeMode;
    const steps = [];

    if (parsed.kind === 'octal') {
      const afterMode = parsed.mode;
      steps.push(Object.freeze({
        clause: parsed.octal,
        beforeMode: current,
        afterMode,
        beforeOctal: formatOctal(current),
        afterOctal: formatOctal(afterMode),
        addedBits: afterMode & ~current,
        removedBits: current & ~afterMode,
        changed: afterMode !== current
      }));
      current = afterMode;
    } else {
      const clauses = parsed.clauses;
      const conditionalXActive = objectType === 'directory' || (beforeMode & ALL_EXECUTE_BITS) !== 0;

      for (const clause of clauses) {
        for (const operation of clause.operations) {
          const stepBefore = current;
          const masks = permissionMaskForOperation(clause, operation, conditionalXActive);
          let mask = masks.permissionMask | masks.specialMask;
          if (clause.impliedWho) {
            const filteredPermissionMask = masks.permissionMask & ~umask;
            mask = filteredPermissionMask | masks.specialMask;
          }

          if (operation.operator === '+') {
            current |= mask;
          } else if (operation.operator === '-') {
            current &= ~mask;
          } else {
            const clearMask = clearMaskForAssignment(clause, operation);
            current &= ~clearMask;
            current |= mask;
          }
          current &= MODE_MAX;

          const opText = clause.who + operation.operator + operation.permissions;
          steps.push(Object.freeze({
            clause: opText,
            beforeMode: stepBefore,
            afterMode: current,
            beforeOctal: formatOctal(stepBefore),
            afterOctal: formatOctal(current),
            addedBits: current & ~stepBefore,
            removedBits: stepBefore & ~current,
            changed: current !== stepBefore
          }));
        }
      }
    }

    const afterMode = current;
    return Object.freeze({
      beforeMode,
      afterMode,
      beforeOctal: formatOctal(beforeMode),
      afterOctal: formatOctal(afterMode),
      beforeLs: modeToLsString(beforeMode, objectType),
      afterLs: modeToLsString(afterMode, objectType),
      beforeBinary: modeToBinary(beforeMode),
      afterBinary: modeToBinary(afterMode),
      addedBits: afterMode & ~beforeMode,
      removedBits: beforeMode & ~afterMode,
      changed: afterMode !== beforeMode,
      steps: Object.freeze(steps),
      kind: parsed.kind
    });
  }

  // Computes per-principal access delta between two modes.
  function computeAccessDelta(beforeModeInput, afterModeInput, options) {
    const beforeMode = validateModeInteger(beforeModeInput);
    const afterMode = validateModeInteger(afterModeInput);
    const settings = options || {};
    const objectType = normalizeObjectType(settings.objectType || settings.type || 'file');
    const childOwnedByActor = settings.childOwnedByActor === true;

    const accessOptions = { objectType, childOwnedByActor };
    const deltas = [];

    for (const actor of ACTORS) {
      for (const action of ACTIONS) {
        const before = evaluateAccess(beforeMode, actor, action, accessOptions);
        const after = evaluateAccess(afterMode, actor, action, accessOptions);
        if (before.allowed !== after.allowed) {
          deltas.push(Object.freeze({
            actor,
            actorLabel: ACTOR_LABELS[actor],
            action,
            actionLabel: ACTION_LABELS[action],
            before: before.allowed,
            after: after.allowed,
            gained: !before.allowed && after.allowed,
            lost: before.allowed && !after.allowed
          }));
        }
      }
    }

    return Object.freeze({
      beforeMode,
      afterMode,
      deltas: Object.freeze(deltas),
      hasChanges: deltas.length > 0
    });
  }

  // Detects security risks newly introduced by a mode change.
  function computeSecurityImpact(beforeModeInput, afterModeInput, options) {
    const beforeMode = validateModeInteger(beforeModeInput);
    const afterMode = validateModeInteger(afterModeInput);
    const settings = options || {};
    const objectType = normalizeObjectType(settings.objectType || settings.type || 'file');
    const targetName = normalizeTargetName(settings.targetName || 'path');

    const analyzeOptions = { objectType, targetName };
    const beforeFindings = analyzeSecurity(beforeMode, analyzeOptions);
    const afterFindings = analyzeSecurity(afterMode, analyzeOptions);

    const beforeIds = new Set(beforeFindings.map(function toId(f) { return f.id; }));
    const afterIds = new Set(afterFindings.map(function toId(f) { return f.id; }));

    const introduced = afterFindings.filter(function isNew(f) { return !beforeIds.has(f.id); });
    const resolved = beforeFindings.filter(function isGone(f) { return !afterIds.has(f.id); });

    // Specific escalation checks
    const escalations = [];
    const beforeBits = classPermissionBits(beforeMode);
    const afterBits = classPermissionBits(afterMode);

    // World-writable newly introduced
    if (!beforeBits.other.write && afterBits.other.write) {
      if (objectType === 'directory' && !afterBits.special.sticky) {
        escalations.push(Object.freeze({
          id: 'escalation-world-writable-dir',
          severity: 'critical',
          title: 'Directory became world-writable without sticky bit',
          detail: 'Any local user can now create, rename, or delete entries in this directory.'
        }));
      } else if (objectType === 'file') {
        escalations.push(Object.freeze({
          id: 'escalation-world-writable-file',
          severity: 'critical',
          title: 'File became world-writable',
          detail: 'Any local user can now modify this file.'
        }));
      }
    }

    // Writable SUID/SGID binary newly introduced
    if (objectType === 'file') {
      const hadWritableSpecial = (beforeBits.special.suid || beforeBits.special.sgid) && (beforeBits.group.write || beforeBits.other.write);
      const hasWritableSpecial = (afterBits.special.suid || afterBits.special.sgid) && (afterBits.group.write || afterBits.other.write);
      if (!hadWritableSpecial && hasWritableSpecial) {
        escalations.push(Object.freeze({
          id: 'escalation-writable-suid',
          severity: 'critical',
          title: 'SUID/SGID binary became writable',
          detail: 'A writable privileged binary is a direct privilege-escalation path.'
        }));
      }
    }

    // Sticky bit dropped on shared temp directory
    if (objectType === 'directory' && isSharedTempDirectory(settings)) {
      if (beforeBits.special.sticky && !afterBits.special.sticky && afterBits.other.write) {
        escalations.push(Object.freeze({
          id: 'escalation-sticky-dropped',
          severity: 'high',
          title: 'Sticky bit removed from shared temp directory',
          detail: 'Users can now delete or rename files owned by other users in this directory.'
        }));
      }
    }

    // SUID/SGID newly set
    if (objectType === 'file') {
      if (!beforeBits.special.suid && afterBits.special.suid) {
        escalations.push(Object.freeze({
          id: 'escalation-suid-added',
          severity: 'high',
          title: 'SUID bit added to file',
          detail: 'The file now executes with owner privileges. Verify this is intentional.'
        }));
      }
      if (!beforeBits.special.sgid && afterBits.special.sgid) {
        escalations.push(Object.freeze({
          id: 'escalation-sgid-added',
          severity: 'high',
          title: 'SGID bit added to file',
          detail: 'The file now executes with group privileges. Verify this is intentional.'
        }));
      }
    }

    return Object.freeze({
      beforeMode,
      afterMode,
      introduced: Object.freeze(introduced),
      resolved: Object.freeze(resolved),
      escalations: Object.freeze(escalations),
      hasEscalations: escalations.length > 0 || introduced.length > 0,
      isSafer: resolved.length > 0 && introduced.length === 0 && escalations.length === 0
    });
  }

  const PATH_ACTORS = Object.freeze(['owner', 'group', 'other']);
  const PATH_ACTOR_LABELS = Object.freeze({
    owner: 'owner',
    group: 'group',
    other: 'other'
  });

  function normalizePathActor(actor) {
    invariant(PATH_ACTORS.includes(actor), 'path actor must be owner, group, or other');
    return actor;
  }

  function pathActorClassName(actor) {
    const normalized = normalizePathActor(actor);
    if (normalized === 'owner') return 'user';
    if (normalized === 'group') return 'group';
    return 'other';
  }

  function normalizePathSegment(segment, index, isLeaf) {
    invariant(segment && typeof segment === 'object' && !Array.isArray(segment), 'path segment ' + index + ' must be an object');
    invariant(typeof segment.name === 'string' && segment.name.length > 0, 'path segment ' + index + ' needs a non-empty name');
    const mode = validateModeInteger(segment.mode, 'path segment ' + index + ' mode');
    const objectType = normalizeObjectType(segment.objectType || (isLeaf ? 'file' : 'directory'));
    return Object.freeze({ name: segment.name.slice(0, 240), mode, objectType });
  }

  function normalizePathSegments(segmentsInput) {
    invariant(Array.isArray(segmentsInput), 'path segments must be an array');
    invariant(segmentsInput.length >= 2, 'path needs at least one directory and one leaf file');
    invariant(segmentsInput.length <= 16, 'path supports at most 16 segments');
    return Object.freeze(segmentsInput.map(function normalizeSegment(segment, index) {
      const isLeaf = index === segmentsInput.length - 1;
      return normalizePathSegment(segment, index, isLeaf);
    }));
  }

  // Evaluates multi-hop POSIX path traversal for one actor across owner, group, or other.
  // Checks every ancestor directory +x traverse bit, the parent directory +w with sticky-bit
  // 01000 unlink/rename protection, and the leaf file r/w/x plus setuid/setgid bits.
  function evaluatePathTraversal(segmentsInput, actorInput) {
    const segments = normalizePathSegments(segmentsInput);
    const actor = normalizePathActor(actorInput);
    const className = pathActorClassName(actor);
    const classLabel = PATH_ACTOR_LABELS[actor];
    const leafIndex = segments.length - 1;
    const parentIndex = leafIndex - 1;

    const hops = [];
    let blocked = false;
    let blockedHopIndex = -1;
    let blockedReason = '';

    for (let index = 0; index < leafIndex; index += 1) {
      const segment = segments[index];
      const mode = segment.mode;
      const canTraverse = (mode & CLASS_BITS[className].execute) !== 0;
      const canRead = (mode & CLASS_BITS[className].read) !== 0;
      const canWrite = (mode & CLASS_BITS[className].write) !== 0;
      const sticky = (mode & STICKY_BIT) !== 0;
      if (!canTraverse && !blocked) {
        blocked = true;
        blockedHopIndex = index;
        blockedReason = classLabel + ' lacks +x traverse on ancestor "' + segment.name + '" (' + formatOctal(mode) + '), so the leaf is unreachable regardless of its own mode';
      }
      hops.push(Object.freeze({
        index,
        name: segment.name,
        mode,
        octal: formatOctal(mode),
        ls: modeToLsString(mode, 'directory'),
        objectType: 'directory',
        traverse: canTraverse,
        read: canRead,
        write: canWrite,
        sticky,
        status: canTraverse ? 'pass' : 'blocked',
        reason: canTraverse
          ? classLabel + ' +x traverse bit is set on ' + formatOctal(mode) + ', hop allowed'
          : classLabel + ' +x traverse bit is missing on ' + formatOctal(mode) + ', all deeper access is blocked here'
      }));
    }

    const leaf = segments[leafIndex];
    const leafMode = leaf.mode;
    const leafRead = (leafMode & CLASS_BITS[className].read) !== 0;
    const leafWrite = (leafMode & CLASS_BITS[className].write) !== 0;
    const leafExecute = (leafMode & CLASS_BITS[className].execute) !== 0;
    const leafSuid = (leafMode & SUID_BIT) !== 0;
    const leafSgid = (leafMode & SGID_BIT) !== 0;
    const leafReachable = !blocked;

    const parent = segments[parentIndex];
    const parentMode = parent.mode;
    const parentWritable = (parentMode & CLASS_BITS[className].write) !== 0;
    const parentTraverse = (parentMode & CLASS_BITS[className].execute) !== 0;
    const parentSticky = (parentMode & STICKY_BIT) !== 0;

    let canUnlink = false;
    let hijackReason = '';
    if (blocked) {
      hijackReason = 'cannot reach the parent directory because an ancestor blocks traversal';
    } else if (!parentWritable || !parentTraverse) {
      hijackReason = 'parent "' + parent.name + '" (' + formatOctal(parentMode) + ') lacks ' + classLabel + ' +w or +x needed to unlink or rename entries';
    } else if (parentSticky && actor !== 'owner') {
      hijackReason = 'sticky bit on parent "' + parent.name + '" (' + formatOctal(parentMode) + ') blocks ' + classLabel + ' from unlinking files owned by others';
    } else {
      canUnlink = true;
      hijackReason = parentSticky
        ? classLabel + ' owns the directory, so the sticky parent "' + parent.name + '" (' + formatOctal(parentMode) + ') still allows unlink of any entry inside it'
        : 'parent "' + parent.name + '" (' + formatOctal(parentMode) + ') is writable by ' + classLabel + ' without the sticky bit, so the leaf can be unlinked and replaced even at leaf mode ' + formatOctal(leafMode);
    }

    const escalationFlags = [];
    if (leafSuid && ((leafMode & CLASS_BITS.group.write) !== 0 || (leafMode & CLASS_BITS.other.write) !== 0)) {
      escalationFlags.push('setuid-writable');
    }
    if (leafSgid && ((leafMode & CLASS_BITS.group.write) !== 0 || (leafMode & CLASS_BITS.other.write) !== 0)) {
      escalationFlags.push('setgid-writable');
    }
    if (leafWrite && actor !== 'owner') {
      escalationFlags.push('leaf-writable-by-' + actor);
    }

    const exposed = leafReachable && actor !== 'owner' && (leafRead || leafWrite);
    const exposureFlags = [];
    if (exposed && leafRead) exposureFlags.push('leaf-readable-by-' + actor);
    if (exposed && leafWrite) exposureFlags.push('leaf-writable-by-' + actor);

    let overall = 'pass';
    if (blocked) {
      overall = 'blocked';
    } else if (canUnlink && actor !== 'owner') {
      overall = 'hijack-risk';
    } else if (escalationFlags.length > 0) {
      overall = 'hijack-risk';
    } else if (exposed) {
      overall = 'exposed';
    }

    const leafStatus = blocked ? 'blocked' : (canUnlink && actor !== 'owner') ? 'hijack-risk' : exposed ? 'exposed' : 'pass';

    return Object.freeze({
      actor,
      actorLabel: classLabel,
      className,
      segments: Object.freeze(segments.map(function freezeSegment(segment, index) {
        return Object.freeze({
          index,
          name: segment.name,
          mode: segment.mode,
          octal: formatOctal(segment.mode),
          ls: modeToLsString(segment.mode, segment.objectType),
          objectType: segment.objectType
        });
      })),
      hops: Object.freeze(hops),
      leaf: Object.freeze({
        index: leafIndex,
        name: leaf.name,
        mode: leafMode,
        octal: formatOctal(leafMode),
        ls: modeToLsString(leafMode, leaf.objectType),
        objectType: leaf.objectType,
        reachable: leafReachable,
        read: leafReachable && leafRead,
        write: leafReachable && leafWrite,
        execute: leafReachable && leafExecute,
        suid: leafSuid,
        sgid: leafSgid,
        status: leafStatus,
        reason: blocked
          ? blockedReason
          : leafRead || leafWrite || leafExecute
            ? classLabel + ' can ' + [
              leafRead ? 'read' : '',
              leafWrite ? 'write' : '',
              leafExecute ? 'execute' : ''
            ].filter(Boolean).join(', ') + ' the leaf at ' + formatOctal(leafMode)
            : classLabel + ' has no r/w/x bits on the leaf at ' + formatOctal(leafMode)
      }),
      hijack: Object.freeze({
        parentIndex,
        parentName: parent.name,
        parentMode,
        parentOctal: formatOctal(parentMode),
        parentLs: modeToLsString(parentMode, 'directory'),
        parentWritable,
        parentTraverse,
        parentSticky,
        canUnlink,
        status: canUnlink && actor !== 'owner' ? 'hijack-risk' : 'pass',
        reason: hijackReason
      }),
      escalationFlags: Object.freeze(escalationFlags),
      exposed,
      exposureFlags: Object.freeze(exposureFlags),
      blocked,
      blockedHopIndex,
      blockedReason,
      overall,
      summary: blocked
        ? 'BLOCKED: ' + blockedReason
        : canUnlink && actor !== 'owner'
          ? 'HIJACK RISK: ' + hijackReason
          : escalationFlags.length > 0
            ? 'HIJACK RISK: ' + classLabel + ' has escalation flags: ' + escalationFlags.join(', ')
            : exposed
              ? 'EXPOSED: ' + classLabel + ' can ' + (leafRead ? 'read' : '') + (leafRead && leafWrite ? ' and ' : '') + (leafWrite ? 'write' : '') + ' the leaf at ' + formatOctal(leafMode)
              : 'PASS: ' + classLabel + ' traverse chain is intact and the leaf is not exposed to this actor'
    });
  }

  const PATH_TRAVERSAL_PRESETS = Object.freeze([
    Object.freeze({
      id: 'ssh-key-leaky',
      title: 'SSH Private Key in a Leaky .ssh',
      path: '~/.ssh/id_ed25519',
      myth: 'chmod 0600 on the key is enough to keep it safe.',
      lesson: 'A 0755 .ssh directory lets other list and traverse into it, and a 0644 key is world-readable. Both the directory and the key need hardening.',
      segments: Object.freeze([
        Object.freeze({ name: '~', mode: 0o755, objectType: 'directory' }),
        Object.freeze({ name: '.ssh', mode: 0o755, objectType: 'directory' }),
        Object.freeze({ name: 'id_ed25519', mode: 0o644, objectType: 'file' })
      ]),
      hardenedSegments: Object.freeze([
        Object.freeze({ name: '~', mode: 0o755, objectType: 'directory' }),
        Object.freeze({ name: '.ssh', mode: 0o700, objectType: 'directory' }),
        Object.freeze({ name: 'id_ed25519', mode: 0o600, objectType: 'file' })
      ])
    }),
    Object.freeze({
      id: 'tmp-shared-hijack',
      title: 'Non-Sticky Shared Directory Hijack',
      path: '/tmp/shared/job.conf',
      myth: 'chmod 0600 on job.conf makes it safe inside a shared folder.',
      lesson: 'A non-sticky 0777 parent lets other unlink and replace a 0600 file. The sticky bit on the parent is what prevents the hijack.',
      segments: Object.freeze([
        Object.freeze({ name: '/', mode: 0o755, objectType: 'directory' }),
        Object.freeze({ name: 'tmp', mode: 0o1777, objectType: 'directory' }),
        Object.freeze({ name: 'shared', mode: 0o777, objectType: 'directory' }),
        Object.freeze({ name: 'job.conf', mode: 0o600, objectType: 'file' })
      ]),
      hardenedSegments: Object.freeze([
        Object.freeze({ name: '/', mode: 0o755, objectType: 'directory' }),
        Object.freeze({ name: 'tmp', mode: 0o1777, objectType: 'directory' }),
        Object.freeze({ name: 'shared', mode: 0o1777, objectType: 'directory' }),
        Object.freeze({ name: 'job.conf', mode: 0o600, objectType: 'file' })
      ])
    }),
    Object.freeze({
      id: 'www-env-secrets',
      title: 'World-Readable .env Secrets',
      path: '/var/www/app/.env',
      myth: '0644 on .env is fine because the app needs to read it.',
      lesson: '0644 makes .env world-readable. Tighten the directory to 0750 and the file to 0640 so only the owner and group can reach secrets.',
      segments: Object.freeze([
        Object.freeze({ name: '/', mode: 0o755, objectType: 'directory' }),
        Object.freeze({ name: 'var', mode: 0o755, objectType: 'directory' }),
        Object.freeze({ name: 'www', mode: 0o755, objectType: 'directory' }),
        Object.freeze({ name: 'app', mode: 0o755, objectType: 'directory' }),
        Object.freeze({ name: '.env', mode: 0o644, objectType: 'file' })
      ]),
      hardenedSegments: Object.freeze([
        Object.freeze({ name: '/', mode: 0o755, objectType: 'directory' }),
        Object.freeze({ name: 'var', mode: 0o755, objectType: 'directory' }),
        Object.freeze({ name: 'www', mode: 0o755, objectType: 'directory' }),
        Object.freeze({ name: 'app', mode: 0o750, objectType: 'directory' }),
        Object.freeze({ name: '.env', mode: 0o640, objectType: 'file' })
      ])
    }),
    Object.freeze({
      id: 'cron-backup-escalation',
      title: 'Writable Cron Target Escalation',
      path: '/etc/cron.d/backup-job',
      myth: 'A group-writable cron file is harmless because cron runs as root anyway.',
      lesson: 'A group or world-writable file in /etc/cron.d is a direct root privilege escalation. Anyone who can write it controls what root executes.',
      segments: Object.freeze([
        Object.freeze({ name: '/', mode: 0o755, objectType: 'directory' }),
        Object.freeze({ name: 'etc', mode: 0o755, objectType: 'directory' }),
        Object.freeze({ name: 'cron.d', mode: 0o775, objectType: 'directory' }),
        Object.freeze({ name: 'backup-job', mode: 0o664, objectType: 'file' })
      ]),
      hardenedSegments: Object.freeze([
        Object.freeze({ name: '/', mode: 0o755, objectType: 'directory' }),
        Object.freeze({ name: 'etc', mode: 0o755, objectType: 'directory' }),
        Object.freeze({ name: 'cron.d', mode: 0o755, objectType: 'directory' }),
        Object.freeze({ name: 'backup-job', mode: 0o644, objectType: 'file' })
      ])
    }),
    Object.freeze({
      id: 'uploads-traverse-blocked',
      title: 'Traverse-Blocked 0644 Myth Buster',
      path: '/srv/uploads/runner.sh',
      myth: '0644 on runner.sh means any user can read it.',
      lesson: 'The 0700 uploads directory blocks other from traversing, so the 0644 leaf is unreachable. Ancestor +x bits gate everything below them.',
      segments: Object.freeze([
        Object.freeze({ name: '/', mode: 0o755, objectType: 'directory' }),
        Object.freeze({ name: 'srv', mode: 0o755, objectType: 'directory' }),
        Object.freeze({ name: 'uploads', mode: 0o700, objectType: 'directory' }),
        Object.freeze({ name: 'runner.sh', mode: 0o644, objectType: 'file' })
      ]),
      hardenedSegments: Object.freeze([
        Object.freeze({ name: '/', mode: 0o755, objectType: 'directory' }),
        Object.freeze({ name: 'srv', mode: 0o755, objectType: 'directory' }),
        Object.freeze({ name: 'uploads', mode: 0o700, objectType: 'directory' }),
        Object.freeze({ name: 'runner.sh', mode: 0o644, objectType: 'file' })
      ])
    })
  ]);

  function pathTraversalPresetById(id) {
    return PATH_TRAVERSAL_PRESETS.find(function match(preset) { return preset.id === id; }) || null;
  }

  function hardenedPathSegments(presetId) {
    const preset = pathTraversalPresetById(presetId);
    invariant(preset !== null, 'unknown path traversal preset ' + String(presetId));
    return preset.hardenedSegments;
  }

  // Builds copy-ready chmod commands that transform the current segments into the hardened set.
  function pathHardeningCommands(segmentsInput, hardenedInput) {
    const segments = normalizePathSegments(segmentsInput);
    const hardened = normalizePathSegments(hardenedInput);
    invariant(segments.length === hardened.length, 'hardened path must have the same segment count');
    const commands = [];
    for (let index = 0; index < segments.length; index += 1) {
      if (segments[index].mode !== hardened[index].mode) {
        const names = segments.slice(0, index + 1).map(function toName(segment) { return segment.name; });
        const target = names[0] === '/' ? '/' + names.slice(1).join('/') : names.join('/');
        const cmds = chmodCommands(hardened[index].mode, target, {
          objectType: hardened[index].objectType,
          originalMode: segments[index].mode
        });
        commands.push(Object.freeze({
          index,
          name: segments[index].name,
          fromOctal: formatOctal(segments[index].mode),
          toOctal: formatOctal(hardened[index].mode),
          octal: cmds.octal,
          symbolic: cmds.symbolic
        }));
      }
    }
    return Object.freeze(commands);
  }

  return Object.freeze({
    MODE_MAX,
    UMASK_MAX,
    SUID_BIT,
    SGID_BIT,
    STICKY_BIT,
    FILE_CREATION_BASE,
    DIRECTORY_CREATION_BASE,
    ACTORS,
    ACTIONS,
    ACTOR_LABELS,
    ACTION_LABELS,
    BIT_DEFINITIONS,
    STARTER_PRESETS,
    parseOctalMode,
    parseUmask,
    formatOctal,
    formatUmask,
    modeToBinary,
    formatBinaryGroups,
    binaryToMode,
    bitBreakdown,
    classPermissionBits,
    normalizeObjectType,
    modeToLsString,
    parseLsString,
    parseSymbolicMode,
    applySymbolicMode,
    symbolicAbsoluteMode,
    chmodCommands,
    umaskCreation,
    UMASK_PRESETS,
    umaskPresetById,
    umaskSecurityVerdict,
    SHARE_HASH_PATTERN,
    encodeShareHash,
    decodeShareHash,
    evaluateAccess,
    accessMatrix,
    analyzeSecurity,
    hardeningPlan,
    parseLsListing,
    auditLsListing,
    csvEscape,
    generateCsvReport,
    generateMarkdownBrief,
    exportWorkspace,
    serializeWorkspace,
    restoreWorkspace,
    presetById,
    simulate,
    parseChmodCommand,
    computeClauseDiff,
    computeAccessDelta,
    computeSecurityImpact,
    PATH_ACTORS,
    PATH_ACTOR_LABELS,
    PATH_TRAVERSAL_PRESETS,
    normalizePathActor,
    pathActorClassName,
    normalizePathSegments,
    evaluatePathTraversal,
    pathTraversalPresetById,
    hardenedPathSegments,
    pathHardeningCommands
  });
});
