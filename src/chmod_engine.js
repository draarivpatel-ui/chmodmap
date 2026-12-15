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
      objectType: match[1] === 'd' ? 'directory' : 'file',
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
      const match = /^([ugoa]*)((?:[+-=][rwxXst]*)+)$/.exec(raw);
      invariant(match !== null, 'invalid symbolic clause ' + raw);
      const actionText = match[2];
      const operations = [];
      const operationPattern = /([+-=])([rwxXst]*)/g;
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

  function chmodCommands(mode, target) {
    const validMode = validateModeInteger(mode);
    const targetName = target === undefined || target === '' ? 'path' : String(target);
    return {
      octal: 'chmod ' + formatOctal(validMode) + ' ' + shellQuote(targetName),
      symbolic: 'chmod ' + shellQuote(symbolicAbsoluteMode(validMode)) + ' ' + shellQuote(targetName)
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
      inverseUmaskOctal: inverseUmask.toString(8).padStart(3, '0'),
      inverseUmaskBinary: inverseUmask.toString(2).padStart(9, '0'),
      fileBase: FILE_CREATION_BASE,
      fileBaseOctal: FILE_CREATION_BASE.toString(8).padStart(3, '0'),
      fileBaseBinary: FILE_CREATION_BASE.toString(2).padStart(9, '0'),
      directoryBase: DIRECTORY_CREATION_BASE,
      directoryBaseOctal: DIRECTORY_CREATION_BASE.toString(8).padStart(3, '0'),
      directoryBaseBinary: DIRECTORY_CREATION_BASE.toString(2).padStart(9, '0'),
      fileMode,
      fileModeOctal: fileMode.toString(8).padStart(3, '0'),
      fileModeBinary: fileMode.toString(2).padStart(9, '0'),
      directoryMode,
      directoryModeOctal: directoryMode.toString(8).padStart(3, '0'),
      directoryModeBinary: directoryMode.toString(2).padStart(9, '0'),
      formula: 'created mode = base mode bitwise-AND bitwise-NOT umask',
      subtractionWarning: 'umask is a bitwise gate, not octal subtraction'
    };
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
    const normalized = normalizeTargetName(targetName).replace(/\\/g, '/');
    const pieces = normalized.split('/').filter(Boolean);
    return pieces.length === 0 ? '' : pieces[pieces.length - 1].toLowerCase();
  }

  function sshTargetKind(modeInput, options) {
    const settings = options || {};
    const objectType = normalizeObjectType(settings.objectType || settings.type || 'file');
    const targetName = normalizeTargetName(settings.targetName || settings.name || settings.path);
    const base = targetBasename(targetName);
    const normalizedPath = targetName.replace(/\\/g, '/').toLowerCase();
    if (objectType === 'directory' && (base === '.ssh' || normalizedPath.endsWith('/.ssh'))) return 'sshDirectory';
    if (objectType === 'file' && SSH_PRIVATE_KEY_PATTERN.test(base)) return 'sshPrivateKey';
    return null;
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

    if (bits.other.write && !stickyProtectsDirectory) {
      addFinding(
        findings,
        'world-writable',
        'high',
        'World writable without sticky protection',
        'The other-write bit lets any local user modify or replace this target.',
        'Remove other-write with chmod o-w unless every user truly needs write access.'
      );
    }

    if (lowPermissionBits === 0o777 && !stickyProtectsDirectory) {
      addFinding(
        findings,
        'mode-0777',
        'critical',
        '0777 grants every action to everyone',
        'Read, write, and execute are open to owner, group, and other at the same time.',
        'Use the least privilege needed, commonly 0755 for executables or 0644 for data files.'
      );
    }

    if ((bits.special.suid || bits.special.sgid) && (bits.group.write || bits.other.write)) {
      addFinding(
        findings,
        'special-bit-writable',
        'critical',
        'SUID or SGID target is group or world writable',
        'A writable privileged binary can be replaced or edited, creating a direct privilege-escalation path.',
        'Remove group and other write bits before keeping SUID or SGID enabled.'
      );
    }

    const sshKind = sshTargetKind(mode, settings);
    if (sshKind === 'sshPrivateKey' && mode !== 0o600) {
      addFinding(
        findings,
        'ssh-private-key-mode',
        'high',
        'SSH private key is not 0600',
        'OpenSSH expects private keys such as id_ed25519 to be readable only by their owner and rejects keys that are too open.',
        'Set exactly 0600 on the private key.'
      );
    }
    if (sshKind === 'sshDirectory' && mode !== 0o700) {
      addFinding(
        findings,
        'ssh-directory-mode',
        'high',
        'SSH directory is not 0700',
        'The .ssh directory should be traversable only by its owner so key material and configuration stay private.',
        'Set exactly 0700 on the .ssh directory.'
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

    if (sshKind === 'sshPrivateKey') {
      hardened = 0o600;
      note('ssh-key-0600', 'Set the private key to exactly 0600.');
    } else if (sshKind === 'sshDirectory') {
      hardened = 0o700;
      note('ssh-dir-0700', 'Set the .ssh directory to exactly 0700.');
    } else {
      const stickyProtectsDirectory = objectType === 'directory' && (hardened & STICKY_BIT) !== 0;
      const wasFullyOpen = (hardened & ALL_PERMISSION_BITS) === 0o777;
      const specialWritableInitially = (hardened & (SUID_BIT | SGID_BIT)) !== 0 && (hardened & (CLASS_BITS.group.write | CLASS_BITS.other.write)) !== 0;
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

    if (objectType === 'directory') {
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
      commands: chmodCommands(hardened, settings.targetName || settings.name || 'path')
    };
  }

  function csvEscape(value) {
    let text = value === undefined || value === null ? '' : String(value);
    if (/^\s*[=+\-@]/.test(text)) {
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

  function generateMarkdownBrief(input) {
    const settings = input || {};
    const mode = parseOctalMode(settings.mode === undefined ? 0o644 : settings.mode, 'mode');
    const objectType = normalizeObjectType(settings.objectType || settings.type || 'file');
    const umask = parseUmask(settings.umask === undefined ? 0 : settings.umask);
    const targetName = normalizeTargetName(settings.targetName || 'path');
    const creation = umaskCreation(umask);
    const commands = chmodCommands(mode, targetName);
    const findings = analyzeSecurity(mode, { objectType, targetName });
    const lines = [
      '# ChmodMap permissions brief',
      '',
      '## Mode',
      '',
      '- Target: `' + targetName + '`',
      '- Object type: `' + objectType + '`',
      '- Octal: `' + formatOctal(mode) + '`',
      '- Binary: `' + modeToBinary(mode) + '`',
      '- ls field: `' + modeToLsString(mode, objectType) + '`',
      '- Symbolic reconstruction: `' + symbolicAbsoluteMode(mode) + '`',
      '',
      '## Copy-ready commands',
      '',
      '`' + commands.octal + '`',
      '',
      '`' + commands.symbolic + '`',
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
      summary: '0644 is rejected because the key must stay owner-only at 0600.'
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
      commands: chmodCommands(mode, targetName)
    };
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
    evaluateAccess,
    accessMatrix,
    analyzeSecurity,
    hardeningPlan,
    csvEscape,
    generateCsvReport,
    generateMarkdownBrief,
    exportWorkspace,
    serializeWorkspace,
    restoreWorkspace,
    presetById,
    simulate
  });
});
