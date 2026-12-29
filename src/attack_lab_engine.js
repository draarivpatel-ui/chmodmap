(function attachChmodMapAttackLabEngine(root, factory) {
  const isNode = typeof module === 'object' && module.exports;
  const api = isNode
    ? factory(require('./chmod_engine.js'), require('./acl_engine.js'), require('./remediation_engine.js'))
    : factory(root.ChmodMapEngine, root.ChmodMapAclEngine, root.ChmodMapRemediationEngine);
  if (isNode) {
    module.exports = api;
  }
  if (root) {
    root.ChmodMapAttackLabEngine = api;
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function buildChmodMapAttackLabEngine(engine, aclEngine, remediationEngine) {
  'use strict';

  // This module holds no permission math of its own. Every mode, verdict, check
  // and command below comes from the chmod, ACL, or remediation engine, so the
  // lab cannot disagree with the rest of the workbench.

  const PHASES = Object.freeze(['vulnerable', 'hardened']);
  const OUTSIDERS = Object.freeze(['group', 'other']);
  const GROUP_OTHER_WRITE = 0o022;
  const OTHER_ALL = 0o007;

  function invariant(condition, message) {
    if (!condition) {
      throw new TypeError(message);
    }
  }

  if (!engine || !aclEngine || !remediationEngine) {
    throw new Error('ChmodMap attack lab needs the chmod, ACL, and remediation engines');
  }

  function directory(name, mode) {
    return Object.freeze({ name, mode, objectType: 'directory' });
  }

  function file(name, mode) {
    return Object.freeze({ name, mode, objectType: 'file' });
  }

  function aclEntry(tag, qualifier, perms) {
    return Object.freeze({ tag, qualifier, perms });
  }

  const OPEN_UMASK = 0o000;
  const TEAM_UMASK = 0o027;
  const openCreation = engine.umaskCreation(OPEN_UMASK);
  const teamCreation = engine.umaskCreation(TEAM_UMASK);

  const SCENARIOS = Object.freeze([
    Object.freeze({
      id: 'suid-backup-script',
      kind: 'path',
      title: 'SUID Backup Script',
      badge: '4755',
      summary: 'A root backup script sits in a folder that every local user can write to.',
      vulnerable: Object.freeze({
        umask: 0o022,
        segments: Object.freeze([directory('/', 0o755), directory('opt', 0o755), directory('backup', 0o777), file('backup.sh', 0o4755)])
      }),
      hardened: Object.freeze({
        umask: 0o022,
        segments: Object.freeze([directory('/', 0o755), directory('opt', 0o755), directory('backup', 0o750), file('backup.sh', 0o750)])
      }),
      workbenchSegment: 3,
      attackSteps: Object.freeze([
        'Any local user can enter /opt/backup, because every folder on the way grants other execute.',
        'The folder also grants other write and has no sticky bit. The user renames backup.sh away and saves their own file under that name.',
        'The next time root\'s scheduled backup job runs /opt/backup/backup.sh, the replacement runs as root.'
      ]),
      notes: Object.freeze([
        'This path assumes root runs the script on a schedule, for example from cron.',
        'Linux ignores SUID on scripts that start with #!, so 4755 never helped this backup. On a compiled program the same bit would run it as root for every caller.',
        'The file mode alone looks clean, so the Security findings panel stays quiet. The hole is the folder.',
        'chmod does not undo tampering. Check the owner and contents of the script before you trust it again.'
      ])
    }),
    Object.freeze({
      id: 'world-writable-webroot',
      kind: 'umask',
      title: 'World-Writable Webroot',
      badge: '0777',
      summary: 'A shared web folder is open to everyone, and the app creates files with umask 0000.',
      vulnerable: Object.freeze({
        umask: OPEN_UMASK,
        segments: Object.freeze([directory('/', 0o755), directory('var', 0o755), directory('www', 0o755), directory('shared', openCreation.directoryMode), file('config.php', openCreation.fileMode)])
      }),
      hardened: Object.freeze({
        umask: TEAM_UMASK,
        segments: Object.freeze([directory('/', 0o755), directory('var', 0o755), directory('www', 0o755), directory('shared', teamCreation.directoryMode), file('config.php', teamCreation.fileMode)])
      }),
      workbenchSegment: 3,
      attackSteps: Object.freeze([
        'The app runs with umask 0000, so nothing is masked. New files start at ' + openCreation.fileModeOctal + ' and new folders at ' + openCreation.directoryModeOctal + '.',
        'config.php was created that way, so any local user can edit it in place.',
        'The 0777 folder also lets any local user add, rename, or replace files. The web app then loads whatever they left there.'
      ]),
      notes: Object.freeze([
        'umask belongs to a process. Set it in the service that creates the files, because running it in your own shell changes only that shell.',
        'umask never repairs files that already exist, so config.php needs its own chmod.',
        'At 0750 the web server must own the folder or be in its group. If the folder has a default ACL, that ACL replaces the umask.'
      ])
    }),
    Object.freeze({
      id: 'acl-mask-surprise',
      kind: 'acl',
      title: 'POSIX ACL Mask Surprise',
      badge: 'mask::r-x',
      summary: 'An admin runs chmod g-w to stop group writes, but only the ACL mask moves.',
      targetName: '/srv/app/releases',
      baselineEntries: Object.freeze([
        aclEntry('user', '', 7), aclEntry('user', 'deploy', 7), aclEntry('group', '', 7), aclEntry('mask', '', 7), aclEntry('other', '', 0)
      ]),
      groupOperation: 'g-w',
      repairOperation: 'g+w',
      hardenedEntries: Object.freeze([
        aclEntry('user', '', 7), aclEntry('user', 'deploy', 7), aclEntry('group', '', 5), aclEntry('mask', '', 7), aclEntry('other', '', 0)
      ]),
      attackSteps: Object.freeze([
        'The admin ran chmod g-w. On a path with an ACL that rewrote mask:: from rwx to r-x and left group:: at rwx.',
        'The deploy account is now down to an effective r-x, so releases start to fail.',
        'Someone repairs deploy with chmod g+w. The mask returns to rwx, and every member of the group can write to the release folder again.'
      ]),
      notes: Object.freeze([
        'The fix edits group:: itself. The group loses write, deploy keeps it, and a later chmod g+w gives the group nothing.',
        'ls -l shows the mask in its group column, so the hardened folder still reads drwxrwx---+. Check it with getfacl.',
        'The command covers this folder only. Files inside it and any default ACL need their own review.'
      ])
    })
  ]);

  function scenarioById(id) {
    return SCENARIOS.find(function match(scenario) { return scenario.id === id; }) || null;
  }

  function requireScenario(id) {
    const scenario = scenarioById(id);
    invariant(scenario !== null, 'unknown attack lab scenario ' + String(id));
    return scenario;
  }

  function requirePhase(phase) {
    invariant(PHASES.includes(phase), 'attack lab phase must be vulnerable or hardened');
    return phase;
  }

  function makeCheck(id, label, passed) {
    return Object.freeze({ id, label, passed });
  }

  function joinPath(segments, lastIndex) {
    return '/' + segments.slice(1, lastIndex + 1).map(function toName(segment) { return segment.name; }).join('/');
  }

  // Runs the real path-traversal engine for every actor who is not the owner.
  function evaluateOutsiders(segments) {
    return OUTSIDERS.map(function evaluate(actor) {
      return engine.evaluatePathTraversal(segments, actor);
    });
  }

  function pathChecks(segments) {
    const outsiders = evaluateOutsiders(segments);
    const other = outsiders[OUTSIDERS.indexOf('other')];
    return Object.freeze([
      makeCheck('no-replace', 'Group and other cannot replace the script', outsiders.every(function check(result) { return !result.hijack.canUnlink; })),
      makeCheck('no-edit', 'Group and other cannot edit the script', outsiders.every(function check(result) { return !result.leaf.write; })),
      makeCheck('no-special-bits', 'The script has no SUID or SGID bit', !other.leaf.suid && !other.leaf.sgid),
      makeCheck('other-blocked', 'Other cannot reach the script', !other.leaf.reachable)
    ]);
  }

  function umaskChecks(segments, umask) {
    const outsiders = evaluateOutsiders(segments);
    const creation = engine.umaskCreation(umask);
    return Object.freeze([
      makeCheck('no-replace', 'Group and other cannot add or replace files in the folder', outsiders.every(function check(result) { return !result.hijack.canUnlink; })),
      makeCheck('no-edit', 'Group and other cannot edit the existing config.php', outsiders.every(function check(result) { return !result.leaf.write; })),
      makeCheck('new-files-safe', 'New files give group and other no write', (creation.fileMode & GROUP_OTHER_WRITE) === 0),
      makeCheck('new-directories-safe', 'New folders give group and other no write', (creation.directoryMode & GROUP_OTHER_WRITE) === 0),
      makeCheck('new-items-private', 'Other gets no access to anything new', ((creation.fileMode | creation.directoryMode) & OTHER_ALL) === 0)
    ]);
  }

  function effectiveRow(entries, label) {
    return aclEngine.computeEffective(entries).find(function match(row) { return row.label === label; });
  }

  function aclChecks(entries, repairOperation) {
    const rows = aclEngine.computeEffective(entries);
    const write = aclEngine.PERM_WRITE;
    const repaired = aclEngine.applyChmodGroup(entries, aclEngine.parseGroupOperation(repairOperation));
    return Object.freeze([
      makeCheck('deploy-can-write', 'deploy keeps the write access it needs', (effectiveRow(entries, 'user:deploy:').effective & write) !== 0),
      makeCheck('group-not-stored', 'The stored group:: entry has no write', (effectiveRow(entries, 'group::').perms & write) === 0),
      makeCheck('repair-stays-safe', 'A later chmod ' + repairOperation + ' gives the group no write', (effectiveRow(repaired.entries, 'group::').effective & write) === 0),
      makeCheck('no-hidden-clamp', 'getfacl shows no #effective: difference', rows.every(function check(row) { return !row.clamped; })),
      makeCheck('other-blocked', 'Other has no access', effectiveRow(entries, 'other::').effective === 0)
    ]);
  }

  function pathVerdict(segments) {
    const overall = engine.evaluatePathTraversal(segments, 'other').overall;
    const labels = { 'hijack-risk': 'HIJACK RISK', blocked: 'BLOCKED', exposed: 'EXPOSED', pass: 'PASS' };
    return Object.freeze({ status: overall, label: labels[overall] });
  }

  function aclVerdict(checks) {
    const safe = checks.every(function check(item) { return item.passed; });
    return Object.freeze(safe
      ? { status: 'pass', label: 'PASS' }
      : { status: 'hijack-risk', label: 'WRITE CAN RETURN' });
  }

  function clearedBits(beforeMode, afterMode) {
    const cleared = beforeMode & ~afterMode;
    return Object.freeze(engine.BIT_DEFINITIONS.filter(function wasCleared(definition) {
      return (cleared & definition.bit) !== 0;
    }).map(function toKey(definition) { return definition.key; }));
  }

  // The path objects a scenario changes, with both modes side by side.
  function objectDiffs(scenario) {
    const before = scenario.vulnerable.segments;
    const after = scenario.hardened.segments;
    const rows = [];
    for (let index = 1; index < before.length; index += 1) {
      if (before[index].mode === after[index].mode) continue;
      rows.push(Object.freeze({
        path: joinPath(before, index),
        objectType: before[index].objectType,
        beforeMode: before[index].mode,
        beforeOctal: engine.formatOctal(before[index].mode),
        beforeLs: engine.modeToLsString(before[index].mode, before[index].objectType),
        afterMode: after[index].mode,
        afterOctal: engine.formatOctal(after[index].mode),
        afterLs: engine.modeToLsString(after[index].mode, after[index].objectType),
        clearedKeys: clearedBits(before[index].mode, after[index].mode)
      }));
    }
    return Object.freeze(rows);
  }

  // Parent folders come first, so the way in closes before the file changes.
  function remediationScript(scenario) {
    return remediationEngine.buildRemediationScript(objectDiffs(scenario).map(function toEntry(row) {
      return {
        path: row.path,
        currentMode: row.beforeOctal,
        targetMode: row.afterOctal,
        objectType: row.objectType
      };
    }));
  }

  function evaluatePathPhase(scenario, phase) {
    const settings = scenario[phase];
    const target = settings.segments[scenario.workbenchSegment];
    const checks = scenario.kind === 'umask'
      ? umaskChecks(settings.segments, settings.umask)
      : pathChecks(settings.segments);
    return {
      checks,
      verdict: pathVerdict(settings.segments),
      reason: engine.evaluatePathTraversal(settings.segments, 'other').summary,
      creation: engine.umaskCreation(settings.umask),
      workbench: Object.freeze({
        mode: target.mode,
        objectType: target.objectType,
        umask: settings.umask,
        targetName: joinPath(settings.segments, scenario.workbenchSegment)
      }),
      aclLab: null,
      acl: null
    };
  }

  function evaluateAclPhase(scenario, phase) {
    const vulnerable = phase === 'vulnerable';
    // The vulnerable state is not typed in by hand. It is what the ACL engine
    // returns after chmod g-w runs against the original entries.
    const simulation = aclEngine.simulateAcl({
      entries: vulnerable ? scenario.baselineEntries : scenario.hardenedEntries,
      targetName: scenario.targetName,
      groupOperation: vulnerable ? scenario.groupOperation : null
    });
    const entries = simulation.trap ? simulation.trap.entries : simulation.entries;
    // The ACL Lab gets the entries after chmod ran, so its table, diagram, and
    // both commands all describe the same stored state.
    const aclLab = Object.freeze({ entries, targetName: scenario.targetName, groupOperation: '' });
    const checks = aclChecks(entries, scenario.repairOperation);
    return {
      checks,
      verdict: aclVerdict(checks),
      reason: simulation.trap ? simulation.trap.summary : 'Stored and effective rights match for every entry.',
      creation: null,
      workbench: null,
      aclLab,
      acl: Object.freeze({
        entries,
        effective: aclEngine.computeEffective(entries),
        getfacl: simulation.getfacl,
        baselineGetfacl: simulation.baselineGetfacl,
        trap: simulation.trap
      })
    };
  }

  function evaluatePhase(id, phaseInput) {
    const scenario = requireScenario(id);
    const phase = requirePhase(phaseInput);
    const result = scenario.kind === 'acl' ? evaluateAclPhase(scenario, phase) : evaluatePathPhase(scenario, phase);
    result.phase = phase;
    result.passes = result.checks.every(function check(item) { return item.passed; });
    return Object.freeze(result);
  }

  function hardeningFixes(id) {
    const scenario = requireScenario(id);
    if (scenario.kind === 'acl') {
      return Object.freeze([Object.freeze({
        title: 'Set the exact ACL',
        text: aclEngine.setfaclCommand(scenario.hardenedEntries, scenario.targetName)
      })]);
    }
    const fixes = [];
    if (scenario.vulnerable.umask !== scenario.hardened.umask) {
      fixes.push(Object.freeze({
        title: 'Set in the service that creates the files',
        text: 'umask ' + engine.formatUmask(scenario.hardened.umask)
      }));
    }
    fixes.push(Object.freeze({ title: 'Repair what already exists', text: remediationScript(scenario) }));
    return Object.freeze(fixes);
  }

  function evaluateScenario(id) {
    const scenario = requireScenario(id);
    return Object.freeze({
      scenario,
      vulnerable: evaluatePhase(id, 'vulnerable'),
      hardened: evaluatePhase(id, 'hardened'),
      objects: scenario.kind === 'acl' ? Object.freeze([]) : objectDiffs(scenario),
      fixes: hardeningFixes(id)
    });
  }

  return Object.freeze({
    PHASES,
    SCENARIOS,
    scenarioById,
    pathChecks,
    umaskChecks,
    aclChecks,
    evaluatePhase,
    evaluateScenario,
    hardeningFixes
  });
});
