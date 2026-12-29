(function runChmodMapApp() {
  'use strict';

  const engine = globalThis.ChmodMapEngine;
  const aclEngine = globalThis.ChmodMapAclEngine;
  const remediationEngine = globalThis.ChmodMapRemediationEngine;
  const attackLabEngine = globalThis.ChmodMapAttackLabEngine;
  const STORAGE_KEY = 'chmodmap.workspace.v1';
  const UMASK_EXAMPLES = [0o011, 0o022, 0o027];
  const AUDIT_EXAMPLE = [
    'total 72',
    'drwxr-xr-x  5 alice staff  160 Dec 10 09:14 public',
    'drwxrwxrwx  2 alice staff   64 Dec 10 09:14 tmp',
    '-rwxrwxrwx  1 alice staff 2048 Dec 10 09:14 deploy.sh',
    '-rwsrwxr-x  1 root  staff 8432 Dec 10 09:14 backup-helper',
    '-rw-r--r--  1 alice staff  411 Dec 10 09:14 id_ed25519',
    '-r--------  1 alice staff  411 Dec 10 09:14 id_rsa',
    '-rw-rw-rw-  1 alice staff  930 Dec 10 09:14 team notes.txt',
    '-rw-r--r--  1 alice staff  120 Dec 10 09:14 README.md',
    'lrwxrwxrwx  1 alice staff    6 Dec 10 09:14 latest -> public'
  ].join('\n');

  if (!engine) {
    throw new Error('ChmodMap engine did not load');
  }
  if (!aclEngine) {
    throw new Error('ChmodMap ACL engine did not load');
  }
  if (!remediationEngine) {
    throw new Error('ChmodMap remediation engine did not load');
  }
  if (!attackLabEngine) {
    throw new Error('ChmodMap attack lab engine did not load');
  }

  function byId(id) {
    return document.getElementById(id);
  }

  function escapeHtml(value) {
    return String(value)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function makeDefaultState() {
    return {
      mode: 0o644,
      objectType: 'file',
      umask: 0o022,
      symbolic: '',
      targetName: 'deploy.sh',
      childOwnedByActor: false,
      theme: window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark',
      presetId: null
    };
  }

  const state = makeDefaultState();

  const elements = {
    themeToggle: byId('themeToggle'),
    octalReadout: byId('octalReadout'),
    lsPreview: byId('lsPreview'),
    binaryReadout: byId('binaryReadout'),
    presetList: byId('presetList'),
    targetNameInput: byId('targetNameInput'),
    octalInput: byId('octalInput'),
    umaskInput: byId('umaskInput'),
    symbolicInput: byId('symbolicInput'),
    applySymbolicButton: byId('applySymbolicButton'),
    formError: byId('formError'),
    octalCommand: byId('octalCommand'),
    symbolicCommand: byId('symbolicCommand'),
    copyOctalCommand: byId('copyOctalCommand'),
    copySymbolicCommand: byId('copySymbolicCommand'),
    specialStateBadge: byId('specialStateBadge'),
    bitStrip: byId('bitStrip'),
    cycleUmaskButton: byId('cycleUmaskButton'),
    newFileMode: byId('newFileMode'),
    newDirMode: byId('newDirMode'),
    inverseUmask: byId('inverseUmask'),
    umaskDiagram: byId('umaskDiagram'),
    umaskPresetRow: byId('umaskPresetRow'),
    umaskSimInput: byId('umaskSimInput'),
    umaskSimError: byId('umaskSimError'),
    umaskSimFileOctal: byId('umaskSimFileOctal'),
    umaskSimFileSymbolic: byId('umaskSimFileSymbolic'),
    umaskSimDirOctal: byId('umaskSimDirOctal'),
    umaskSimDirSymbolic: byId('umaskSimDirSymbolic'),
    umaskSimVerdict: byId('umaskSimVerdict'),
    umaskSimCommand: byId('umaskSimCommand'),
    copyUmaskSimCommand: byId('copyUmaskSimCommand'),
    copyShareLinkButton: byId('copyShareLinkButton'),
    childOwnedInput: byId('childOwnedInput'),
    accessMatrixBody: byId('accessMatrixBody'),
    accessExplanation: byId('accessExplanation'),
    hardenButton: byId('hardenButton'),
    findingsList: byId('findingsList'),
    auditInput: byId('auditInput'),
    auditExampleButton: byId('auditExampleButton'),
    auditClearButton: byId('auditClearButton'),
    auditResults: byId('auditResults'),
    auditSummary: byId('auditSummary'),
    auditCopyAllButton: byId('auditCopyAllButton'),
    auditRiskList: byId('auditRiskList'),
    auditSkipped: byId('auditSkipped'),
    auditSkippedSummary: byId('auditSkippedSummary'),
    auditSkippedList: byId('auditSkippedList'),
    downloadCsvButton: byId('downloadCsvButton'),
    downloadMarkdownButton: byId('downloadMarkdownButton'),
    downloadJsonButton: byId('downloadJsonButton'),
    copyJsonButton: byId('copyJsonButton'),
    restoreText: byId('restoreText'),
    restoreTextButton: byId('restoreTextButton'),
    restoreFileButton: byId('restoreFileButton'),
    restoreFileInput: byId('restoreFileInput'),
    restoreError: byId('restoreError'),
    diffPanel: byId('diffPanel'),
    diffCommandInput: byId('diffCommandInput'),
    diffSimulateButton: byId('diffSimulateButton'),
    diffPresetRow: byId('diffPresetRow'),
    diffError: byId('diffError'),
    diffResults: byId('diffResults'),
    diffBeforeOctal: byId('diffBeforeOctal'),
    diffBeforeLs: byId('diffBeforeLs'),
    diffAfterOctal: byId('diffAfterOctal'),
    diffAfterLs: byId('diffAfterLs'),
    diffBinaryStrip: byId('diffBinaryStrip'),
    diffStepsList: byId('diffStepsList'),
    diffAccessList: byId('diffAccessList'),
    diffSecurityList: byId('diffSecurityList'),
    diffApplyButton: byId('diffApplyButton'),
    diffUndoButton: byId('diffUndoButton'),
    pathLabPanel: byId('pathLabPanel'),
    pathLabPresetRow: byId('pathLabPresetRow'),
    pathLabSegments: byId('pathLabSegments'),
    pathLabDiagram: byId('pathLabDiagram'),
    pathLabSummary: byId('pathLabSummary'),
    pathLabCommands: byId('pathLabCommands'),
    pathLabError: byId('pathLabError'),
    pathLabHardenButton: byId('pathLabHardenButton'),
    pathLabUndoButton: byId('pathLabUndoButton'),
    aclLabPanel: byId('aclLabPanel'),
    aclPresetRow: byId('aclPresetRow'),
    aclTargetInput: byId('aclTargetInput'),
    aclGroupOpInput: byId('aclGroupOpInput'),
    aclSimulateTrapButton: byId('aclSimulateTrapButton'),
    aclError: byId('aclError'),
    aclEntriesTable: byId('aclEntriesTable'),
    aclDiagram: byId('aclDiagram'),
    aclTrapResult: byId('aclTrapResult'),
    aclGetfaclOutput: byId('aclGetfaclOutput'),
    aclSetfaclOutput: byId('aclSetfaclOutput'),
    aclCopyGetfacl: byId('aclCopyGetfacl'),
    aclCopySetfacl: byId('aclCopySetfacl'),
    remediationPanel: byId('remediationPanel'),
    remediationDryRunInput: byId('remediationDryRunInput'),
    remediationBuildButton: byId('remediationBuildButton'),
    remediationError: byId('remediationError'),
    remediationResults: byId('remediationResults'),
    remediationSummary: byId('remediationSummary'),
    remediationDownloadCsvButton: byId('remediationDownloadCsvButton'),
    remediationDiffBody: byId('remediationDiffBody'),
    remediationScriptOutput: byId('remediationScriptOutput'),
    remediationRollbackOutput: byId('remediationRollbackOutput'),
    remediationCopyScriptButton: byId('remediationCopyScriptButton'),
    remediationCopyRollbackButton: byId('remediationCopyRollbackButton'),
    attackLabScenarioRow: byId('attackLabScenarioRow'),
    attackLabDiagram: byId('attackLabDiagram'),
    attackLabLoadButton: byId('attackLabLoadButton'),
    attackLabFixButton: byId('attackLabFixButton'),
    attackLabViewLink: byId('attackLabViewLink'),
    attackLabStatus: byId('attackLabStatus'),
    attackLabCheckBody: byId('attackLabCheckBody'),
    attackLabFixes: byId('attackLabFixes'),
    attackLabNotes: byId('attackLabNotes'),
    toast: byId('toast'),
    statusLive: byId('statusLive'),
    printTarget: byId('printTarget'),
    printObjectType: byId('printObjectType'),
    printOctal: byId('printOctal'),
    printSymbolic: byId('printSymbolic'),
    printLs: byId('printLs'),
    printBinary: byId('printBinary'),
    printSpecial: byId('printSpecial'),
    printUmask: byId('printUmask'),
    printUmaskFile: byId('printUmaskFile'),
    printUmaskDir: byId('printUmaskDir'),
    printAclSummary: byId('printAclSummary'),
    printFindings: byId('printFindings')
  };

  // Path-Traversal Lab state: active preset, per-segment modes, actor, and undo stack
  const pathLabState = {
    presetId: 'ssh-key-leaky',
    segments: null,
    actor: 'other',
    undoStack: [],
    hardenedApplied: false
  };

  function resetPathLabSegments() {
    const preset = engine.pathTraversalPresetById(pathLabState.presetId);
    if (!preset) return;
    pathLabState.segments = preset.segments.map(function copySegment(segment) {
      return { name: segment.name, mode: segment.mode, objectType: segment.objectType };
    });
    pathLabState.hardenedApplied = false;
    pathLabState.undoStack = [];
  }

  resetPathLabSegments();

  // ACL Lab state: active preset, target path, and pending trap simulation
  const aclLabState = {
    presetId: 'deploy-bot-shared-release',
    entries: null,
    targetName: '/srv/releases/current',
    groupOperation: '',
    trapResult: null
  };

  function resetAclLabEntries() {
    const preset = aclEngine.aclPresetById(aclLabState.presetId);
    if (!preset) return;
    aclLabState.entries = preset.entries.map(function copyEntry(entry) {
      return { tag: entry.tag, qualifier: entry.qualifier, perms: entry.perms };
    });
    aclLabState.targetName = preset.targetName;
    aclLabState.groupOperation = preset.trapOperation
      ? 'g' + preset.trapOperation.operator + aclEngine.permLetters(preset.trapOperation.perms)
      : '';
    aclLabState.trapResult = null;
  }

  resetAclLabEntries();

  // Diff simulator state: pending change and undo stack
  const diffState = {
    pendingResult: null,
    undoStack: []
  };

  // Remediation script builder state: last built plan and audit reference
  const remediationState = {
    plan: null,
    auditRef: null
  };

  const DIFF_PRESETS = [
    { label: 'u+s', command: 'u+s' },
    { label: 'g+w', command: 'g+w' },
    { label: 'o-rwx', command: 'o-rwx' },
    { label: 'a=rX', command: 'a=rX' },
    { label: 'go-w', command: 'go-w' },
    { label: '0750', command: '0750' },
    { label: '1777', command: '1777' },
    { label: '+t', command: '+t' }
  ];

  function workspaceFromState() {
    return engine.exportWorkspace(state);
  }

  function saveState() {
    try {
      localStorage.setItem(STORAGE_KEY, engine.serializeWorkspace(state));
    } catch (error) {
      return undefined;
    }
    return undefined;
  }

  function assignRestoredState(restored) {
    state.mode = engine.parseOctalMode(restored.mode, 'restored mode');
    state.objectType = restored.objectType;
    state.umask = engine.parseUmask(restored.umask);
    state.symbolic = restored.symbolic;
    state.targetName = restored.targetName;
    state.childOwnedByActor = restored.childOwnedByActor;
    state.theme = restored.theme;
    state.presetId = restored.presetId;
  }

  function loadState() {
    let raw = null;
    try {
      raw = localStorage.getItem(STORAGE_KEY);
    } catch (error) {
      return;
    }
    if (!raw) return;
    try {
      assignRestoredState(engine.restoreWorkspace(raw));
    } catch (error) {
      return;
    }
  }

  function applyShareHash() {
    let decoded = null;
    try {
      decoded = engine.decodeShareHash(window.location.hash);
    } catch (error) {
      try {
        history.replaceState(null, '', window.location.pathname + window.location.search);
      } catch (historyError) {
        window.location.hash = '';
      }
      return;
    }
    if (!decoded) return;
    if (decoded.mode !== null && decoded.mode !== undefined) {
      state.mode = decoded.mode;
      state.presetId = null;
    }
    if (decoded.umask !== null && decoded.umask !== undefined) {
      state.umask = decoded.umask;
      state.presetId = null;
    }
    if (decoded.objectType !== null && decoded.objectType !== undefined) {
      state.objectType = decoded.objectType;
      state.presetId = null;
    }
    if (decoded.targetName !== null && decoded.targetName !== undefined) {
      state.targetName = decoded.targetName;
      state.presetId = null;
    }
    if (decoded.childOwnedByActor !== null && decoded.childOwnedByActor !== undefined) {
      state.childOwnedByActor = decoded.childOwnedByActor;
      state.presetId = null;
    }
  }

  function announce(message) {
    elements.statusLive.textContent = message;
  }

  function showToast(message) {
    elements.toast.textContent = message;
    elements.toast.classList.add('is-visible');
    clearTimeout(showToast.timer);
    showToast.timer = setTimeout(function hideToast() {
      elements.toast.classList.remove('is-visible');
    }, 2600);
    announce(message);
  }

  function setError(element, message) {
    if (!message) {
      element.hidden = true;
      element.textContent = '';
      return;
    }
    element.hidden = false;
    element.textContent = message;
  }

  function syncInput(input, value) {
    if (document.activeElement !== input && input.value !== value) {
      input.value = value;
    }
  }

  function findControlByAttribute(container, attribute, value) {
    return Array.from(container.querySelectorAll('[' + attribute + ']')).find(function matchesValue(control) {
      return control.getAttribute(attribute) === value;
    });
  }

  function captureFocusSnapshot() {
    const active = document.activeElement;
    if (!active || typeof active.closest !== 'function') return null;

    const umaskBit = active.closest('[data-umask-bit]');
    if (umaskBit && elements.umaskDiagram.contains(umaskBit)) {
      return { type: 'umask-bit', value: umaskBit.getAttribute('data-umask-bit') };
    }

    const presetButton = active.closest('[data-preset-id]');
    if (presetButton && elements.presetList.contains(presetButton)) {
      return { type: 'preset', value: presetButton.getAttribute('data-preset-id') };
    }

    return null;
  }

  function restoreFocusSnapshot(snapshot) {
    if (!snapshot) return;
    let target = null;
    if (snapshot.type === 'umask-bit') {
      target = findControlByAttribute(elements.umaskDiagram, 'data-umask-bit', snapshot.value);
    } else if (snapshot.type === 'preset') {
      target = findControlByAttribute(elements.presetList, 'data-preset-id', snapshot.value);
    }
    if (target && typeof target.focus === 'function') {
      target.focus({ preventScroll: true });
    }
  }

  function copyText(text, successMessage) {
    function fallbackCopy() {
      const scratch = document.createElement('textarea');
      scratch.value = text;
      scratch.setAttribute('readonly', '');
      scratch.className = 'visually-hidden';
      document.body.appendChild(scratch);
      scratch.select();
      let copied = false;
      try {
        copied = document.execCommand('copy');
      } catch (error) {
        copied = false;
      }
      scratch.remove();
      showToast(copied ? successMessage : 'Copy failed. Select the text manually.');
    }

    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(function copied() {
        showToast(successMessage);
      }, fallbackCopy);
    } else {
      fallbackCopy();
    }
  }

  function downloadText(filename, text, type) {
    const blob = new Blob([text], { type });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(function revoke() {
      URL.revokeObjectURL(url);
    }, 500);
  }

  function renderPresetList() {
    elements.presetList.innerHTML = engine.STARTER_PRESETS.map(function renderPreset(preset) {
      const active = state.presetId === preset.id ? ' is-active' : '';
      return '<button type="button" class="preset-button' + active + '" data-preset-id="' + escapeHtml(preset.id) + '" aria-pressed="' + (state.presetId === preset.id ? 'true' : 'false') + '">' +
        '<span class="preset-name">' + escapeHtml(preset.title) + '</span>' +
        '<span class="preset-mode">' + escapeHtml(engine.formatOctal(preset.mode)) + '</span>' +
        '<span class="preset-summary">' + escapeHtml(preset.summary) + '</span>' +
        '</button>';
    }).join('');
  }

  function renderBitStrip(simulation) {
    elements.bitStrip.innerHTML = simulation.bits.map(function renderBit(bit) {
      return '<div class="bit-cell' + (bit.set ? ' is-set' : '') + '" title="' + escapeHtml(bit.label) + '">' +
        '<span class="bit-value">' + (bit.set ? '1' : '0') + '</span>' +
        '<span class="bit-name">' + escapeHtml(bit.key) + '</span>' +
        '</div>';
    }).join('');
  }

  function renderUmaskDiagram(creation) {
    const bitLabels = ['ur', 'uw', 'ux', 'gr', 'gw', 'gx', 'or', 'ow', 'ox'];

    function bitCell(row, index, bit, x, y, bitWidth, bitHeight, centerY) {
      if (row.interactive) {
        return '<g class="umask-bit" data-umask-bit="' + index + '" tabindex="0" role="button" aria-pressed="' + (bit === '1' ? 'true' : 'false') + '" aria-label="umask bit ' + bitLabels[index] + ' is ' + bit + '; activate to ' + (bit === '1' ? 'clear it to 0' : 'set it to 1') + '">' +
          '<rect x="' + x + '" y="' + y + '" width="' + bitWidth + '" height="' + bitHeight + '"></rect>' +
          '<rect class="umask-focus-ring" x="' + (x - 4) + '" y="' + (y - 4) + '" width="' + (bitWidth + 8) + '" height="' + (bitHeight + 8) + '"></rect>' +
          '<text x="' + (x + bitWidth / 2) + '" y="' + centerY + '">' + bit + '</text>' +
          '</g>';
      }
      return '<g class="umask-static' + (bit === '1' ? ' is-one' : '') + '">' +
        '<rect x="' + x + '" y="' + y + '" width="' + bitWidth + '" height="' + bitHeight + '"></rect>' +
        '<text x="' + (x + bitWidth / 2) + '" y="' + centerY + '">' + bit + '</text>' +
        '</g>';
    }

    function renderWide() {
      const width = 760;
      const rowHeight = 56;
      const top = 34;
      const bitWidth = 48;
      const bitHeight = 48;
      const startX = 205;
      const gap = 12;
      const labels = [
        { key: 'umask', label: 'umask ' + creation.umaskOctal, bits: creation.umaskBinary, interactive: true },
        { key: 'inverse', label: '~umask', bits: creation.inverseUmaskBinary, interactive: false },
        { key: 'fileBase', label: 'file base 0666', bits: creation.fileBaseBinary, interactive: false },
        { key: 'fileResult', label: 'file result ' + creation.fileModeOctal, bits: creation.fileModeBinary, interactive: false },
        { key: 'dirBase', label: 'dir base 0777', bits: creation.directoryBaseBinary, interactive: false },
        { key: 'dirResult', label: 'dir result ' + creation.directoryModeOctal, bits: creation.directoryModeBinary, interactive: false }
      ];
      const height = top + labels.length * rowHeight + 28;
      const parts = ['<svg viewBox="0 0 ' + width + ' ' + height + '" role="group" aria-label="Bitwise umask creation diagram">'];

      for (let index = 0; index < 9; index += 1) {
        const x = startX + index * (bitWidth + gap);
        parts.push('<text class="umask-class-label" x="' + (x + bitWidth / 2) + '" y="18">' + escapeHtml(bitLabels[index]) + '</text>');
        if (index % 3 === 0) {
          parts.push('<path d="M ' + (x - 8) + ' 26 V ' + (height - 14) + '" stroke="var(--line)" stroke-width="1" />');
        }
      }

      labels.forEach(function renderRow(row, rowIndex) {
        const y = top + rowIndex * rowHeight;
        const centerY = y + bitHeight / 2 + 5;
        parts.push('<text class="umask-label" x="12" y="' + centerY + '">' + escapeHtml(row.label) + '</text>');
        if (!row.interactive && (row.key === 'fileResult' || row.key === 'dirResult')) {
          parts.push('<text class="umask-label" x="188" y="' + centerY + '" text-anchor="middle">&amp;</text>');
        }
        for (let index = 0; index < 9; index += 1) {
          const x = startX + index * (bitWidth + gap);
          parts.push(bitCell(row, index, row.bits[index], x, y, bitWidth, bitHeight, centerY));
        }
      });

      parts.push('</svg>');
      return parts.join('');
    }

    function renderCompact() {
      const width = 400;
      const top = 48;
      const rowHeight = 64;
      const interactiveBitWidth = 56;
      const passiveBitWidth = 44;
      const bitHeight = 56;
      const gap = 6;
      const startX = 72;
      const series = [
        { key: 'um', label: 'um', bits: creation.umaskBinary, interactive: true },
        { key: 'inv', label: '~um', bits: creation.inverseUmaskBinary, interactive: false },
        { key: 'fb', label: 'fb', bits: creation.fileBaseBinary, interactive: false },
        { key: 'fr', label: 'fr', bits: creation.fileModeBinary, interactive: false },
        { key: 'db', label: 'db', bits: creation.directoryBaseBinary, interactive: false },
        { key: 'dr', label: 'dr', bits: creation.directoryModeBinary, interactive: false }
      ];
      const colWidths = series.map(function (col) {
        return col.interactive ? interactiveBitWidth : passiveBitWidth;
      });
      const colXs = [];
      let cursorX = startX;
      colWidths.forEach(function (w) {
        colXs.push(cursorX);
        cursorX += w + gap;
      });
      const height = top + 9 * rowHeight + 42;
      const parts = ['<svg viewBox="0 0 ' + width + ' ' + height + '" role="group" aria-label="Compact bitwise umask creation diagram">'];

      series.forEach(function renderSeriesHeading(column, columnIndex) {
        const x = colXs[columnIndex];
        parts.push('<text class="umask-class-label" x="' + (x + colWidths[columnIndex] / 2) + '" y="22">' + escapeHtml(column.label) + '</text>');
      });

      for (let bitIndex = 0; bitIndex < 9; bitIndex += 1) {
        const y = top + bitIndex * rowHeight;
        const centerY = y + bitHeight / 2 + 5;
        parts.push('<text class="umask-label" x="12" y="' + centerY + '">' + escapeHtml(bitLabels[bitIndex]) + '</text>');
        series.forEach(function renderSeriesCell(column, columnIndex) {
          parts.push(bitCell(column, bitIndex, column.bits[bitIndex], colXs[columnIndex], y, colWidths[columnIndex], bitHeight, centerY));
        });
      }

      parts.push('<text class="umask-legend-label" x="12" y="' + (height - 22) + '">um umask, fb file base, fr file result</text>');
      parts.push('<text class="umask-legend-label" x="12" y="' + (height - 8) + '">db directory base, dr directory result</text>');
      parts.push('</svg>');
      return parts.join('');
    }

    const useCompact = window.matchMedia && window.matchMedia('(max-width: 780px)').matches;
    elements.umaskDiagram.innerHTML = useCompact ? renderCompact() : renderWide();
  }

  function renderUmaskSimulator(simulation) {
    const creation = simulation.umask;
    const verdict = engine.umaskSecurityVerdict(state.umask);

    elements.umaskPresetRow.innerHTML = engine.UMASK_PRESETS.map(function renderPreset(preset) {
      const active = state.umask === preset.umask ? ' is-active' : '';
      return '<button type="button" class="preset-button umask-preset-button' + active + '" data-umask-preset-id="' + escapeHtml(preset.id) + '" aria-pressed="' + (state.umask === preset.umask ? 'true' : 'false') + '">' +
        '<span class="preset-name">' + escapeHtml(preset.label) + '</span>' +
        '<span class="preset-summary">' + escapeHtml(preset.description) + '</span>' +
        '</button>';
    }).join('');

    syncInput(elements.umaskSimInput, engine.formatUmask(state.umask));
    elements.umaskSimFileOctal.value = creation.fileModeOctal;
    elements.umaskSimFileSymbolic.value = engine.modeToLsString(creation.fileMode, 'file');
    elements.umaskSimDirOctal.value = creation.directoryModeOctal;
    elements.umaskSimDirSymbolic.value = engine.modeToLsString(creation.directoryMode, 'directory');
    elements.umaskSimVerdict.textContent = verdict.text;
    elements.umaskSimVerdict.className = 'umask-sim-verdict verdict-' + verdict.level;
    elements.umaskSimCommand.textContent = 'umask ' + creation.umaskOctal;
  }

  function renderAccessMatrix(simulation) {
    elements.accessMatrixBody.innerHTML = simulation.access.map(function renderActor(row) {
      const cells = engine.ACTIONS.map(function renderAction(action) {
        const result = row.actions[action];
        const pillClass = result.allowed ? 'is-allowed' : 'is-denied';
        const actionLabel = engine.ACTION_LABELS[action];
        return '<td data-action="' + escapeHtml(actionLabel) + '"><span class="access-pill ' + pillClass + '">' + (result.allowed ? 'allowed' : 'denied') + '</span>' +
          '<span class="access-reason">' + escapeHtml(result.reason) + '</span></td>';
      }).join('');
      return '<tr><th scope="row">' + escapeHtml(row.label) + '</th>' + cells + '</tr>';
    }).join('');

    const ownerRead = simulation.access[1].actions.read.allowed;
    const groupRead = simulation.access[2].actions.read.allowed;
    const ownerExecute = simulation.access[1].actions.execute_or_traverse.allowed;
    const groupExecute = simulation.access[2].actions.execute_or_traverse.allowed;
    let explanation = 'POSIX class precedence is exact. An owner never falls through to group bits, and a group member never falls through to other bits.';
    if ((!ownerRead && groupRead) || (!ownerExecute && groupExecute)) {
      explanation = 'This mode demonstrates the owner-precedence trap. The group class has access that the owner does not, and POSIX does not widen owner access to match it.';
    }
    if (simulation.objectType === 'directory' && (simulation.mode & engine.STICKY_BIT) !== 0) {
      explanation += ' Sticky deletion is active, so child ownership decides deletion for non-owners.';
    }
    elements.accessExplanation.textContent = explanation;
  }

  function renderFindings(simulation) {
    if (simulation.findings.length === 0) {
      elements.findingsList.innerHTML = '<div class="empty-state">No findings in the built-in security ruleset.</div>';
    } else {
      elements.findingsList.innerHTML = simulation.findings.map(function renderFinding(finding) {
        return '<article class="finding-card">' +
          '<span class="severity-token severity-' + escapeHtml(finding.severity) + '">' + escapeHtml(finding.severity) + '</span>' +
          '<div><h3>' + escapeHtml(finding.title) + '</h3>' +
          '<p>' + escapeHtml(finding.detail) + '</p>' +
          '<p class="finding-remediation">' + escapeHtml(finding.remediation) + '</p></div>' +
          '</article>';
      }).join('');
    }

    elements.hardenButton.disabled = !simulation.hardening.changed;
    elements.hardenButton.textContent = simulation.hardening.changed ? 'Apply hardening' : 'Already hardened';
    elements.hardenButton.title = simulation.hardening.changed
      ? 'Set mode to ' + simulation.hardening.hardenedOctal
      : 'No automatic hardening change is available';
  }

  // The pasted listing stays in this tab only. It is never saved or exported.
  let auditRisks = [];
  let lastAuditResult = null;

  function countLabel(count, singular, plural) {
    return count + ' ' + (count === 1 ? singular : plural);
  }

  function resetRemediationPanel() {
    remediationState.plan = null;
    remediationState.auditRef = null;
    elements.remediationResults.hidden = true;
    elements.remediationDiffBody.textContent = '';
    elements.remediationScriptOutput.textContent = '';
    elements.remediationRollbackOutput.textContent = '';
    elements.remediationSummary.textContent = '';
    setError(elements.remediationError, '');
    elements.remediationBuildButton.disabled = auditRisks.length === 0;
  }

  function renderAudit() {
    const text = elements.auditInput.value;
    auditRisks = [];
    lastAuditResult = null;
    elements.auditRiskList.innerHTML = '';
    elements.auditSkippedList.innerHTML = '';
    elements.auditSkipped.hidden = true;
    elements.auditCopyAllButton.hidden = true;
    elements.auditResults.hidden = text.trim() === '';
    resetRemediationPanel();
    if (elements.auditResults.hidden) {
      elements.auditSummary.textContent = '';
      return;
    }

    let audit;
    try {
      audit = engine.auditLsListing(text);
    } catch (error) {
      elements.auditSummary.textContent = error.message;
      return;
    }

    auditRisks = audit.risks;
    lastAuditResult = audit;
    if (audit.checkedCount === 0) {
      elements.auditSummary.textContent = 'No files or directories found in this text.';
    } else {
      elements.auditSummary.textContent = audit.riskyCount === 0
        ? 'No risks found in ' + countLabel(audit.checkedCount, 'item', 'items') + ' checked.'
        : countLabel(audit.riskyCount, 'risky item', 'risky items') + ' out of ' + audit.checkedCount + ' checked.';
    }
    elements.auditCopyAllButton.hidden = audit.riskyCount === 0;
    elements.remediationBuildButton.disabled = audit.riskyCount === 0;

    elements.auditRiskList.innerHTML = audit.risks.map(function renderRisk(risk, index) {
      const reasons = risk.findings.map(function renderReason(finding) {
        return '<li><strong>' + escapeHtml(finding.title) + '.</strong> ' + escapeHtml(finding.detail) + '</li>';
      }).join('');
      return '<li class="finding-card">' +
        '<span class="severity-token severity-' + escapeHtml(risk.severity) + '">' + escapeHtml(risk.severity) + '</span>' +
        '<div class="audit-risk"><h3>' + risk.rank + '. ' + escapeHtml(risk.path) + '</h3>' +
        '<p class="audit-mode">' + escapeHtml(risk.ls) + ' ' + escapeHtml(risk.octal) + ' to ' + escapeHtml(risk.fixedOctal) + '</p>' +
        '<ul class="audit-reasons">' + reasons + '</ul>' +
        '<div class="command-card audit-command"><code>' + escapeHtml(risk.command) + '</code>' +
        '<button type="button" class="button button-secondary" data-audit-index="' + index + '" aria-label="Copy fix for ' + escapeHtml(risk.path) + '">Copy fix</button></div>' +
        '</div></li>';
    }).join('');

    elements.auditSkipped.hidden = audit.skipped.length === 0;
    elements.auditSkippedSummary.textContent = countLabel(audit.skipped.length, 'line', 'lines') + ' not audited';
    elements.auditSkippedList.innerHTML = audit.skipped.map(function renderSkipped(item) {
      return '<li>Line ' + item.line + ', ' + escapeHtml(item.reason) + '. <code>' + escapeHtml(item.text) + '</code></li>';
    }).join('');
  }

  function buildRemediation() {
    if (!lastAuditResult || lastAuditResult.risks.length === 0) {
      setError(elements.remediationError, 'Run a bulk audit with at least one risky item first.');
      return;
    }
    const dryRun = elements.remediationDryRunInput.checked;
    try {
      const plan = remediationEngine.planFromAudit(lastAuditResult, { dryRun });
      remediationState.plan = plan;
      remediationState.auditRef = lastAuditResult;
      renderRemediation(plan);
      setError(elements.remediationError, '');
      announce('Remediation scripts built for ' + countLabel(plan.changedCount, 'entry', 'entries') + '.');
    } catch (error) {
      setError(elements.remediationError, error.message);
    }
  }

  function renderRemediation(plan) {
    elements.remediationResults.hidden = false;
    elements.remediationSummary.textContent = plan.changedCount === 0
      ? 'All ' + countLabel(plan.totalCount, 'entry is', 'entries are') + ' already compliant.'
      : countLabel(plan.changedCount, 'entry', 'entries') + ' to remediate out of ' + plan.totalCount + ' flagged.';

    // Diff summary table built with createElement and textContent only.
    elements.remediationDiffBody.textContent = '';
    for (const row of plan.diffRows) {
      const tr = document.createElement('tr');

      const pathCell = document.createElement('td');
      const pathCode = document.createElement('code');
      pathCode.textContent = row.path;
      pathCell.appendChild(pathCode);
      tr.appendChild(pathCell);

      const severityCell = document.createElement('td');
      const severitySpan = document.createElement('span');
      severitySpan.className = 'severity-token severity-' + row.severity;
      severitySpan.textContent = row.severity;
      severityCell.appendChild(severitySpan);
      tr.appendChild(severityCell);

      const beforeCell = document.createElement('td');
      beforeCell.textContent = row.beforeOctal;
      tr.appendChild(beforeCell);

      const afterCell = document.createElement('td');
      afterCell.textContent = row.afterOctal;
      tr.appendChild(afterCell);

      elements.remediationDiffBody.appendChild(tr);
    }

    elements.remediationScriptOutput.textContent = plan.remediationScript;
    elements.remediationRollbackOutput.textContent = plan.rollbackScript;
  }

  function renderTheme() {
    document.documentElement.dataset.theme = state.theme;
    elements.themeToggle.textContent = state.theme === 'dark' ? 'Light mode' : 'Dark mode';
    elements.themeToggle.setAttribute('aria-pressed', state.theme === 'dark' ? 'true' : 'false');
    const themeColor = document.querySelector('meta[name="theme-color"]');
    if (themeColor) {
      themeColor.setAttribute('content', state.theme === 'dark' ? '#07110f' : '#eef5f1');
    }
  }

  function renderPrintSummary(simulation) {
    elements.printTarget.textContent = state.targetName;
    elements.printObjectType.textContent = state.objectType;
    elements.printOctal.textContent = simulation.octal;
    elements.printSymbolic.textContent = simulation.symbolic;
    elements.printLs.textContent = simulation.ls;
    elements.printBinary.textContent = engine.formatBinaryGroups(simulation.binary);

    const specialParts = [];
    if (simulation.classes.special.suid) specialParts.push('SUID');
    if (simulation.classes.special.sgid) specialParts.push('SGID');
    if (simulation.classes.special.sticky) specialParts.push('sticky');
    elements.printSpecial.textContent = specialParts.length > 0 ? specialParts.join(', ') : 'none';

    elements.printUmask.textContent = simulation.umask.umaskOctal;
    elements.printUmaskFile.textContent = simulation.umask.fileModeOctal;
    elements.printUmaskDir.textContent = simulation.umask.directoryModeOctal;

    // POSIX ACL effective rights summary from the ACL lab state.
    elements.printAclSummary.textContent = '';
    if (aclLabState.entries && aclLabState.entries.length > 0) {
      try {
        const aclSimulation = aclEngine.simulateAcl({
          entries: aclLabState.entries,
          targetName: aclLabState.targetName,
          groupOperation: null
        });
        for (const row of aclSimulation.effective) {
          const line = document.createElement('p');
          line.className = 'print-acl-entry';
          const clampedNote = row.clamped ? ' (clamped from ' + row.permsText + ')' : '';
          line.textContent = row.label + ': ' + row.effectiveText + clampedNote;
          if (row.clamped) line.classList.add('print-acl-clamped');
          elements.printAclSummary.appendChild(line);
        }
      } catch (error) {
        elements.printAclSummary.textContent = 'ACL entries unavailable.';
      }
    } else {
      elements.printAclSummary.textContent = 'No extended ACL entries configured.';
    }

    // Key risk findings.
    elements.printFindings.textContent = '';
    if (simulation.findings.length === 0) {
      elements.printFindings.textContent = 'No security findings in the built-in ruleset.';
    } else {
      for (const finding of simulation.findings) {
        const item = document.createElement('p');
        item.className = 'print-finding-item';
        const severity = document.createElement('span');
        severity.className = 'print-finding-severity';
        severity.textContent = finding.severity.toUpperCase() + ': ';
        item.appendChild(severity);
        item.appendChild(document.createTextNode(finding.title + '. ' + finding.remediation));
        elements.printFindings.appendChild(item);
      }
    }
  }

  function renderAll(options) {
    const settings = options || {};
    const focusSnapshot = captureFocusSnapshot();
    const simulation = engine.simulate(state);
    renderTheme();

    elements.octalReadout.value = simulation.octal;
    elements.lsPreview.value = simulation.ls;
    elements.binaryReadout.value = engine.formatBinaryGroups(simulation.binary);

    syncInput(elements.targetNameInput, state.targetName);
    syncInput(elements.octalInput, simulation.octal);
    syncInput(elements.umaskInput, engine.formatUmask(state.umask));
    syncInput(elements.symbolicInput, state.symbolic);

    const objectTypeInput = document.querySelector('input[name="objectType"][value="' + state.objectType + '"]');
    if (objectTypeInput) objectTypeInput.checked = true;
    elements.childOwnedInput.checked = state.childOwnedByActor;

    document.querySelectorAll('[data-bit-key]').forEach(function syncBitToggle(input) {
      const key = input.getAttribute('data-bit-key');
      const bit = simulation.bits.find(function findBit(candidate) { return candidate.key === key; });
      input.checked = Boolean(bit && bit.set);
    });

    const specialActive = simulation.classes.special.suid || simulation.classes.special.sgid || simulation.classes.special.sticky;
    elements.specialStateBadge.textContent = specialActive ? 'special bits active' : 'standard bits';
    elements.specialStateBadge.classList.toggle('is-hot', specialActive);

    elements.octalCommand.textContent = simulation.commands.octal;
    elements.symbolicCommand.textContent = simulation.commands.symbolic;

    renderPresetList();
    renderBitStrip(simulation);
    elements.newFileMode.value = simulation.umask.fileModeOctal;
    elements.newDirMode.value = simulation.umask.directoryModeOctal;
    elements.inverseUmask.value = simulation.umask.inverseUmaskOctal;
    renderUmaskDiagram(simulation.umask);
    renderUmaskSimulator(simulation);
    renderAccessMatrix(simulation);
    renderFindings(simulation);
    renderPathLab();
    renderAclLab();
    syncAttackLabStatus();
    renderPrintSummary(simulation);
    restoreFocusSnapshot(focusSnapshot);

    if (settings.message) {
      announce(settings.message);
    }
    saveState();
  }

  function updateModeFromBit(input) {
    const key = input.getAttribute('data-bit-key');
    const definition = engine.BIT_DEFINITIONS.find(function findDefinition(bit) { return bit.key === key; });
    if (!definition) return;
    state.mode = input.checked ? state.mode | definition.bit : state.mode & ~definition.bit;
    state.presetId = null;
    renderAll({ message: definition.label + (input.checked ? ' set.' : ' cleared.') });
  }

  function applySymbolicInput() {
    const text = elements.symbolicInput.value.trim();
    if (text === '') {
      setError(elements.formError, 'Enter at least one symbolic clause before applying.');
      return;
    }
    try {
      const before = state.mode;
      state.mode = engine.applySymbolicMode(state.mode, text, {
        objectType: state.objectType,
        umask: state.umask
      });
      state.symbolic = text;
      state.presetId = null;
      setError(elements.formError, '');
      renderAll({ message: 'Symbolic mode changed ' + engine.formatOctal(before) + ' to ' + engine.formatOctal(state.mode) + '.' });
      showToast('Symbolic clauses applied.');
    } catch (error) {
      setError(elements.formError, error.message);
      announce('Symbolic input rejected.');
    }
  }

  function restoreWorkspaceText(text) {
    try {
      const restored = engine.restoreWorkspace(text);
      assignRestoredState(restored);
      setError(elements.restoreError, '');
      renderAll({ message: 'Workspace restored.' });
      showToast('Workspace restored.');
    } catch (error) {
      setError(elements.restoreError, error.message);
      announce('Workspace restore rejected.');
    }
  }

  function toggleUmaskBit(index) {
    const shift = 8 - index;
    state.umask = state.umask ^ (1 << shift);
    state.presetId = null;
    renderAll({ message: 'umask changed to ' + engine.formatUmask(state.umask) + '.' });
  }

  function renderDiffPresets() {
    elements.diffPresetRow.textContent = '';
    for (const preset of DIFF_PRESETS) {
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'button button-quiet diff-preset-chip';
      button.textContent = preset.label;
      button.setAttribute('data-diff-preset', preset.command);
      elements.diffPresetRow.appendChild(button);
    }
  }

  function renderDiffBinaryStrip(diff) {
    elements.diffBinaryStrip.textContent = '';
    const beforeBits = diff.beforeBinary.split('');
    const afterBits = diff.afterBinary.split('');
    const bitDefs = engine.BIT_DEFINITIONS;

    for (let i = 0; i < 12; i += 1) {
      const cell = document.createElement('div');
      cell.className = 'diff-bit-cell';
      const before = beforeBits[i];
      const after = afterBits[i];
      if (before !== after) {
        cell.classList.add(after === '1' ? 'is-added' : 'is-removed');
      }
      const value = document.createElement('span');
      value.className = 'diff-bit-value';
      value.textContent = after;
      const label = document.createElement('span');
      label.className = 'diff-bit-label';
      label.textContent = bitDefs[i].key;
      const marker = document.createElement('span');
      marker.className = 'diff-bit-marker';
      marker.textContent = before !== after ? (after === '1' ? '+' : '-') : '';
      cell.appendChild(value);
      cell.appendChild(label);
      cell.appendChild(marker);
      elements.diffBinaryStrip.appendChild(cell);
    }
  }

  function renderDiffSteps(diff) {
    elements.diffStepsList.textContent = '';
    if (diff.steps.length === 0) return;
    for (const step of diff.steps) {
      const item = document.createElement('div');
      item.className = 'diff-step-item' + (step.changed ? ' is-changed' : '');
      const clause = document.createElement('code');
      clause.className = 'diff-step-clause';
      clause.textContent = step.clause;
      const transition = document.createElement('span');
      transition.className = 'diff-step-transition';
      transition.textContent = step.beforeOctal + ' -> ' + step.afterOctal;
      item.appendChild(clause);
      item.appendChild(transition);
      if (step.changed) {
        const bits = document.createElement('span');
        bits.className = 'diff-step-bits';
        const parts = [];
        if (step.addedBits !== 0) parts.push('+' + engine.formatOctal(step.addedBits));
        if (step.removedBits !== 0) parts.push('-' + engine.formatOctal(step.removedBits));
        bits.textContent = parts.join(' ');
        item.appendChild(bits);
      }
      elements.diffStepsList.appendChild(item);
    }
  }

  function renderDiffAccess(accessDelta) {
    elements.diffAccessList.textContent = '';
    if (!accessDelta.hasChanges) {
      const empty = document.createElement('p');
      empty.className = 'diff-empty-note';
      empty.textContent = 'No principal access changes.';
      elements.diffAccessList.appendChild(empty);
      return;
    }
    for (const delta of accessDelta.deltas) {
      const item = document.createElement('div');
      item.className = 'diff-access-item ' + (delta.gained ? 'is-gained' : 'is-lost');
      const actor = document.createElement('span');
      actor.className = 'diff-access-actor';
      actor.textContent = delta.actorLabel;
      const action = document.createElement('span');
      action.className = 'diff-access-action';
      action.textContent = delta.actionLabel;
      const change = document.createElement('span');
      change.className = 'diff-access-change';
      change.textContent = delta.gained ? 'gained' : 'lost';
      item.appendChild(actor);
      item.appendChild(action);
      item.appendChild(change);
      elements.diffAccessList.appendChild(item);
    }
  }

  function renderDiffSecurity(impact) {
    elements.diffSecurityList.textContent = '';
    const hasContent = impact.escalations.length > 0 || impact.introduced.length > 0 || impact.resolved.length > 0;
    if (!hasContent) {
      const empty = document.createElement('p');
      empty.className = 'diff-empty-note';
      empty.textContent = 'No security impact detected.';
      elements.diffSecurityList.appendChild(empty);
      return;
    }

    for (const esc of impact.escalations) {
      const item = document.createElement('div');
      item.className = 'diff-security-item severity-' + esc.severity;
      const badge = document.createElement('span');
      badge.className = 'severity-token severity-' + esc.severity;
      badge.textContent = esc.severity;
      const body = document.createElement('div');
      const title = document.createElement('strong');
      title.textContent = esc.title;
      const detail = document.createElement('p');
      detail.textContent = esc.detail;
      body.appendChild(title);
      body.appendChild(detail);
      item.appendChild(badge);
      item.appendChild(body);
      elements.diffSecurityList.appendChild(item);
    }

    for (const finding of impact.introduced) {
      const item = document.createElement('div');
      item.className = 'diff-security-item severity-' + finding.severity;
      const badge = document.createElement('span');
      badge.className = 'severity-token severity-' + finding.severity;
      badge.textContent = 'new ' + finding.severity;
      const body = document.createElement('div');
      const title = document.createElement('strong');
      title.textContent = finding.title;
      const detail = document.createElement('p');
      detail.textContent = finding.detail;
      body.appendChild(title);
      body.appendChild(detail);
      item.appendChild(badge);
      item.appendChild(body);
      elements.diffSecurityList.appendChild(item);
    }

    for (const finding of impact.resolved) {
      const item = document.createElement('div');
      item.className = 'diff-security-item is-resolved';
      const badge = document.createElement('span');
      badge.className = 'severity-token severity-info';
      badge.textContent = 'resolved';
      const body = document.createElement('div');
      const title = document.createElement('strong');
      title.textContent = finding.title;
      body.appendChild(title);
      item.appendChild(badge);
      item.appendChild(body);
      elements.diffSecurityList.appendChild(item);
    }
  }

  function renderPathLabPresets() {
    elements.pathLabPresetRow.textContent = '';
    for (const preset of engine.PATH_TRAVERSAL_PRESETS) {
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'preset-button path-lab-preset-button' + (pathLabState.presetId === preset.id ? ' is-active' : '');
      button.setAttribute('data-path-preset-id', preset.id);
      button.setAttribute('aria-pressed', pathLabState.presetId === preset.id ? 'true' : 'false');
      const name = document.createElement('span');
      name.className = 'preset-name';
      name.textContent = preset.title;
      const path = document.createElement('span');
      path.className = 'preset-mode';
      path.textContent = preset.path;
      const summary = document.createElement('span');
      summary.className = 'preset-summary';
      summary.textContent = preset.myth;
      button.appendChild(name);
      button.appendChild(path);
      button.appendChild(summary);
      elements.pathLabPresetRow.appendChild(button);
    }
  }

  function renderPathLabSegments() {
    elements.pathLabSegments.textContent = '';
    const preset = engine.pathTraversalPresetById(pathLabState.presetId);
    if (!preset || !pathLabState.segments) return;

    for (let index = 0; index < pathLabState.segments.length; index += 1) {
      const segment = pathLabState.segments[index];
      const isLeaf = index === pathLabState.segments.length - 1;
      const row = document.createElement('div');
      row.className = 'path-lab-segment-row';

      const label = document.createElement('label');
      label.className = 'path-lab-segment-label';
      label.setAttribute('for', 'pathSeg-' + index);
      const nameSpan = document.createElement('span');
      nameSpan.className = 'path-lab-segment-name';
      nameSpan.textContent = (isLeaf ? 'leaf: ' : 'dir: ') + segment.name;
      const typeSpan = document.createElement('span');
      typeSpan.className = 'path-lab-segment-type';
      typeSpan.textContent = isLeaf ? 'file' : 'directory';
      label.appendChild(nameSpan);
      label.appendChild(typeSpan);

      const input = document.createElement('input');
      input.id = 'pathSeg-' + index;
      input.className = 'code-input path-lab-segment-input';
      input.type = 'text';
      input.value = engine.formatOctal(segment.mode);
      input.setAttribute('inputmode', 'numeric');
      input.setAttribute('autocomplete', 'off');
      input.setAttribute('spellcheck', 'false');
      input.setAttribute('maxlength', '4');
      input.setAttribute('data-path-segment-index', String(index));
      input.setAttribute('aria-label', 'Octal mode for ' + segment.name);

      const lsSpan = document.createElement('span');
      lsSpan.className = 'path-lab-segment-ls';
      lsSpan.textContent = engine.modeToLsString(segment.mode, segment.objectType);

      row.appendChild(label);
      row.appendChild(input);
      row.appendChild(lsSpan);
      elements.pathLabSegments.appendChild(row);
    }
  }

  function pathStatusBadgeClass(status) {
    if (status === 'blocked') return 'path-badge-blocked';
    if (status === 'hijack-risk') return 'path-badge-hijack';
    if (status === 'exposed') return 'path-badge-exposed';
    return 'path-badge-pass';
  }

  function pathStatusLabel(status) {
    if (status === 'blocked') return 'BLOCKED';
    if (status === 'hijack-risk') return 'HIJACK RISK';
    if (status === 'exposed') return 'EXPOSED';
    return 'PASS';
  }

  function renderPathLabDiagram(result) {
    elements.pathLabDiagram.textContent = '';
    const SVG_NS = 'http' + '://www.w3.org/2000/svg';
    const segmentCount = result.segments.length;
    const nodeWidth = 140;
    const nodeHeight = 64;
    const gapX = 40;
    const badgeHeight = 22;
    const totalWidth = segmentCount * nodeWidth + (segmentCount - 1) * gapX + 40;
    const totalHeight = nodeHeight + badgeHeight + 80;

    const svg = document.createElementNS(SVG_NS, 'svg');
    svg.setAttribute('viewBox', '0 0 ' + totalWidth + ' ' + totalHeight);
    svg.setAttribute('role', 'group');
    svg.setAttribute('aria-label', 'Path traversal flow from root to leaf for ' + result.actorLabel);

    const defs = document.createElementNS(SVG_NS, 'defs');
    const marker = document.createElementNS(SVG_NS, 'marker');
    marker.setAttribute('id', 'path-arrowhead');
    marker.setAttribute('markerWidth', '8');
    marker.setAttribute('markerHeight', '8');
    marker.setAttribute('refX', '6');
    marker.setAttribute('refY', '3');
    marker.setAttribute('orient', 'auto');
    const markerPath = document.createElementNS(SVG_NS, 'path');
    markerPath.setAttribute('d', 'M0,0 L0,6 L7,3 z');
    markerPath.setAttribute('class', 'path-arrowhead');
    marker.appendChild(markerPath);
    defs.appendChild(marker);
    svg.appendChild(defs);

    for (let index = 0; index < segmentCount; index += 1) {
      const segment = result.segments[index];
      const isLeaf = index === segmentCount - 1;
      const x = 20 + index * (nodeWidth + gapX);
      const y = 30;

      let hopStatus = 'pass';
      let hopReason = '';
      if (isLeaf) {
        hopStatus = result.leaf.status;
        hopReason = result.leaf.reason;
      } else if (index < result.hops.length) {
        hopStatus = result.hops[index].status;
        hopReason = result.hops[index].reason;
      }

      if (isLeaf && result.hijack.status === 'hijack-risk') {
        hopStatus = 'hijack-risk';
        hopReason = result.hijack.reason;
      }

      const group = document.createElementNS(SVG_NS, 'g');
      group.setAttribute('class', 'path-lab-node');

      const rect = document.createElementNS(SVG_NS, 'rect');
      rect.setAttribute('x', String(x));
      rect.setAttribute('y', String(y));
      rect.setAttribute('width', String(nodeWidth));
      rect.setAttribute('height', String(nodeHeight));
      rect.setAttribute('rx', '8');
      rect.setAttribute('class', 'path-node-rect path-node-' + (isLeaf ? 'leaf' : 'dir') + ' path-node-' + hopStatus);
      group.appendChild(rect);

      const nameText = document.createElementNS(SVG_NS, 'text');
      nameText.setAttribute('x', String(x + nodeWidth / 2));
      nameText.setAttribute('y', String(y + 24));
      nameText.setAttribute('text-anchor', 'middle');
      nameText.setAttribute('class', 'path-node-name');
      nameText.textContent = segment.name.length > 18 ? segment.name.slice(0, 15) + '...' : segment.name;
      group.appendChild(nameText);

      const modeText = document.createElementNS(SVG_NS, 'text');
      modeText.setAttribute('x', String(x + nodeWidth / 2));
      modeText.setAttribute('y', String(y + 44));
      modeText.setAttribute('text-anchor', 'middle');
      modeText.setAttribute('class', 'path-node-mode');
      modeText.textContent = segment.octal + ' ' + segment.ls;
      group.appendChild(modeText);

      const badge = document.createElementNS(SVG_NS, 'g');
      badge.setAttribute('class', 'path-node-badge ' + pathStatusBadgeClass(hopStatus));
      const badgeRect = document.createElementNS(SVG_NS, 'rect');
      badgeRect.setAttribute('x', String(x));
      badgeRect.setAttribute('y', String(y + nodeHeight + 6));
      badgeRect.setAttribute('width', String(nodeWidth));
      badgeRect.setAttribute('height', String(badgeHeight));
      badgeRect.setAttribute('rx', '4');
      badge.appendChild(badgeRect);
      const badgeText = document.createElementNS(SVG_NS, 'text');
      badgeText.setAttribute('x', String(x + nodeWidth / 2));
      badgeText.setAttribute('y', String(y + nodeHeight + 6 + badgeHeight / 2 + 4));
      badgeText.setAttribute('text-anchor', 'middle');
      badgeText.setAttribute('class', 'path-badge-text');
      badgeText.textContent = pathStatusLabel(hopStatus);
      badge.appendChild(badgeText);
      group.appendChild(badge);

      const title = document.createElementNS(SVG_NS, 'title');
      title.textContent = segment.name + ' (' + segment.octal + '): ' + hopReason;
      group.appendChild(title);

      svg.appendChild(group);

      if (index < segmentCount - 1) {
        const arrow = document.createElementNS(SVG_NS, 'line');
        arrow.setAttribute('x1', String(x + nodeWidth));
        arrow.setAttribute('y1', String(y + nodeHeight / 2));
        arrow.setAttribute('x2', String(x + nodeWidth + gapX));
        arrow.setAttribute('y2', String(y + nodeHeight / 2));
        arrow.setAttribute('class', 'path-arrow');
        arrow.setAttribute('marker-end', 'url(#path-arrowhead)');
        svg.appendChild(arrow);
      }
    }

    elements.pathLabDiagram.appendChild(svg);
  }

  function renderPathLabSummary(result) {
    elements.pathLabSummary.textContent = '';
    const preset = engine.pathTraversalPresetById(pathLabState.presetId);

    const card = document.createElement('div');
    card.className = 'path-lab-summary-card path-summary-' + result.overall;

    const heading = document.createElement('h3');
    heading.className = 'path-lab-summary-heading';
    heading.textContent = result.actorLabel + ' accessing ' + (preset ? preset.path : 'path');
    card.appendChild(heading);

    const statusLine = document.createElement('p');
    statusLine.className = 'path-lab-summary-status';
    const badge = document.createElement('span');
    badge.className = 'path-summary-badge ' + pathStatusBadgeClass(result.overall);
    badge.textContent = pathStatusLabel(result.overall);
    statusLine.appendChild(badge);
    const statusText = document.createElement('span');
    statusText.textContent = ' ' + result.summary;
    statusLine.appendChild(statusText);
    card.appendChild(statusLine);

    if (preset) {
      const myth = document.createElement('p');
      myth.className = 'path-lab-myth';
      const mythLabel = document.createElement('strong');
      mythLabel.textContent = 'Myth: ';
      myth.appendChild(mythLabel);
      myth.appendChild(document.createTextNode(preset.myth));
      card.appendChild(myth);

      const lesson = document.createElement('p');
      lesson.className = 'path-lab-lesson';
      const lessonLabel = document.createElement('strong');
      lessonLabel.textContent = 'Reality: ';
      lesson.appendChild(lessonLabel);
      lesson.appendChild(document.createTextNode(preset.lesson));
      card.appendChild(lesson);
    }

    const leafDetails = document.createElement('p');
    leafDetails.className = 'path-lab-leaf-details';
    leafDetails.textContent = 'Leaf ' + result.leaf.name + ' (' + result.leaf.octal + '): reachable=' + result.leaf.reachable + ', read=' + result.leaf.read + ', write=' + result.leaf.write + ', execute=' + result.leaf.execute + (result.leaf.suid ? ', SUID' : '') + (result.leaf.sgid ? ', SGID' : '');
    card.appendChild(leafDetails);

    elements.pathLabSummary.appendChild(card);
  }

  function renderPathLabCommands() {
    elements.pathLabCommands.textContent = '';
    const preset = engine.pathTraversalPresetById(pathLabState.presetId);
    if (!preset || !pathLabState.segments) return;

    let commands;
    try {
      commands = engine.pathHardeningCommands(pathLabState.segments, preset.hardenedSegments);
    } catch (error) {
      return;
    }

    if (commands.length === 0) {
      const note = document.createElement('p');
      note.className = 'path-lab-commands-note';
      note.textContent = 'All segments already match the hardened modes.';
      elements.pathLabCommands.appendChild(note);
      elements.pathLabHardenButton.disabled = true;
      elements.pathLabHardenButton.textContent = 'Already Hardened';
      return;
    }

    elements.pathLabHardenButton.disabled = false;
    elements.pathLabHardenButton.textContent = 'Apply Hardened Fix';

    const heading = document.createElement('h3');
    heading.className = 'path-lab-commands-heading';
    heading.textContent = 'Hardening commands';
    elements.pathLabCommands.appendChild(heading);

    for (const cmd of commands) {
      const card = document.createElement('div');
      card.className = 'command-card path-lab-command-card';
      const code = document.createElement('code');
      code.textContent = cmd.octal;
      const copyBtn = document.createElement('button');
      copyBtn.type = 'button';
      copyBtn.className = 'button button-quiet';
      copyBtn.textContent = 'Copy';
      copyBtn.setAttribute('data-path-cmd', cmd.octal);
      copyBtn.setAttribute('aria-label', 'Copy command ' + cmd.octal);
      card.appendChild(code);
      card.appendChild(copyBtn);
      elements.pathLabCommands.appendChild(card);
    }
  }

  function renderPathLab() {
    if (!pathLabState.segments) return;
    let result;
    try {
      result = engine.evaluatePathTraversal(pathLabState.segments, pathLabState.actor);
    } catch (error) {
      setError(elements.pathLabError, error.message);
      return;
    }
    setError(elements.pathLabError, '');
    renderPathLabPresets();
    renderPathLabSegments();
    renderPathLabDiagram(result);
    renderPathLabSummary(result);
    renderPathLabCommands();
    elements.pathLabUndoButton.disabled = pathLabState.undoStack.length === 0;
    const actorInput = document.querySelector('input[name="pathLabActor"][value="' + pathLabState.actor + '"]');
    if (actorInput) actorInput.checked = true;
  }

  function simulateDiff() {
    const text = elements.diffCommandInput.value.trim();
    if (text === '') {
      setError(elements.diffError, 'Enter a chmod command or mode to simulate.');
      elements.diffResults.hidden = true;
      diffState.pendingResult = null;
      elements.diffApplyButton.disabled = true;
      return;
    }

    try {
      const diff = engine.computeClauseDiff(state.mode, text, {
        objectType: state.objectType,
        umask: state.umask
      });
      const accessDelta = engine.computeAccessDelta(diff.beforeMode, diff.afterMode, {
        objectType: state.objectType,
        childOwnedByActor: state.childOwnedByActor
      });
      const impact = engine.computeSecurityImpact(diff.beforeMode, diff.afterMode, {
        objectType: state.objectType,
        targetName: state.targetName
      });

      diffState.pendingResult = { diff, accessDelta, impact };
      setError(elements.diffError, '');
      elements.diffResults.hidden = false;

      elements.diffBeforeOctal.textContent = diff.beforeOctal;
      elements.diffBeforeLs.textContent = diff.beforeLs;
      elements.diffAfterOctal.textContent = diff.afterOctal;
      elements.diffAfterLs.textContent = diff.afterLs;

      renderDiffBinaryStrip(diff);
      renderDiffSteps(diff);
      renderDiffAccess(accessDelta);
      renderDiffSecurity(impact);

      elements.diffApplyButton.disabled = !diff.changed;
      announce('Diff simulated: ' + diff.beforeOctal + ' to ' + diff.afterOctal + '.');
    } catch (error) {
      setError(elements.diffError, error.message);
      elements.diffResults.hidden = true;
      diffState.pendingResult = null;
      elements.diffApplyButton.disabled = true;
      announce('Diff input rejected.');
    }
  }

  function applyDiffToWorkbench() {
    if (!diffState.pendingResult || !diffState.pendingResult.diff.changed) return;
    const { diff } = diffState.pendingResult;
    diffState.undoStack.push(state.mode);
    state.mode = diff.afterMode;
    state.presetId = null;
    elements.diffUndoButton.disabled = false;
    renderAll({ message: 'Applied ' + diff.beforeOctal + ' to ' + diff.afterOctal + '.' });
    showToast('Change applied. Undo available.');
    simulateDiff();
  }

  function undoDiff() {
    if (diffState.undoStack.length === 0) return;
    const previousMode = diffState.undoStack.pop();
    state.mode = previousMode;
    state.presetId = null;
    elements.diffUndoButton.disabled = diffState.undoStack.length === 0;
    renderAll({ message: 'Undone. Mode is now ' + engine.formatOctal(state.mode) + '.' });
    showToast('Change undone.');
    simulateDiff();
  }

  function renderAclPresetRow() {
    elements.aclPresetRow.textContent = '';
    for (const preset of aclEngine.ACL_PRESETS) {
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'preset-button acl-preset-button' + (aclLabState.presetId === preset.id ? ' is-active' : '');
      button.setAttribute('data-acl-preset-id', preset.id);
      button.setAttribute('aria-pressed', aclLabState.presetId === preset.id ? 'true' : 'false');
      const name = document.createElement('span');
      name.className = 'preset-name';
      name.textContent = preset.title;
      const target = document.createElement('span');
      target.className = 'preset-mode';
      target.textContent = preset.targetName;
      const summary = document.createElement('span');
      summary.className = 'preset-summary';
      summary.textContent = preset.description;
      button.appendChild(name);
      button.appendChild(target);
      button.appendChild(summary);
      elements.aclPresetRow.appendChild(button);
    }
  }

  function renderAclEntriesTable(simulation) {
    elements.aclEntriesTable.textContent = '';
    const table = document.createElement('table');
    table.className = 'acl-table';
    table.setAttribute('aria-label', 'ACL entries with effective rights');

    const thead = document.createElement('thead');
    const headRow = document.createElement('tr');
    for (const label of ['Entry', 'Perms', 'Masked', 'Effective', 'Status']) {
      const th = document.createElement('th');
      th.scope = 'col';
      th.textContent = label;
      headRow.appendChild(th);
    }
    thead.appendChild(headRow);
    table.appendChild(thead);

    const tbody = document.createElement('tbody');
    for (const row of simulation.effective) {
      const tr = document.createElement('tr');
      if (row.clamped) tr.className = 'acl-row-clamped';

      const entryCell = document.createElement('td');
      const entryCode = document.createElement('code');
      entryCode.textContent = row.label;
      entryCell.appendChild(entryCode);
      tr.appendChild(entryCell);

      const permsCell = document.createElement('td');
      permsCell.textContent = row.permsText;
      permsCell.className = 'acl-perms-cell';
      tr.appendChild(permsCell);

      const maskedCell = document.createElement('td');
      maskedCell.textContent = row.masked ? 'yes (' + row.maskPermsText + ')' : 'no';
      maskedCell.className = 'acl-masked-cell';
      tr.appendChild(maskedCell);

      const effectiveCell = document.createElement('td');
      effectiveCell.textContent = row.effectiveText;
      effectiveCell.className = 'acl-effective-cell' + (row.clamped ? ' is-clamped' : '');
      tr.appendChild(effectiveCell);

      const statusCell = document.createElement('td');
      if (row.clamped) {
        const badge = document.createElement('span');
        badge.className = 'acl-status-badge acl-status-clamped';
        badge.textContent = 'clamped -' + row.lostText.replace(/-/g, '');
        statusCell.appendChild(badge);
      } else if (row.masked) {
        const badge = document.createElement('span');
        badge.className = 'acl-status-badge acl-status-pass';
        badge.textContent = 'full';
        statusCell.appendChild(badge);
      } else {
        const badge = document.createElement('span');
        badge.className = 'acl-status-badge acl-status-direct';
        badge.textContent = 'direct';
        statusCell.appendChild(badge);
      }
      tr.appendChild(statusCell);

      tbody.appendChild(tr);
    }
    table.appendChild(tbody);
    elements.aclEntriesTable.appendChild(table);
  }

  function renderAclDiagram(simulation) {
    elements.aclDiagram.textContent = '';
    const SVG_NS = 'http' + '://www.w3.org/2000/svg';
    const rows = simulation.effective;
    const rowHeight = 52;
    const top = 50;
    const labelWidth = 180;
    const cellWidth = 70;
    const gap = 8;
    const maskColX = labelWidth + 3 * (cellWidth + gap) + 20;
    const effColX = maskColX + cellWidth + 40;
    const totalWidth = effColX + cellWidth + 20;
    const totalHeight = top + rows.length * rowHeight + 50;

    const svg = document.createElementNS(SVG_NS, 'svg');
    svg.setAttribute('viewBox', '0 0 ' + totalWidth + ' ' + totalHeight);
    svg.setAttribute('role', 'group');
    svg.setAttribute('aria-label', 'ACL mask filtering diagram showing how mask:: clamps named entries');

    // Column headers
    const headers = [
      { x: 12, label: 'ACL entry', anchor: 'start' },
      { x: labelWidth + cellWidth / 2, label: 'raw', anchor: 'middle' },
      { x: maskColX + cellWidth / 2, label: 'mask::', anchor: 'middle' },
      { x: effColX + cellWidth / 2, label: 'effective', anchor: 'middle' }
    ];
    for (const header of headers) {
      const text = document.createElementNS(SVG_NS, 'text');
      text.setAttribute('x', String(header.x));
      text.setAttribute('y', '22');
      text.setAttribute('text-anchor', header.anchor);
      text.setAttribute('class', 'acl-diagram-header');
      text.textContent = header.label;
      svg.appendChild(text);
    }

    // Mask ceiling line
    const mask = simulation.mask;
    if (mask) {
      const ceilingY = top - 8;
      const line = document.createElementNS(SVG_NS, 'line');
      line.setAttribute('x1', String(labelWidth - 8));
      line.setAttribute('y1', String(ceilingY));
      line.setAttribute('x2', String(totalWidth - 12));
      line.setAttribute('y2', String(ceilingY));
      line.setAttribute('class', 'acl-mask-ceiling-line');
      svg.appendChild(line);
      const ceilingLabel = document.createElementNS(SVG_NS, 'text');
      ceilingLabel.setAttribute('x', String(labelWidth - 8));
      ceilingLabel.setAttribute('y', String(ceilingY - 6));
      ceilingLabel.setAttribute('class', 'acl-mask-ceiling-label');
      ceilingLabel.textContent = 'mask:: ' + mask.text + ' ceiling';
      svg.appendChild(ceilingLabel);
    }

    for (let index = 0; index < rows.length; index += 1) {
      const row = rows[index];
      const y = top + index * rowHeight;
      const centerY = y + rowHeight / 2 + 5;

      // Entry label
      const label = document.createElementNS(SVG_NS, 'text');
      label.setAttribute('x', '12');
      label.setAttribute('y', String(centerY));
      label.setAttribute('class', 'acl-diagram-label');
      label.textContent = row.label;
      svg.appendChild(label);

      // Raw perms cell
      const rawRect = document.createElementNS(SVG_NS, 'rect');
      rawRect.setAttribute('x', String(labelWidth));
      rawRect.setAttribute('y', String(y + 6));
      rawRect.setAttribute('width', String(cellWidth));
      rawRect.setAttribute('height', String(rowHeight - 12));
      rawRect.setAttribute('rx', '6');
      rawRect.setAttribute('class', 'acl-diagram-cell acl-cell-raw');
      svg.appendChild(rawRect);
      const rawText = document.createElementNS(SVG_NS, 'text');
      rawText.setAttribute('x', String(labelWidth + cellWidth / 2));
      rawText.setAttribute('y', String(centerY));
      rawText.setAttribute('text-anchor', 'middle');
      rawText.setAttribute('class', 'acl-diagram-cell-text');
      rawText.textContent = row.permsText;
      svg.appendChild(rawText);

      // Mask filter cell (only for masked entries)
      if (row.masked) {
        const maskRect = document.createElementNS(SVG_NS, 'rect');
        maskRect.setAttribute('x', String(maskColX));
        maskRect.setAttribute('y', String(y + 6));
        maskRect.setAttribute('width', String(cellWidth));
        maskRect.setAttribute('height', String(rowHeight - 12));
        maskRect.setAttribute('rx', '6');
        maskRect.setAttribute('class', 'acl-diagram-cell acl-cell-mask');
        svg.appendChild(maskRect);
        const maskText = document.createElementNS(SVG_NS, 'text');
        maskText.setAttribute('x', String(maskColX + cellWidth / 2));
        maskText.setAttribute('y', String(centerY));
        maskText.setAttribute('text-anchor', 'middle');
        maskText.setAttribute('class', 'acl-diagram-cell-text');
        maskText.textContent = row.maskPermsText;
        svg.appendChild(maskText);

        // AND connector
        const andText = document.createElementNS(SVG_NS, 'text');
        andText.setAttribute('x', String(maskColX + cellWidth + 20));
        andText.setAttribute('y', String(centerY));
        andText.setAttribute('text-anchor', 'middle');
        andText.setAttribute('class', 'acl-diagram-and');
        andText.textContent = '&';
        svg.appendChild(andText);
      } else {
        const bypassText = document.createElementNS(SVG_NS, 'text');
        bypassText.setAttribute('x', String(maskColX + cellWidth / 2));
        bypassText.setAttribute('y', String(centerY));
        bypassText.setAttribute('text-anchor', 'middle');
        bypassText.setAttribute('class', 'acl-diagram-bypass');
        bypassText.textContent = 'bypass';
        svg.appendChild(bypassText);
      }

      // Effective perms cell
      const effRect = document.createElementNS(SVG_NS, 'rect');
      effRect.setAttribute('x', String(effColX));
      effRect.setAttribute('y', String(y + 6));
      effRect.setAttribute('width', String(cellWidth));
      effRect.setAttribute('height', String(rowHeight - 12));
      effRect.setAttribute('rx', '6');
      effRect.setAttribute('class', 'acl-diagram-cell ' + (row.clamped ? 'acl-cell-clamped' : 'acl-cell-effective'));
      svg.appendChild(effRect);
      const effText = document.createElementNS(SVG_NS, 'text');
      effText.setAttribute('x', String(effColX + cellWidth / 2));
      effText.setAttribute('y', String(centerY));
      effText.setAttribute('text-anchor', 'middle');
      effText.setAttribute('class', 'acl-diagram-cell-text' + (row.clamped ? ' acl-text-clamped' : ''));
      effText.textContent = row.effectiveText;
      svg.appendChild(effText);

      // Clamped indicator
      if (row.clamped) {
        const clampedNote = document.createElementNS(SVG_NS, 'text');
        clampedNote.setAttribute('x', String(effColX + cellWidth + 8));
        clampedNote.setAttribute('y', String(centerY));
        clampedNote.setAttribute('class', 'acl-diagram-clamped-note');
        clampedNote.textContent = 'lost ' + row.lostText;
        svg.appendChild(clampedNote);
      }
    }

    // Legend
    const legendY = totalHeight - 18;
    const legend = document.createElementNS(SVG_NS, 'text');
    legend.setAttribute('x', '12');
    legend.setAttribute('y', String(legendY));
    legend.setAttribute('class', 'acl-diagram-legend');
    legend.textContent = 'effective = raw & mask:: for named users, owning group, named groups. user:: and other:: bypass the mask.';
    svg.appendChild(legend);

    elements.aclDiagram.appendChild(svg);
  }

  function renderAclTrapResult(simulation) {
    elements.aclTrapResult.textContent = '';
    if (!simulation.trap) {
      if (aclLabState.groupOperation.trim() === '') {
        const note = document.createElement('p');
        note.className = 'acl-trap-note';
        note.textContent = 'Enter a group operation like g-w and click Simulate to see the mask-clamp trap.';
        elements.aclTrapResult.appendChild(note);
      }
      return;
    }

    const trap = simulation.trap;
    const card = document.createElement('div');
    card.className = 'acl-trap-card' + (trap.trapSprung ? ' acl-trap-sprung' : ' acl-trap-safe');

    const heading = document.createElement('h3');
    heading.className = 'acl-trap-heading';
    heading.textContent = trap.trapSprung ? 'Mask-Clamp Trap Sprung' : 'No Effective Rights Changed';
    card.appendChild(heading);

    const summary = document.createElement('p');
    summary.className = 'acl-trap-summary';
    summary.textContent = trap.summary;
    card.appendChild(summary);

    if (trap.clampedEntries.length > 0) {
      const list = document.createElement('ul');
      list.className = 'acl-trap-list';
      for (const entry of trap.clampedEntries) {
        const item = document.createElement('li');
        item.className = 'acl-trap-item';
        const label = document.createElement('code');
        label.textContent = entry.label;
        const change = document.createElement('span');
        change.textContent = ' ' + entry.beforeText + ' -> ' + entry.afterText +
          (entry.lostBits ? ' (lost ' + entry.lostText + ')' : '') +
          (entry.gainedBits ? ' (gained ' + entry.gainedText + ')' : '');
        item.appendChild(label);
        item.appendChild(change);
        list.appendChild(item);
      }
      card.appendChild(list);
    }

    elements.aclTrapResult.appendChild(card);
  }

  function renderAclLab() {
    if (!aclLabState.entries) return;
    let simulation;
    try {
      simulation = aclEngine.simulateAcl({
        entries: aclLabState.entries,
        targetName: aclLabState.targetName,
        groupOperation: aclLabState.groupOperation.trim() === '' ? null : aclLabState.groupOperation.trim()
      });
      aclLabState.trapResult = simulation.trap;
      setError(elements.aclError, '');
    } catch (error) {
      aclLabState.trapResult = null;
      elements.aclTrapResult.textContent = '';
      setError(elements.aclError, error.message);
      return;
    }

    renderAclPresetRow();
    renderAclEntriesTable(simulation);
    renderAclDiagram(simulation);
    renderAclTrapResult(simulation);

    syncInput(elements.aclTargetInput, aclLabState.targetName);
    syncInput(elements.aclGroupOpInput, aclLabState.groupOperation);

    elements.aclGetfaclOutput.textContent = simulation.getfacl;
    elements.aclSetfaclOutput.textContent = simulation.setfaclSet;
  }

  function wireEvents() {
    window.addEventListener('resize', function onWindowResize() {
      clearTimeout(wireEvents.resizeTimer);
      wireEvents.resizeTimer = setTimeout(function renderAfterResize() {
        renderAll();
      }, 140);
    });

    elements.themeToggle.addEventListener('click', function toggleTheme() {
      state.theme = state.theme === 'dark' ? 'light' : 'dark';
      renderAll({ message: state.theme + ' theme active.' });
    });

    document.querySelectorAll('[data-bit-key]').forEach(function bindBit(input) {
      input.addEventListener('change', function onBitChange() {
        updateModeFromBit(input);
      });
    });

    document.querySelectorAll('input[name="objectType"]').forEach(function bindObjectType(input) {
      input.addEventListener('change', function onObjectTypeChange() {
        if (!input.checked) return;
        state.objectType = input.value;
        renderAll({ message: 'Object type is now ' + state.objectType + '.' });
      });
    });

    elements.targetNameInput.addEventListener('input', function onTargetInput() {
      state.targetName = elements.targetNameInput.value.slice(0, 240) || 'path';
      state.presetId = null;
      renderAll();
    });

    elements.octalInput.addEventListener('input', function onOctalInput() {
      const text = elements.octalInput.value.trim();
      try {
        state.mode = engine.parseOctalMode(text, 'octal mode');
        state.presetId = null;
        setError(elements.formError, '');
        renderAll({ message: 'Octal mode is now ' + engine.formatOctal(state.mode) + '.' });
      } catch (error) {
        setError(elements.formError, error.message);
      }
    });

    elements.umaskInput.addEventListener('input', function onUmaskInput() {
      const text = elements.umaskInput.value.trim();
      try {
        state.umask = engine.parseUmask(text);
        state.presetId = null;
        setError(elements.formError, '');
        renderAll({ message: 'umask is now ' + engine.formatUmask(state.umask) + '.' });
      } catch (error) {
        setError(elements.formError, error.message);
      }
    });

    elements.applySymbolicButton.addEventListener('click', applySymbolicInput);
    elements.symbolicInput.addEventListener('keydown', function onSymbolicKeydown(event) {
      if (event.key === 'Enter') {
        event.preventDefault();
        applySymbolicInput();
      }
    });

    elements.copyOctalCommand.addEventListener('click', function copyOctal() {
      copyText(elements.octalCommand.textContent, 'Octal chmod command copied.');
    });
    elements.copySymbolicCommand.addEventListener('click', function copySymbolic() {
      copyText(elements.symbolicCommand.textContent, 'Symbolic chmod command copied.');
    });

    elements.presetList.addEventListener('click', function onPresetClick(event) {
      const button = event.target.closest('[data-preset-id]');
      if (!button) return;
      const preset = engine.presetById(button.getAttribute('data-preset-id'));
      if (!preset) return;
      state.mode = preset.mode;
      state.objectType = preset.objectType;
      state.umask = preset.umask;
      state.targetName = preset.targetName;
      state.symbolic = '';
      state.childOwnedByActor = false;
      state.presetId = preset.id;
      elements.symbolicInput.value = '';
      renderAll({ message: preset.title + ' preset loaded.' });
      showToast(preset.title + ' loaded.');
    });

    elements.cycleUmaskButton.addEventListener('click', function cycleUmask() {
      const currentIndex = UMASK_EXAMPLES.indexOf(state.umask);
      const next = UMASK_EXAMPLES[(currentIndex + 1) % UMASK_EXAMPLES.length];
      state.umask = next;
      state.presetId = null;
      elements.cycleUmaskButton.textContent = 'Try ' + engine.formatUmask(UMASK_EXAMPLES[(UMASK_EXAMPLES.indexOf(next) + 1) % UMASK_EXAMPLES.length]);
      renderAll({ message: 'umask example ' + engine.formatUmask(next) + ' loaded.' });
    });

    elements.umaskDiagram.addEventListener('click', function onUmaskClick(event) {
      const bitElement = event.target.closest('[data-umask-bit]');
      if (!bitElement) return;
      toggleUmaskBit(Number(bitElement.getAttribute('data-umask-bit')));
    });

    elements.umaskDiagram.addEventListener('keydown', function onUmaskKeydown(event) {
      if (event.key !== 'Enter' && event.key !== ' ') return;
      const bitElement = event.target.closest('[data-umask-bit]');
      if (!bitElement) return;
      event.preventDefault();
      toggleUmaskBit(Number(bitElement.getAttribute('data-umask-bit')));
    });

    elements.umaskPresetRow.addEventListener('click', function onUmaskPresetClick(event) {
      const button = event.target.closest('[data-umask-preset-id]');
      if (!button) return;
      const preset = engine.umaskPresetById(button.getAttribute('data-umask-preset-id'));
      if (!preset) return;
      state.umask = preset.umask;
      state.presetId = null;
      setError(elements.umaskSimError, '');
      renderAll({ message: 'umask preset ' + preset.label + ' loaded.' });
      showToast('umask ' + engine.formatUmask(preset.umask) + ' applied.');
    });

    elements.umaskSimInput.addEventListener('input', function onUmaskSimInput() {
      const text = elements.umaskSimInput.value.trim();
      try {
        state.umask = engine.parseUmask(text);
        state.presetId = null;
        setError(elements.umaskSimError, '');
        renderAll({ message: 'umask is now ' + engine.formatUmask(state.umask) + '.' });
      } catch (error) {
        setError(elements.umaskSimError, error.message);
      }
    });

    elements.copyUmaskSimCommand.addEventListener('click', function copyUmaskCommand() {
      copyText(elements.umaskSimCommand.textContent, 'umask command copied.');
    });

    elements.copyShareLinkButton.addEventListener('click', function copyShareLink() {
      const hash = engine.encodeShareHash(state.mode, state.umask, {
        objectType: state.objectType,
        targetName: state.targetName,
        childOwnedByActor: state.childOwnedByActor
      });
      const url = window.location.origin + window.location.pathname + hash;
      copyText(url, 'Shareable link copied.');
    });

    elements.childOwnedInput.addEventListener('change', function onChildOwnedChange() {
      state.childOwnedByActor = elements.childOwnedInput.checked;
      renderAll({ message: 'Child ownership simulation updated.' });
    });

    elements.hardenButton.addEventListener('click', function applyHardening() {
      const plan = engine.hardeningPlan(state.mode, state);
      if (!plan.changed) return;
      state.mode = plan.hardenedMode;
      state.presetId = null;
      renderAll({ message: 'Hardened mode is now ' + plan.hardenedOctal + '.' });
      showToast('Hardening applied as ' + plan.hardenedOctal + '.');
    });

    elements.auditInput.addEventListener('input', renderAudit);
    elements.auditExampleButton.addEventListener('click', function loadAuditExample() {
      elements.auditInput.value = AUDIT_EXAMPLE;
      renderAudit();
    });
    elements.auditClearButton.addEventListener('click', function clearAudit() {
      elements.auditInput.value = '';
      renderAudit();
      elements.auditInput.focus();
    });
    elements.auditRiskList.addEventListener('click', function onCopyFix(event) {
      const button = event.target.closest('[data-audit-index]');
      const risk = button && auditRisks[Number(button.getAttribute('data-audit-index'))];
      if (risk) copyText(risk.command, 'Fix command copied.');
    });
    elements.auditCopyAllButton.addEventListener('click', function copyAllFixes() {
      copyText(auditRisks.map(function toCommand(risk) { return risk.command; }).join('\n'), 'All fix commands copied.');
    });

    elements.downloadCsvButton.addEventListener('click', function downloadCsv() {
      downloadText('chmodmap-' + engine.formatOctal(state.mode) + '.csv', engine.generateCsvReport(state), 'text/csv;charset=utf-8');
      showToast('CSV report downloaded.');
    });

    elements.downloadMarkdownButton.addEventListener('click', function downloadMarkdown() {
      downloadText('chmodmap-' + engine.formatOctal(state.mode) + '.md', engine.generateMarkdownBrief(state), 'text/markdown;charset=utf-8');
      showToast('Markdown brief downloaded.');
    });

    elements.downloadJsonButton.addEventListener('click', function downloadJson() {
      downloadText('chmodmap-workspace.json', engine.serializeWorkspace(state), 'application/json;charset=utf-8');
      showToast('Workspace JSON downloaded.');
    });

    elements.copyJsonButton.addEventListener('click', function copyJson() {
      copyText(engine.serializeWorkspace(state), 'Workspace JSON copied.');
    });

    elements.restoreTextButton.addEventListener('click', function restorePasted() {
      restoreWorkspaceText(elements.restoreText.value);
    });

    elements.restoreFileButton.addEventListener('click', function chooseRestoreFile() {
      elements.restoreFileInput.click();
    });

    elements.restoreFileInput.addEventListener('change', function restoreFile() {
      const file = elements.restoreFileInput.files && elements.restoreFileInput.files[0];
      if (!file) return;
      file.text().then(function onText(text) {
        elements.restoreText.value = text;
        restoreWorkspaceText(text);
      }).catch(function onReadError() {
        setError(elements.restoreError, 'Could not read the selected JSON file.');
      }).finally(function resetInput() {
        elements.restoreFileInput.value = '';
      });
    });

    elements.diffSimulateButton.addEventListener('click', simulateDiff);
    elements.diffCommandInput.addEventListener('keydown', function onDiffKeydown(event) {
      if (event.key === 'Enter') {
        event.preventDefault();
        simulateDiff();
      }
    });
    elements.diffCommandInput.addEventListener('input', function onDiffInput() {
      if (elements.diffCommandInput.value.trim() === '') {
        elements.diffResults.hidden = true;
        diffState.pendingResult = null;
        elements.diffApplyButton.disabled = true;
        setError(elements.diffError, '');
      }
    });
    elements.diffPresetRow.addEventListener('click', function onDiffPresetClick(event) {
      const button = event.target.closest('[data-diff-preset]');
      if (!button) return;
      elements.diffCommandInput.value = button.getAttribute('data-diff-preset');
      simulateDiff();
    });
    elements.diffApplyButton.addEventListener('click', applyDiffToWorkbench);
    elements.diffUndoButton.addEventListener('click', undoDiff);

    elements.pathLabPresetRow.addEventListener('click', function onPathPresetClick(event) {
      const button = event.target.closest('[data-path-preset-id]');
      if (!button) return;
      const presetId = button.getAttribute('data-path-preset-id');
      const preset = engine.pathTraversalPresetById(presetId);
      if (!preset) return;
      pathLabState.presetId = presetId;
      resetPathLabSegments();
      renderPathLab();
      announce(preset.title + ' loaded.');
      showToast(preset.title + ' loaded.');
    });

    document.querySelectorAll('input[name="pathLabActor"]').forEach(function bindPathActor(input) {
      input.addEventListener('change', function onPathActorChange() {
        if (!input.checked) return;
        pathLabState.actor = input.value;
        renderPathLab();
        announce('Acting principal is now ' + input.value + '.');
      });
    });

    elements.pathLabSegments.addEventListener('input', function onPathSegmentInput(event) {
      const input = event.target.closest('[data-path-segment-index]');
      if (!input) return;
      const index = Number(input.getAttribute('data-path-segment-index'));
      const text = input.value.trim();
      try {
        const mode = engine.parseOctalMode(text, 'segment mode');
        pathLabState.segments[index].mode = mode;
        pathLabState.hardenedApplied = false;
        setError(elements.pathLabError, '');
        renderPathLab();
      } catch (error) {
        setError(elements.pathLabError, error.message);
      }
    });

    elements.pathLabHardenButton.addEventListener('click', function applyPathHardening() {
      const preset = engine.pathTraversalPresetById(pathLabState.presetId);
      if (!preset || !pathLabState.segments) return;
      pathLabState.undoStack.push(pathLabState.segments.map(function copySegment(segment) {
        return { name: segment.name, mode: segment.mode, objectType: segment.objectType };
      }));
      pathLabState.segments = preset.hardenedSegments.map(function copySegment(segment) {
        return { name: segment.name, mode: segment.mode, objectType: segment.objectType };
      });
      pathLabState.hardenedApplied = true;
      renderPathLab();
      announce('Hardened fix applied.');
      showToast('Hardened fix applied. Undo available.');
    });

    elements.pathLabUndoButton.addEventListener('click', function undoPathHardening() {
      if (pathLabState.undoStack.length === 0) return;
      pathLabState.segments = pathLabState.undoStack.pop();
      pathLabState.hardenedApplied = false;
      renderPathLab();
      announce('Hardened fix undone.');
      showToast('Hardened fix undone.');
    });

    elements.pathLabCommands.addEventListener('click', function onPathCmdCopy(event) {
      const button = event.target.closest('[data-path-cmd]');
      if (!button) return;
      copyText(button.getAttribute('data-path-cmd'), 'Command copied.');
    });

    elements.aclPresetRow.addEventListener('click', function onAclPresetClick(event) {
      const button = event.target.closest('[data-acl-preset-id]');
      if (!button) return;
      const presetId = button.getAttribute('data-acl-preset-id');
      const preset = aclEngine.aclPresetById(presetId);
      if (!preset) return;
      aclLabState.presetId = presetId;
      resetAclLabEntries();
      renderAclLab();
      announce(preset.title + ' loaded.');
      showToast(preset.title + ' loaded.');
    });

    elements.aclTargetInput.addEventListener('input', function onAclTargetInput() {
      aclLabState.targetName = elements.aclTargetInput.value.slice(0, 240) || 'path';
      renderAclLab();
    });

    elements.aclGroupOpInput.addEventListener('input', function onAclGroupOpInput() {
      aclLabState.groupOperation = elements.aclGroupOpInput.value.slice(0, 8);
    });

    elements.aclGroupOpInput.addEventListener('keydown', function onAclGroupOpKeydown(event) {
      if (event.key === 'Enter') {
        event.preventDefault();
        aclLabState.groupOperation = elements.aclGroupOpInput.value.slice(0, 8);
        renderAclLab();
      }
    });

    elements.aclSimulateTrapButton.addEventListener('click', function onAclSimulateTrap() {
      aclLabState.groupOperation = elements.aclGroupOpInput.value.slice(0, 8);
      renderAclLab();
      if (aclLabState.trapResult) {
        announce(aclLabState.trapResult.trapSprung ? 'Mask-clamp trap sprung.' : 'No effective rights changed.');
      }
    });

    elements.aclCopyGetfacl.addEventListener('click', function onAclCopyGetfacl() {
      copyText(elements.aclGetfaclOutput.textContent, 'getfacl output copied.');
    });

    elements.aclCopySetfacl.addEventListener('click', function onAclCopySetfacl() {
      copyText(elements.aclSetfaclOutput.textContent, 'setfacl command copied.');
    });

    elements.remediationBuildButton.addEventListener('click', function onRemediationBuild() {
      buildRemediation();
    });

    elements.remediationDryRunInput.addEventListener('change', function onRemediationDryRunChange() {
      if (remediationState.plan) {
        buildRemediation();
      }
    });

    elements.remediationCopyScriptButton.addEventListener('click', function onRemediationCopyScript() {
      copyText(elements.remediationScriptOutput.textContent, 'Remediation script copied.');
    });

    elements.remediationCopyRollbackButton.addEventListener('click', function onRemediationCopyRollback() {
      copyText(elements.remediationRollbackOutput.textContent, 'Rollback script copied.');
    });

    elements.remediationDownloadCsvButton.addEventListener('click', function onRemediationDownloadCsv() {
      if (!remediationState.plan) return;
      downloadText('chmodmap-remediation.csv', remediationState.plan.csvExport, 'text/csv;charset=utf-8');
      showToast('Remediation CSV downloaded.');
    });
  }

  // Attack-Path Lab: every value shown here comes from attackLabEngine, which
  // composes the chmod, ACL, and remediation engines.
  const attackLabState = {
    scenarioId: attackLabEngine.SCENARIOS[0].id
  };

  function makeElement(tagName, className, text) {
    const element = document.createElement(tagName);
    if (className) element.className = className;
    if (text !== undefined) element.textContent = text;
    return element;
  }

  function renderAttackScenarioRow() {
    elements.attackLabScenarioRow.textContent = '';
    for (const scenario of attackLabEngine.SCENARIOS) {
      const button = makeElement('button', 'preset-button attack-scenario-button');
      button.type = 'button';
      button.setAttribute('data-attack-scenario-id', scenario.id);
      button.appendChild(makeElement('span', 'preset-name', scenario.title));
      button.appendChild(makeElement('span', 'preset-mode', scenario.badge));
      button.appendChild(makeElement('span', 'preset-summary', scenario.summary));
      elements.attackLabScenarioRow.appendChild(button);
    }
  }

  // Draws one mode as ten ls -l cells. Bits the fix clears are marked in both
  // the before and the after card, with a shape as well as a color.
  function attackModeStrip(row, hardened) {
    const CELL_KEYS = [null, 'ur', 'uw', 'ux', 'gr', 'gw', 'gx', 'or', 'ow', 'ox'];
    const SPECIAL_CELLS = { ux: 'suid', gx: 'sgid', ox: 'sticky' };
    const ls = hardened ? row.afterLs : row.beforeLs;
    const strip = makeElement('div', 'attack-mode-strip');
    strip.setAttribute('aria-hidden', 'true');
    CELL_KEYS.forEach(function addCell(key, index) {
      const cleared = key !== null && (row.clearedKeys.includes(key) || row.clearedKeys.includes(SPECIAL_CELLS[key]));
      const stateClass = cleared ? (hardened ? ' is-closed' : ' is-risky') : '';
      strip.appendChild(makeElement('span', 'attack-mode-cell' + stateClass, ls[index]));
    });
    return strip;
  }

  function attackObjectCard(row, hardened) {
    const card = makeElement('div', 'attack-object');
    card.appendChild(makeElement('code', 'attack-object-path', row.path));
    card.appendChild(makeElement('span', 'attack-object-mode', (hardened ? row.afterOctal : row.beforeOctal) + ' ' + (hardened ? row.afterLs : row.beforeLs)));
    card.appendChild(attackModeStrip(row, hardened));
    if (hardened) {
      const labels = engine.BIT_DEFINITIONS.filter(function wasCleared(definition) {
        return row.clearedKeys.includes(definition.key);
      }).map(function toLabel(definition) { return definition.label; });
      card.appendChild(makeElement('p', 'attack-cleared', 'Cleared: ' + labels.join(', ')));
    }
    return card;
  }

  // Prints getfacl output unchanged and marks the lines the other state lacks.
  function attackGetfacl(text, otherText, hardened) {
    const otherLines = otherText.split('\n');
    const output = makeElement('pre', 'attack-getfacl');
    text.split('\n').forEach(function addLine(line, index) {
      if (index > 0) output.appendChild(document.createTextNode('\n'));
      const changed = !otherLines.includes(line);
      output.appendChild(makeElement('span', changed ? (hardened ? 'is-closed' : 'is-risky') : '', line));
    });
    return output;
  }

  function attackStateCard(evaluation, phase, title) {
    const result = evaluation[phase];
    const hardened = phase === 'hardened';
    const card = makeElement('li', 'attack-card attack-card-' + phase);
    card.setAttribute('data-attack-phase', phase);
    card.appendChild(makeElement('h3', 'attack-card-title', title));
    // A blocked attacker is the good outcome here, so the hardened badge is green.
    if (hardened) card.appendChild(makeElement('span', 'path-summary-badge path-badge-pass', result.verdict.label));
    for (const row of evaluation.objects) {
      card.appendChild(attackObjectCard(row, hardened));
    }
    if (evaluation.scenario.kind === 'umask') {
      card.appendChild(makeElement('p', 'attack-umask', 'umask ' + result.creation.umaskOctal + ' creates files at ' + result.creation.fileModeOctal + ' and folders at ' + result.creation.directoryModeOctal + '.'));
    }
    if (result.acl) {
      card.appendChild(attackGetfacl(result.acl.getfacl, evaluation[hardened ? 'vulnerable' : 'hardened'].acl.getfacl, hardened));
    }
    return card;
  }

  function attackExploitCard(evaluation) {
    const card = makeElement('li', 'attack-card attack-card-exploit');
    card.appendChild(makeElement('h3', 'attack-card-title', '2. Exploitation step'));
    card.appendChild(makeElement('span', 'path-summary-badge ' + pathStatusBadgeClass(evaluation.vulnerable.verdict.status), evaluation.vulnerable.verdict.label));
    const list = makeElement('ol', 'attack-trace');
    for (const step of evaluation.scenario.attackSteps) {
      list.appendChild(makeElement('li', '', step));
    }
    card.appendChild(list);
    card.appendChild(makeElement('p', 'attack-reason', 'Engine result: ' + evaluation.vulnerable.reason));
    return card;
  }

  function attackResultCell(columnName, check) {
    const cell = document.createElement('td');
    cell.setAttribute('data-column', columnName);
    cell.appendChild(makeElement('span', 'acl-status-badge ' + (check.passed ? 'acl-status-pass' : 'acl-status-clamped'), check.passed ? 'Pass' : 'Fail'));
    return cell;
  }

  function renderAttackChecks(evaluation) {
    elements.attackLabCheckBody.textContent = '';
    evaluation.vulnerable.checks.forEach(function addRow(check, index) {
      const row = document.createElement('tr');
      const heading = makeElement('th', '', check.label);
      heading.setAttribute('scope', 'row');
      row.appendChild(heading);
      row.appendChild(attackResultCell('Before', check));
      row.appendChild(attackResultCell('After', evaluation.hardened.checks[index]));
      elements.attackLabCheckBody.appendChild(row);
    });
  }

  function renderAttackFixes(evaluation) {
    elements.attackLabFixes.textContent = '';
    evaluation.fixes.forEach(function addFix(fix, index) {
      const card = makeElement('div', 'command-card attack-fix-card');
      card.appendChild(makeElement('h3', 'attack-fix-title', fix.title));
      card.appendChild(makeElement('pre', 'attack-fix-text', fix.text));
      const copyButton = makeElement('button', 'button button-quiet', 'Copy');
      copyButton.type = 'button';
      copyButton.setAttribute('data-attack-fix-index', String(index));
      copyButton.setAttribute('aria-label', 'Copy commands, ' + fix.title);
      card.appendChild(copyButton);
      elements.attackLabFixes.appendChild(card);
    });
  }

  // Compares the live workbench with a scenario phase, so the lab never claims a
  // state is loaded after the visitor has edited it somewhere else on the page.
  function attackPhaseIsLive(result) {
    if (result.workbench) {
      return state.mode === result.workbench.mode &&
        state.objectType === result.workbench.objectType &&
        state.umask === result.workbench.umask &&
        state.targetName === result.workbench.targetName;
    }
    return aclLabState.targetName === result.aclLab.targetName &&
      aclLabState.groupOperation.trim() === result.aclLab.groupOperation &&
      aclEngine.formatAclLines(aclLabState.entries).join('\n') === aclEngine.formatAclLines(result.aclLab.entries).join('\n');
  }

  function syncAttackLabStatus() {
    const vulnerable = attackLabEngine.evaluatePhase(attackLabState.scenarioId, 'vulnerable');
    const hardened = attackLabEngine.evaluatePhase(attackLabState.scenarioId, 'hardened');
    const livePhase = attackPhaseIsLive(vulnerable) ? 'vulnerable' : attackPhaseIsLive(hardened) ? 'hardened' : null;
    const live = livePhase === 'hardened' ? hardened : vulnerable;

    elements.attackLabLoadButton.setAttribute('aria-pressed', livePhase === 'vulnerable' ? 'true' : 'false');
    elements.attackLabFixButton.setAttribute('aria-pressed', livePhase === 'hardened' ? 'true' : 'false');
    elements.attackLabViewLink.setAttribute('href', vulnerable.workbench ? '#modePanel' : '#aclLabPanel');
    elements.attackLabViewLink.textContent = vulnerable.workbench ? 'See it in the workbench' : 'See it in the ACL Lab';
    elements.attackLabDiagram.querySelectorAll('[data-attack-phase]').forEach(function markLive(card) {
      card.classList.toggle('is-live', card.getAttribute('data-attack-phase') === livePhase);
    });

    let message = 'Not loaded. The rest of the workbench is unchanged.';
    if (livePhase !== null) {
      message = (livePhase === 'vulnerable' ? 'Vulnerable state is live. ' : 'Fix is live. ') + (live.workbench
        ? 'The workbench now shows ' + engine.formatOctal(state.mode) + ' on ' + state.targetName + ' with umask ' + engine.formatUmask(state.umask) + '.'
        : 'The ACL Lab now shows mask::' + aclEngine.formatPermText(aclEngine.findMask(live.acl.entries).perms) + ' on ' + aclLabState.targetName + '.');
    }
    elements.attackLabStatus.textContent = message;
    elements.attackLabStatus.classList.toggle('is-vulnerable', livePhase === 'vulnerable');
    elements.attackLabStatus.classList.toggle('is-hardened', livePhase === 'hardened');
  }

  function renderAttackLab() {
    const evaluation = attackLabEngine.evaluateScenario(attackLabState.scenarioId);
    elements.attackLabScenarioRow.querySelectorAll('[data-attack-scenario-id]').forEach(function markActive(button) {
      const active = button.getAttribute('data-attack-scenario-id') === attackLabState.scenarioId;
      button.classList.toggle('is-active', active);
      button.setAttribute('aria-pressed', active ? 'true' : 'false');
    });

    elements.attackLabDiagram.textContent = '';
    elements.attackLabDiagram.appendChild(attackStateCard(evaluation, 'vulnerable', '1. Current bits'));
    elements.attackLabDiagram.appendChild(attackExploitCard(evaluation));
    elements.attackLabDiagram.appendChild(attackStateCard(evaluation, 'hardened', '3. Hardened bits'));

    renderAttackChecks(evaluation);
    renderAttackFixes(evaluation);
    elements.attackLabNotes.textContent = '';
    for (const note of evaluation.scenario.notes) {
      elements.attackLabNotes.appendChild(makeElement('li', '', note));
    }
    syncAttackLabStatus();
  }

  function applyAttackPhase(phase) {
    const result = attackLabEngine.evaluatePhase(attackLabState.scenarioId, phase);
    if (result.workbench) {
      state.mode = result.workbench.mode;
      state.objectType = result.workbench.objectType;
      state.umask = result.workbench.umask;
      state.targetName = result.workbench.targetName;
      state.symbolic = '';
      state.childOwnedByActor = false;
      state.presetId = null;
      elements.symbolicInput.value = '';
      setError(elements.formError, '');
      setError(elements.umaskSimError, '');
    } else {
      aclLabState.presetId = null;
      aclLabState.entries = result.aclLab.entries.map(function copyEntry(entry) {
        return { tag: entry.tag, qualifier: entry.qualifier, perms: entry.perms };
      });
      aclLabState.targetName = result.aclLab.targetName;
      aclLabState.groupOperation = result.aclLab.groupOperation;
    }
    renderAll();
    showToast(phase === 'vulnerable' ? 'Vulnerable state loaded.' : 'Least-privilege fix applied.');
  }

  function wireAttackLab() {
    elements.attackLabScenarioRow.addEventListener('click', function onAttackScenarioClick(event) {
      const button = event.target.closest('[data-attack-scenario-id]');
      if (!button) return;
      const scenario = attackLabEngine.scenarioById(button.getAttribute('data-attack-scenario-id'));
      if (!scenario) return;
      attackLabState.scenarioId = scenario.id;
      renderAttackLab();
      announce(scenario.title + ' scenario shown.');
    });

    elements.attackLabLoadButton.addEventListener('click', function onAttackLoad() {
      applyAttackPhase('vulnerable');
    });

    elements.attackLabFixButton.addEventListener('click', function onAttackFix() {
      applyAttackPhase('hardened');
    });

    elements.attackLabFixes.addEventListener('click', function onAttackFixCopy(event) {
      const button = event.target.closest('[data-attack-fix-index]');
      if (!button) return;
      const fixes = attackLabEngine.hardeningFixes(attackLabState.scenarioId);
      copyText(fixes[Number(button.getAttribute('data-attack-fix-index'))].text, 'Commands copied. Review them before running.');
    });

    // The ACL Lab redraws on its own, without renderAll, so follow its edits here.
    for (const eventName of ['click', 'input', 'keyup']) {
      elements.aclLabPanel.addEventListener(eventName, syncAttackLabStatus);
    }
  }

  function registerServiceWorker() {
    if (!('serviceWorker' in navigator)) return;
    if (!/^https?:$/.test(window.location.protocol)) return;
    window.addEventListener('load', function onLoad() {
      navigator.serviceWorker.register('sw.js').catch(function swallowRegistrationError() {
        return undefined;
      });
    });
  }

  loadState();
  applyShareHash();
  wireEvents();
  renderAudit();
  renderDiffPresets();
  renderAttackScenarioRow();
  renderAttackLab();
  wireAttackLab();
  renderAll({ message: 'ChmodMap ready.' });
  registerServiceWorker();
})();
