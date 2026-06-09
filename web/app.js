const state = {
  loggedIn: false,
  vaults: [],
  activeVault: null,
  currentPath: '',
  entries: []
};

const byId = (id) => document.getElementById(id);

const elements = {
  authStatus: byId('authStatus'),
  commandProgress: byId('commandProgress'),
  progressLabel: byId('progressLabel'),
  progressValue: byId('progressValue'),
  progressFill: byId('progressFill'),
  loginButton: byId('loginButton'),
  logoutButton: byId('logoutButton'),
  refreshButton: byId('refreshButton'),
  createVaultButton: byId('createVaultButton'),
  vaultList: byId('vaultList'),
  activeVaultLabel: byId('activeVaultLabel'),
  pathLabel: byId('pathLabel'),
  addFileButton: byId('addFileButton'),
  mkdirButton: byId('mkdirButton'),
  unlockButton: byId('unlockButton'),
  lockButton: byId('lockButton'),
  destroyButton: byId('destroyButton'),
  quickScanButton: byId('quickScanButton'),
  deepScanButton: byId('deepScanButton'),
  breadcrumbs: byId('breadcrumbs'),
  fileRows: byId('fileRows'),
  resultModal: byId('resultModal'),
  resultTitle: byId('resultTitle'),
  resultBody: byId('resultBody'),
  resultMeta: byId('resultMeta'),
  scanWarningModal: byId('scanWarningModal'),
  scanWarningSummary: byId('scanWarningSummary'),
  scanWarningList: byId('scanWarningList'),
  createModal: byId('createModal'),
  createForm: byId('createForm'),
  createSubmitButton: byId('createSubmitButton'),
  vaultNameInput: byId('vaultNameInput'),
  createPasswordInput: byId('createPasswordInput'),
  folderInput: byId('folderInput'),
  folderSummary: byId('folderSummary'),
  addFileModal: byId('addFileModal'),
  addFileForm: byId('addFileForm'),
  addFileSubmitButton: byId('addFileSubmitButton'),
  addFileInput: byId('addFileInput'),
  addFilePathInput: byId('addFilePathInput'),
  addFileSummary: byId('addFileSummary'),
  mkdirModal: byId('mkdirModal'),
  mkdirForm: byId('mkdirForm'),
  mkdirSubmitButton: byId('mkdirSubmitButton'),
  mkdirCurrentPath: byId('mkdirCurrentPath'),
  mkdirNameInput: byId('mkdirNameInput'),
  unlockModal: byId('unlockModal'),
  unlockForm: byId('unlockForm'),
  unlockSubmitButton: byId('unlockSubmitButton'),
  unlockVaultName: byId('unlockVaultName'),
  unlockVaultLabel: byId('unlockVaultLabel'),
  unlockPasswordInput: byId('unlockPasswordInput'),
  destroyModal: byId('destroyModal'),
  destroyForm: byId('destroyForm'),
  destroySubmitButton: byId('destroySubmitButton'),
  destroyVaultName: byId('destroyVaultName'),
  destroyVaultLabel: byId('destroyVaultLabel'),
  destroyConfirmInput: byId('destroyConfirmInput'),
  deleteEntryModal: byId('deleteEntryModal'),
  deleteEntryForm: byId('deleteEntryForm'),
  deleteEntrySubmitButton: byId('deleteEntrySubmitButton'),
  deleteEntryPath: byId('deleteEntryPath'),
  deleteEntryType: byId('deleteEntryType'),
  deleteEntryLabel: byId('deleteEntryLabel'),
  deleteRecursiveField: byId('deleteRecursiveField'),
  deleteRecursiveInput: byId('deleteRecursiveInput'),
  deleteEntryError: byId('deleteEntryError'),
  fileModal: byId('fileModal'),
  fileTitle: byId('fileTitle'),
  fileMeta: byId('fileMeta'),
  filePreview: byId('filePreview')
};

let activeFilePreviewUrl = null;

function icon(name) {
  return `<svg class="icon"><use href="#icon-${name}"></use></svg>`;
}

function escapeHtml(value) {
  return String(value)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function formatBytes(value) {
  if (value === undefined || value === null) {
    return '-';
  }
  const units = ['B', 'KB', 'MB', 'GB'];
  let size = Number(value);
  let unit = 0;
  while (size >= 1024 && unit < units.length - 1) {
    size /= 1024;
    unit += 1;
  }
  return `${size.toFixed(unit === 0 ? 0 : 1)} ${units[unit]}`;
}

function formatDate(seconds) {
  if (!seconds) {
    return '-';
  }
  return new Intl.DateTimeFormat('ko-KR', {
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit'
  }).format(new Date(Number(seconds) * 1000));
}

function setBusy(button, busy) {
  if (!button) {
    return;
  }
  button.disabled = busy;
  button.setAttribute('aria-busy', busy ? 'true' : 'false');
}

function openModal(id) {
  byId(id).classList.add('is-open');
}

function closeModal(id) {
  const modal = byId(id);
  if (!modal) {
    return;
  }
  modal.classList.remove('is-open');
  if (id === 'fileModal') {
    clearFilePreview();
  }
}

const labelMap = {
  blobsChecked: 'Blob 검사',
  blobsHashed: 'Blob 해시 확인',
  blobsMissing: '누락 Blob',
  cachedTrees: '캐시한 메타데이터',
  clearedTrees: '삭제한 캐시',
  commit: 'Commit',
  commitsChecked: 'Commit 검사',
  commitsHashed: 'Commit 해시 확인',
  commitsMissing: '누락 Commit',
  entries: '항목 수',
  errors: '오류',
  localDeleted: '로컬 삭제',
  loggedIn: '로그인 상태',
  mode: '모드',
  output: '상세 로그',
  remoteDeleted: '원격 삭제',
  recursive: '재귀 삭제',
  stats: '검사 요약',
  targetPath: '대상 경로',
  treesChecked: 'Tree 검사',
  treesHashed: 'Tree 해시 확인',
  treesMissing: '누락 Tree',
  uploadedBytes: '업로드 용량',
  uploadedFiles: '업로드 파일',
  vault: 'Vault',
  vaults: 'Vault 수'
};

const issueTypeMap = {
  blob_error: 'Blob 검사 오류',
  commit_error: 'Commit 검사 오류',
  hash_mismatch: '해시 불일치',
  head_error: 'HEAD 검사 오류',
  missing_blob: 'Blob 누락',
  missing_commit: 'Commit 누락',
  missing_tree: 'Tree 누락',
  scan_error: 'Scan 오류',
  tree_error: 'Tree 검사 오류'
};

function humanLabel(key) {
  return labelMap[key] || key;
}

function humanValue(value) {
  if (value === true) {
    return '예';
  }
  if (value === false) {
    return '아니오';
  }
  if (value === null || value === undefined || value === '') {
    return '-';
  }
  return String(value);
}

function renderDetail(label, value, options = {}) {
  const body = options.pre
    ? `<pre>${escapeHtml(humanValue(value))}</pre>`
    : `<dd>${escapeHtml(humanValue(value))}</dd>`;
  return `
    <dl class="result-detail">
      <dt>${escapeHtml(label)}</dt>
      ${body}
    </dl>
  `;
}

function flattenDetails(meta) {
  if (!meta) {
    return [];
  }
  if (Array.isArray(meta)) {
    return meta;
  }
  return Object.entries(meta).flatMap(([key, value]) => {
    if (key === 'output') {
      return [{ label: humanLabel(key), value, pre: true }];
    }
    if (value && typeof value === 'object' && !Array.isArray(value)) {
      return Object.entries(value).map(([childKey, childValue]) => ({
        label: humanLabel(childKey),
        value: childValue
      }));
    }
    return [{ label: humanLabel(key), value }];
  });
}

function showResult(title, body, meta) {
  elements.resultTitle.textContent = title;
  elements.resultBody.textContent = body || '';
  const details = flattenDetails(meta);
  elements.resultMeta.innerHTML = details
    .filter((item) => item && item.value !== undefined && item.value !== null && item.value !== '')
    .map((item) => renderDetail(item.label, item.value, item))
    .join('');
  openModal('resultModal');
}

function showScanWarning(title, issues, stats) {
  elements.scanWarningSummary.textContent = `${issues.length}개 문제를 발견했습니다.`;
  elements.scanWarningList.innerHTML = issues.map((issue) => `
    <article class="warning-item">
      <span>경로</span>
      <code>${escapeHtml(issue.path || '/')}</code>
      <span>유형</span>
      <strong>${escapeHtml(issueTypeMap[issue.type] || issue.type || '오류')}</strong>
      <span>내용</span>
      <p>${escapeHtml(issue.detail || '-')}</p>
    </article>
  `).join('');
  if (stats) {
    elements.scanWarningSummary.textContent += ` Commit ${stats.commitsChecked || 0}개, Tree ${stats.treesChecked || 0}개, Blob ${stats.blobsChecked || 0}개 검사.`;
  }
  byId('scanWarningTitle').textContent = title;
  openModal('scanWarningModal');
}

function scanStatsHaveProblems(stats = {}) {
  return Number(stats.errors || 0) > 0 ||
    Number(stats.commitsMissing || 0) > 0 ||
    Number(stats.treesMissing || 0) > 0 ||
    Number(stats.blobsMissing || 0) > 0;
}

function fallbackScanIssues(stats = {}) {
  const issues = [];
  const missingCommits = Number(stats.commitsMissing || 0);
  const missingTrees = Number(stats.treesMissing || 0);
  const missing = Number(stats.blobsMissing || 0);
  const errors = Number(stats.errors || 0);
  if (missingCommits > 0) {
    issues.push({
      path: 'HEAD',
      type: 'missing_commit',
      detail: `원격 저장소에서 Commit 객체 ${missingCommits}개를 찾지 못했습니다.`
    });
  }
  if (missingTrees > 0) {
    issues.push({
      path: '/',
      type: 'missing_tree',
      detail: `원격 저장소에서 Tree 객체 ${missingTrees}개를 찾지 못했습니다.`
    });
  }
  if (missing > 0) {
    issues.push({
      path: '/',
      type: 'missing_blob',
      detail: `원격 저장소에서 Blob 객체 ${missing}개를 찾지 못했습니다.`
    });
  }
  if (errors > 0) {
    issues.push({
      path: '/',
      type: 'scan_error',
      detail: `항목별 상세 정보 없이 Scan 오류 ${errors}개가 보고되었습니다.`
    });
  }
  return issues;
}

function normalizeScanIssues(issues, stats, error) {
  const normalized = Array.isArray(issues) ? issues.filter(Boolean) : [];
  const alreadyHasError = normalized.some((issue) => issue.type === 'scan_error' && issue.detail === error);
  if (error && !alreadyHasError) {
    normalized.push({
      path: '/',
      type: 'scan_error',
      detail: error
    });
  }
  if (normalized.length === 0 && scanStatsHaveProblems(stats)) {
    normalized.push(...fallbackScanIssues(stats));
  }
  return normalized;
}

function scanResultHasProblems(data, issues) {
  return Boolean(data.hasProblems) ||
    data.status === 'warning' ||
    data.status === 'failed' ||
    issues.length > 0 ||
    scanStatsHaveProblems(data.stats || {});
}

let activeProgressId = 0;
let activeProgressState = null;
let activeProgressContext = null;

function progressText(percent, detail) {
  const value = `${Math.round(Math.max(0, Math.min(100, percent)))}%`;
  return detail ? `${value} · ${detail}` : value;
}

function clearProgressTimer(id) {
  if (!activeProgressState || activeProgressState.id !== id || !activeProgressState.timer) {
    return;
  }
  window.clearInterval(activeProgressState.timer);
  activeProgressState.timer = null;
}

function beginProgress(label, percent = 0) {
  if (activeProgressState && activeProgressState.timer) {
    window.clearInterval(activeProgressState.timer);
  }
  activeProgressId += 1;
  const id = activeProgressId;
  activeProgressState = {
    id,
    measured: false,
    timer: null
  };
  elements.progressLabel.textContent = label;
  elements.progressValue.textContent = progressText(percent);
  elements.progressFill.style.width = `${Math.max(0, Math.min(100, percent))}%`;
  elements.progressFill.style.transform = '';
  elements.commandProgress.classList.add('is-active');
  elements.commandProgress.classList.remove('is-indeterminate');
  return id;
}

function setProgress(id, percent, label, detail, options = {}) {
  if (id !== activeProgressId) {
    return;
  }
  if (options.measured) {
    if (activeProgressState && activeProgressState.id === id) {
      activeProgressState.measured = true;
    }
    clearProgressTimer(id);
  }
  if (label) {
    elements.progressLabel.textContent = label;
  }
  const clamped = Math.max(0, Math.min(100, percent));
  elements.commandProgress.classList.remove('is-indeterminate');
  elements.progressFill.style.transform = '';
  elements.progressFill.style.width = `${clamped}%`;
  elements.progressValue.textContent = progressText(clamped, detail);
}

function startEstimatedProgress(id, label, detail = '서버 처리 중', start = 3, cap = 92, options = {}) {
  if (id !== activeProgressId || !activeProgressState) {
    return;
  }
  clearProgressTimer(id);
  if (options.force) {
    activeProgressState.measured = false;
  }
  const startedAt = Date.now();
  activeProgressState.timer = window.setInterval(() => {
    if (id !== activeProgressId || !activeProgressState || activeProgressState.measured) {
      clearProgressTimer(id);
      return;
    }
    const elapsed = Date.now() - startedAt;
    const eased = 1 - Math.exp(-elapsed / 2400);
    setProgress(id, start + ((cap - start) * eased), label, detail);
  }, 180);
}

function setIndeterminateProgress(id, label) {
  startEstimatedProgress(id, label, '진행률 계산 중', 8, 90, { force: true });
}

function endProgress(id) {
  if (id !== activeProgressId) {
    return;
  }
  clearProgressTimer(id);
  elements.commandProgress.classList.remove('is-indeterminate');
  elements.progressFill.style.transform = '';
  elements.progressFill.style.width = '100%';
  elements.progressValue.textContent = progressText(100);
  window.setTimeout(() => {
    if (id !== activeProgressId) {
      return;
    }
    elements.commandProgress.classList.remove('is-active');
    elements.progressValue.textContent = '';
    elements.progressFill.style.width = '';
    activeProgressState = null;
  }, 220);
}

async function withProgress(label, task) {
  const progressId = beginProgress(label, 0);
  const previousContext = activeProgressContext;
  activeProgressContext = { id: progressId, label };
  startEstimatedProgress(progressId, label);
  try {
    return await task(progressId);
  } finally {
    activeProgressContext = previousContext;
    endProgress(progressId);
  }
}

async function apiJson(url, options = {}) {
  const { progress, ...fetchOptions } = options;
  const progressContext = progress === false ? null : (progress || activeProgressContext);
  if (progressContext) {
    setProgress(progressContext.id, 5, progressContext.label, '요청 전송');
  }
  const response = await fetch(url, fetchOptions);
  const text = progressContext
    ? await readResponseTextWithProgress(response, progressContext.id, `${progressContext.label} 응답 수신 중`)
    : await response.text();
  let data = {};
  try {
    data = text ? JSON.parse(text) : {};
  } catch (error) {
    data = { error: text };
  }

  if (!response.ok || data.ok === false) {
    throw new Error(data.error || `HTTP ${response.status}`);
  }
  return data;
}

function responseContentLength(response, preferredHeader) {
  const preferred = preferredHeader ? Number(response.headers.get(preferredHeader) || 0) : 0;
  if (Number.isFinite(preferred) && preferred > 0) {
    return preferred;
  }
  const contentLength = Number(response.headers.get('Content-Length') || 0);
  return Number.isFinite(contentLength) && contentLength > 0 ? contentLength : 0;
}

function byteProgressDetail(loaded, total) {
  if (total > 0) {
    return `${formatBytes(loaded)} / ${formatBytes(total)}`;
  }
  return `${formatBytes(loaded)} 수신`;
}

async function readResponseBlobWithProgress(response, progressId, label, totalOverride = 0) {
  const total = Number(totalOverride || responseContentLength(response));
  const contentType = response.headers.get('Content-Type') || '';
  if (!response.body || !response.body.getReader) {
    const blob = await response.blob();
    const loaded = blob.size || total;
    setProgress(progressId, 100, label, byteProgressDetail(loaded, total), { measured: true });
    return blob;
  }

  const reader = response.body.getReader();
  const chunks = [];
  let loaded = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) {
      break;
    }
    chunks.push(value);
    loaded += value.byteLength;
    const percent = total > 0 ? (loaded / total) * 100 : Math.min(95, 20 + (chunks.length * 8));
    setProgress(progressId, percent, label, byteProgressDetail(loaded, total), { measured: true });
  }

  if (loaded === 0 && total === 0) {
    setProgress(progressId, 100, label, '응답 없음', { measured: true });
  } else {
    setProgress(progressId, 100, label, byteProgressDetail(loaded, total || loaded), { measured: true });
  }
  return new Blob(chunks, { type: contentType });
}

async function readResponseTextWithProgress(response, progressId, label, totalOverride = 0) {
  const blob = await readResponseBlobWithProgress(response, progressId, label, totalOverride);
  return blob.text();
}

async function fetchBlobWithProgress(url, options, progressId, label, config = {}) {
  setProgress(progressId, 5, label, '요청 전송');
  const response = await fetch(url, options);
  const total = responseContentLength(response, config.totalHeader);
  const bodyLabel = total > 0 ? `${label} 다운로드 중` : `${label} 응답 수신 중`;
  const blob = await readResponseBlobWithProgress(response, progressId, bodyLabel, total);
  return { response, blob };
}

function sleep(ms) {
  return new Promise((resolve) => window.setTimeout(resolve, ms));
}

async function waitForScanJob(jobId, progressId, label) {
  while (true) {
    const data = await apiJson(`/api/scan-jobs/${encodeURIComponent(jobId)}`);
    const progress = data.progress || {};
    const percent = Number(progress.percent);
    const processed = Number(progress.processed || 0);
    const total = Number(progress.total || 0);
    const detail = total > 0 ? `${processed}/${total}` : '';
    setProgress(progressId, Number.isFinite(percent) ? percent : (data.done ? 100 : 0), label, detail, { measured: true });
    if (data.done) {
      return data;
    }
    await sleep(350);
  }
}

function makeProgressJobId() {
  if (window.crypto && typeof window.crypto.randomUUID === 'function') {
    return window.crypto.randomUUID();
  }
  return `${Date.now()}-${Math.random().toString(16).slice(2)}`;
}

function uploadFileLabel(file) {
  return file && (file.webkitRelativePath || file.name) ? (file.webkitRelativePath || file.name) : '';
}

function uploadFilesSize(files) {
  return files.reduce((sum, file) => sum + Number(file.size || 0), 0);
}

function currentUploadFile(files, loaded, total) {
  if (!files.length) {
    return '';
  }
  const totalFileBytes = uploadFilesSize(files);
  if (totalFileBytes <= 0) {
    return uploadFileLabel(files[0]);
  }
  const estimatedFileBytes = total > 0
    ? Math.min(totalFileBytes, (loaded / total) * totalFileBytes)
    : Math.min(totalFileBytes, loaded);
  let seen = 0;
  for (const file of files) {
    seen += Number(file.size || 0);
    if (estimatedFileBytes <= seen) {
      return uploadFileLabel(file);
    }
  }
  return uploadFileLabel(files[files.length - 1]);
}

function stagedPercent(stage, totalStages, stagePercent) {
  const total = Math.max(1, Number(totalStages || 1));
  const currentStage = Math.max(1, Math.min(total, Number(stage || 1)));
  const inner = Math.max(0, Math.min(100, Number(stagePercent || 0))) / 100;
  return ((currentStage - 1 + inner) / total) * 100;
}

function stagePrefix(stage, totalStages) {
  return `(${stage}/${totalStages})`;
}

function setStagedProgress(id, stage, totalStages, stagePercent, label, detail, options = {}) {
  setProgress(
    id,
    stagedPercent(stage, totalStages, stagePercent),
    `${stagePrefix(stage, totalStages)} ${label}`,
    detail,
    options
  );
}

function serverProgressLabel(data) {
  const currentFile = data.currentFile || '';
  const label = data.label || '서버 처리 중...';
  return currentFile ? `${currentFile} ${label}` : label;
}

async function pollUploadProgress(jobId, progressId, state) {
  while (!state.stop) {
    try {
      const data = await apiJson(`/api/progress/${encodeURIComponent(jobId)}`, { progress: false });
      const stage = Number(data.stage || 2);
      const totalStages = Number(data.totalStages || 3);
      const stagePercent = Number(data.stagePercent || 0);
      setStagedProgress(
        progressId,
        stage,
        totalStages,
        stagePercent,
        serverProgressLabel(data),
        data.detail || '',
        { measured: true }
      );
      if (data.done) {
        return;
      }
    } catch (error) {
      // The server creates this job after the browser upload is fully received.
    }
    await sleep(350);
  }
}

function apiJsonUpload(url, formData, label, options = {}) {
  const progressId = beginProgress(label, 0);
  const uploadFiles = options.files || [];
  const progressJobId = makeProgressJobId();
  const pollState = { stop: false };
  let polling = null;
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open('POST', url);
    xhr.responseType = 'text';
    xhr.setRequestHeader('X-GitVault-Progress-Id', progressJobId);

    xhr.upload.onprogress = (event) => {
      if (!event.lengthComputable) {
        const currentFile = currentUploadFile(uploadFiles, event.loaded, event.total);
        setStagedProgress(
          progressId,
          1,
          3,
          Math.min(95, event.loaded / Math.max(1, uploadFilesSize(uploadFiles)) * 100),
          currentFile ? `${currentFile} 업로드 중...` : `${label} 업로드 중...`,
          `${formatBytes(event.loaded)} 전송`,
          { measured: true }
        );
        return;
      }
      const currentFile = currentUploadFile(uploadFiles, event.loaded, event.total);
      setStagedProgress(
        progressId,
        1,
        3,
        (event.loaded / event.total) * 100,
        currentFile ? `${currentFile} 업로드 중...` : `${label} 업로드 중...`,
        byteProgressDetail(event.loaded, event.total),
        { measured: true }
      );
    };

    xhr.upload.onload = () => {
      setStagedProgress(progressId, 1, 3, 100, `${label} 업로드 완료`, '서버 처리 시작', { measured: true });
      polling = pollUploadProgress(progressJobId, progressId, pollState);
    };

    xhr.onprogress = (event) => {
      if (!event.lengthComputable) {
        return;
      }
      setStagedProgress(
        progressId,
        3,
        3,
        90 + ((event.loaded / event.total) * 10),
        `${label} 결과 수신 중...`,
        byteProgressDetail(event.loaded, event.total),
        { measured: true }
      );
    };

    xhr.onload = () => {
      let data = {};
      try {
        data = xhr.responseText ? JSON.parse(xhr.responseText) : {};
      } catch (error) {
        data = { error: xhr.responseText };
      }

      if (xhr.status < 200 || xhr.status >= 300 || data.ok === false) {
        reject(new Error(data.error || `HTTP ${xhr.status}`));
        return;
      }
      setStagedProgress(progressId, 3, 3, 100, `${label} 완료`, '', { measured: true });
      resolve(data);
    };

    xhr.onerror = () => reject(new Error('network request failed'));
    xhr.onloadend = () => {
      pollState.stop = true;
      if (polling) {
        polling.catch(() => {});
      }
      endProgress(progressId);
    };
    xhr.send(formData);
  });
}

async function refreshStatus({ silent = false } = {}) {
  try {
    const data = silent
      ? await apiJson('/api/status')
      : await withProgress('새로고침 중', () => apiJson('/api/status'));
    state.loggedIn = Boolean(data.loggedIn);
    state.vaults = data.vaults || [];
    renderAuth();
    renderVaults();
    renderExplorer();
    if (!silent) {
      showResult('새로고침 완료', '로컬 GitVault 상태를 불러왔습니다.', {
        loggedIn: state.loggedIn,
        vaults: state.vaults.length
      });
    }
  } catch (error) {
    showResult('새로고침 실패', error.message);
  }
}

function renderAuth() {
  elements.authStatus.textContent = state.loggedIn ? '로그인됨' : '로그아웃됨';
  elements.authStatus.classList.toggle('is-online', state.loggedIn);
  elements.authStatus.classList.toggle('is-offline', !state.loggedIn);
  elements.loginButton.disabled = state.loggedIn;
  elements.logoutButton.disabled = !state.loggedIn;
}

function renderVaults() {
  if (state.vaults.length === 0) {
    elements.vaultList.innerHTML = '<div class="empty-panel muted">Vault 없음</div>';
    return;
  }

  elements.vaultList.innerHTML = state.vaults.map((vault) => {
    const isActive = state.activeVault === vault.name;
    const lockIcon = vault.unlocked ? 'unlock' : 'lock';
    return `
      <button class="vault-item ${isActive ? 'is-active' : ''}" type="button" data-vault="${escapeHtml(vault.name)}">
        <span class="vault-main">
          <span class="vault-icon">${icon('vault')}</span>
          <span class="vault-copy">
            <span class="vault-name">${escapeHtml(vault.name)}</span>
            <span class="vault-path">${escapeHtml(vault.localPath || '')}</span>
          </span>
        </span>
        <span class="vault-lock ${vault.unlocked ? 'is-open' : ''}">${icon(lockIcon)}</span>
      </button>
    `;
  }).join('');

  elements.vaultList.querySelectorAll('[data-vault]').forEach((button) => {
    button.addEventListener('click', () => selectVault(button.dataset.vault));
  });
}

function renderExplorer() {
  const active = currentVault();
  elements.activeVaultLabel.textContent = active ? active.name : 'Vault 선택';
  elements.pathLabel.textContent = active ? `/${active.name}${state.currentPath ? `/${state.currentPath}` : ''}` : '/';
  const isUnlocked = Boolean(active && active.unlocked);
  elements.addFileButton.disabled = !isUnlocked;
  elements.mkdirButton.disabled = !isUnlocked;
  elements.unlockButton.disabled = !active || isUnlocked;
  elements.lockButton.disabled = !isUnlocked;
  elements.destroyButton.disabled = !active;
  elements.quickScanButton.disabled = !isUnlocked;
  elements.deepScanButton.disabled = !isUnlocked;
  elements.addFileButton.style.display = active ? 'inline-flex' : 'none';
  elements.mkdirButton.style.display = active ? 'inline-flex' : 'none';
  elements.unlockButton.style.display = active && !isUnlocked ? 'inline-flex' : 'none';
  elements.lockButton.style.display = isUnlocked ? 'inline-flex' : 'none';
  elements.destroyButton.style.display = active ? 'inline-flex' : 'none';
  elements.quickScanButton.style.display = active ? 'inline-flex' : 'none';
  elements.deepScanButton.style.display = active ? 'inline-flex' : 'none';

  renderBreadcrumbs();
  renderRows();
}

function renderBreadcrumbs() {
  const active = currentVault();
  if (!active) {
    elements.breadcrumbs.innerHTML = '';
    return;
  }

  const parts = state.currentPath ? state.currentPath.split('/').filter(Boolean) : [];
  const crumbs = [{ label: active.name, path: '' }];
  parts.forEach((part, index) => {
    crumbs.push({ label: part, path: parts.slice(0, index + 1).join('/') });
  });

  elements.breadcrumbs.innerHTML = crumbs.map((crumb, index) => {
    const isCurrent = index === crumbs.length - 1;
    return `
      ${index > 0 ? `<span class="crumb-separator">${icon('chevron')}</span>` : ''}
      <button class="crumb ${isCurrent ? 'is-current' : ''}" type="button" data-path="${escapeHtml(crumb.path)}">
        ${escapeHtml(crumb.label)}
      </button>
    `;
  }).join('');

  elements.breadcrumbs.querySelectorAll('[data-path]').forEach((button) => {
    button.addEventListener('click', () => loadEntries(button.dataset.path));
  });
}

function renderRows() {
  const active = currentVault();
  if (!active) {
    elements.fileRows.innerHTML = '<tr class="empty-row"><td colspan="4">Vault 없음</td></tr>';
    return;
  }
  if (!active.unlocked) {
    elements.fileRows.innerHTML = `
      <tr class="empty-row">
        <td colspan="4">
          <div class="locked-preview">
            ${icon('lock')}
            <strong>잠김</strong>
            <span>Unlock 후 파일시스템을 볼 수 있습니다.</span>
          </div>
        </td>
      </tr>
    `;
    return;
  }
  if (state.entries.length === 0) {
    elements.fileRows.innerHTML = '<tr class="empty-row"><td colspan="4">비어 있음</td></tr>';
    return;
  }

  elements.fileRows.innerHTML = state.entries.map((entry) => {
    const isDirectory = entry.type === 'directory';
    const entryPath = joinVaultPath(state.currentPath, entry.name);
    return `
      <tr>
        <td>
          <button class="file-name ${isDirectory ? '' : 'is-file'}" type="button" data-open="${escapeHtml(entryPath)}" data-kind="${entry.type}">
            ${icon(isDirectory ? 'folder' : 'file')}
            <span>${escapeHtml(entry.name)}</span>
          </button>
        </td>
        <td class="muted">${isDirectory ? '-' : formatBytes(entry.size)}</td>
        <td class="muted">${formatDate(entry.mtime)}</td>
        <td>
          <span class="file-action-group">
            <button class="mini-button" type="button" title="${isDirectory ? '열기' : '미리보기'}" aria-label="${isDirectory ? '열기' : '미리보기'}" data-action="${isDirectory ? 'open' : 'preview'}" data-path="${escapeHtml(entryPath)}">
              ${icon(isDirectory ? 'folder' : 'eye')}
            </button>
            <button class="mini-button danger" type="button" title="삭제" aria-label="삭제" data-action="delete" data-path="${escapeHtml(entryPath)}" data-kind="${entry.type}" data-name="${escapeHtml(entry.name)}">
              ${icon('trash')}
            </button>
          </span>
        </td>
      </tr>
    `;
  }).join('');

  elements.fileRows.querySelectorAll('[data-open]').forEach((button) => {
    button.addEventListener('click', () => {
      if (button.dataset.kind === 'directory') {
        loadEntries(button.dataset.open);
      } else {
        previewFile(button.dataset.open);
      }
    });
  });

  elements.fileRows.querySelectorAll('[data-action]').forEach((button) => {
    button.addEventListener('click', () => {
      if (button.dataset.action === 'open') {
        loadEntries(button.dataset.path);
      } else if (button.dataset.action === 'preview') {
        previewFile(button.dataset.path);
      } else if (button.dataset.action === 'delete') {
        openDeleteEntry(button.dataset.path, button.dataset.kind, button.dataset.name);
      }
    });
  });
}

function currentVault() {
  return state.vaults.find((vault) => vault.name === state.activeVault) || null;
}

function joinVaultPath(base, name) {
  return [base, name].filter(Boolean).join('/');
}

function fileExtension(path) {
  const name = String(path).split(/[?#]/)[0].split('/').pop() || '';
  const dotIndex = name.lastIndexOf('.');
  return dotIndex >= 0 ? name.slice(dotIndex).toLowerCase() : '';
}

function previewKindFor(path, contentType) {
  const type = String(contentType || '').split(';')[0].trim().toLowerCase();
  if (type === 'application/pdf') {
    return 'pdf';
  }
  if (type === 'image/png' || type === 'image/jpeg') {
    return 'image';
  }
  if (type.startsWith('text/')) {
    return 'text';
  }

  const ext = fileExtension(path);
  if (ext === '.pdf') {
    return 'pdf';
  }
  if (ext === '.png' || ext === '.jpg' || ext === '.jpeg') {
    return 'image';
  }
  return 'text';
}

function previewLabel(kind, path) {
  const ext = fileExtension(path);
  if (kind === 'pdf') {
    return 'PDF';
  }
  if (kind === 'image') {
    return ext === '.png' ? 'PNG' : 'JPG';
  }
  return ext === '.txt' ? 'TXT' : '텍스트';
}

function clearFilePreview() {
  if (activeFilePreviewUrl) {
    URL.revokeObjectURL(activeFilePreviewUrl);
    activeFilePreviewUrl = null;
  }
  elements.filePreview.className = 'file-preview';
  elements.filePreview.innerHTML = '';
}

function setFilePreviewHeader(path, size, kind) {
  elements.fileTitle.textContent = path.split('/').pop() || path;
  elements.fileMeta.textContent = `${path} · ${formatBytes(size)} · ${previewLabel(kind, path)}`;
}

function renderTextPreview(text) {
  elements.filePreview.classList.add('is-text');
  const pre = document.createElement('pre');
  pre.className = 'file-preview-text';
  pre.textContent = text;
  elements.filePreview.appendChild(pre);
}

function renderImagePreview(path, url) {
  elements.filePreview.classList.add('is-image');
  const image = document.createElement('img');
  image.className = 'file-preview-image';
  image.src = url;
  image.alt = `${path.split('/').pop() || path} 미리보기`;
  elements.filePreview.appendChild(image);
}

function renderPdfPreview(path, url) {
  elements.filePreview.classList.add('is-pdf');
  const frame = document.createElement('iframe');
  frame.className = 'file-preview-frame';
  frame.title = `${path.split('/').pop() || path} 미리보기`;
  frame.src = url;
  elements.filePreview.appendChild(frame);
}

function selectVault(name) {
  const vault = state.vaults.find((item) => item.name === name);
  if (!vault) {
    return;
  }
  state.activeVault = vault.name;
  state.currentPath = '';
  state.entries = [];
  renderVaults();
  renderExplorer();

  if (vault.unlocked) {
    loadEntries('');
  } else {
    openUnlock(vault.name);
  }
}

function openUnlock(name) {
  elements.unlockVaultName.value = name || state.activeVault || '';
  elements.unlockVaultLabel.value = elements.unlockVaultName.value;
  elements.unlockPasswordInput.value = '';
  openModal('unlockModal');
  elements.unlockPasswordInput.focus();
}

function openDestroy(name) {
  const vaultName = name || state.activeVault || '';
  elements.destroyVaultName.value = vaultName;
  elements.destroyVaultLabel.value = vaultName;
  elements.destroyConfirmInput.value = '';
  elements.destroyConfirmInput.placeholder = vaultName;
  openModal('destroyModal');
  elements.destroyConfirmInput.focus();
}

function currentDisplayPath() {
  const vault = currentVault();
  if (!vault) {
    return '/';
  }
  return `/${vault.name}${state.currentPath ? `/${state.currentPath}` : ''}`;
}

function applyMutationResult(data) {
  state.vaults = data.vaults || state.vaults;
  state.currentPath = data.path || '';
  state.entries = data.entries || [];
  const localVault = state.vaults.find((item) => item.name === data.vault);
  if (localVault) {
    localVault.unlocked = true;
  }
  renderVaults();
  renderExplorer();
}

function openAddFile() {
  const vault = currentVault();
  if (!vault || !vault.unlocked) {
    if (vault) {
      openUnlock(vault.name);
    }
    return;
  }
  elements.addFileForm.reset();
  elements.addFilePathInput.dataset.autofill = 'true';
  elements.addFilePathInput.value = '';
  elements.addFileSummary.textContent = '파일 선택 필요';
  openModal('addFileModal');
  elements.addFileInput.focus();
}

function updateAddFileSummary() {
  const file = elements.addFileInput.files && elements.addFileInput.files[0];
  if (!file) {
    elements.addFileSummary.textContent = '파일 선택 필요';
    return;
  }
  elements.addFileSummary.textContent = `${file.name} · ${formatBytes(file.size)}`;
  if (elements.addFilePathInput.dataset.autofill === 'true') {
    elements.addFilePathInput.value = joinVaultPath(state.currentPath, file.name);
  }
}

function openMkdir() {
  const vault = currentVault();
  if (!vault || !vault.unlocked) {
    if (vault) {
      openUnlock(vault.name);
    }
    return;
  }
  elements.mkdirForm.reset();
  elements.mkdirCurrentPath.value = currentDisplayPath();
  openModal('mkdirModal');
  elements.mkdirNameInput.focus();
}

function openDeleteEntry(path, type, name) {
  elements.deleteEntryPath.value = path || '';
  elements.deleteEntryType.value = type || '';
  elements.deleteEntryLabel.value = `${type === 'directory' ? '폴더' : '파일'} · ${path || name || ''}`;
  elements.deleteRecursiveInput.checked = false;
  elements.deleteRecursiveField.classList.toggle('is-hidden', type !== 'directory');
  elements.deleteEntryError.textContent = '';
  openModal('deleteEntryModal');
  elements.deleteEntrySubmitButton.focus();
}

async function loadEntries(path) {
  const vault = currentVault();
  if (!vault) {
    return;
  }

  try {
    const url = `/api/vaults/${encodeURIComponent(vault.name)}/entries?path=${encodeURIComponent(path || '')}`;
    const data = await withProgress('파일 목록 불러오는 중', () => apiJson(url));
    state.currentPath = data.path || '';
    state.entries = data.entries || [];
    const localVault = state.vaults.find((item) => item.name === vault.name);
    if (localVault) {
      localVault.unlocked = true;
    }
    renderVaults();
    renderExplorer();
  } catch (error) {
    if (error.message.includes('locked') || error.message.includes('metadata cache missing')) {
      openUnlock(vault.name);
      return;
    }
    showResult('탐색 실패', error.message);
  }
}

async function previewFile(path) {
  const vault = currentVault();
  if (!vault) {
    return;
  }

  try {
    const url = `/api/vaults/${encodeURIComponent(vault.name)}/file?path=${encodeURIComponent(path)}`;
    const { response, blob } = await withProgress('파일 여는 중', (progressId) =>
      fetchBlobWithProgress(url, {}, progressId, '파일 다운로드 중', { totalHeader: 'X-GitVault-File-Size' })
    );
    if (!response.ok) {
      let message = `HTTP ${response.status}`;
      try {
        const data = JSON.parse(await blob.text());
        message = data.error || message;
      } catch (error) {
        message = await blob.text();
      }
      throw new Error(message);
    }

    const kind = previewKindFor(path, response.headers.get('Content-Type'));
    const declaredSize = Number(response.headers.get('X-GitVault-File-Size') || blob.size);
    clearFilePreview();

    if (kind === 'text') {
      let text = await blob.text();
      const size = declaredSize || text.length;
      const clipped = text.length > 120000;
      if (clipped) {
        text = `${text.slice(0, 120000)}\n\n[preview truncated]`;
      }
      setFilePreviewHeader(path, size, kind);
      renderTextPreview(text);
    } else {
      const size = declaredSize || blob.size;
      activeFilePreviewUrl = URL.createObjectURL(blob);
      setFilePreviewHeader(path, size, kind);
      if (kind === 'image') {
        renderImagePreview(path, activeFilePreviewUrl);
      } else {
        renderPdfPreview(path, activeFilePreviewUrl);
      }
    }

    openModal('fileModal');
  } catch (error) {
    clearFilePreview();
    showResult('파일 열기 실패', error.message);
  }
}

async function handleLogin() {
  setBusy(elements.loginButton, true);
  try {
    const data = await withProgress('Dropbox 로그인 중', () => apiJson('/api/login', { method: 'POST' }));
    state.loggedIn = Boolean(data.loggedIn);
    state.vaults = data.vaults || [];
    renderAuth();
    renderVaults();
    showResult('로그인 완료', 'Dropbox 계정 인증을 마쳤습니다.', {
      vaults: state.vaults.length
    });
  } catch (error) {
    showResult('로그인 실패', error.message);
  } finally {
    setBusy(elements.loginButton, false);
  }
}

async function handleLogout() {
  setBusy(elements.logoutButton, true);
  try {
    const data = await withProgress('로그아웃 중', () => apiJson('/api/logout', { method: 'POST' }));
    state.loggedIn = Boolean(data.loggedIn);
    state.vaults = data.vaults || [];
    state.activeVault = null;
    state.currentPath = '';
    state.entries = [];
    renderAuth();
    renderVaults();
    renderExplorer();
    showResult('로그아웃 완료', '저장된 로그인 토큰과 임시 메타데이터 캐시를 정리했습니다.', {
      clearedTrees: data.clearedTrees || 0
    });
  } catch (error) {
    showResult('로그아웃 실패', error.message);
  } finally {
    setBusy(elements.logoutButton, false);
  }
}

async function handleCreate(event) {
  event.preventDefault();
  setBusy(elements.createSubmitButton, true);

  const files = Array.from(elements.folderInput.files || []);
  const formData = new FormData();
  formData.append('vault_name', elements.vaultNameInput.value.trim());
  formData.append('password', elements.createPasswordInput.value);
  files.forEach((file) => {
    formData.append('folder_files', file, file.webkitRelativePath || file.name);
  });

  try {
    const data = await apiJsonUpload('/api/vaults', formData, 'Vault 생성', { files });

    closeModal('createModal');
    elements.createForm.reset();
    updateFolderSummary();
    state.loggedIn = true;
    state.vaults = data.vaults || state.vaults;
    state.activeVault = data.vault;
    state.currentPath = '';
    state.entries = [];
    renderAuth();
    renderVaults();
    renderExplorer();
    await loadEntries('');
    showResult('Vault 생성 완료', 'Vault가 생성되었고 바로 탐색할 수 있도록 메타데이터를 준비했습니다.', {
      vault: data.vault,
      commit: data.commit,
      cachedTrees: data.cachedTrees,
      uploadedFiles: data.uploadedFiles,
      uploadedBytes: formatBytes(data.uploadedBytes)
    });
  } catch (error) {
    showResult('Vault 생성 실패', error.message);
  } finally {
    setBusy(elements.createSubmitButton, false);
  }
}

async function handleAddFile(event) {
  event.preventDefault();
  const vault = currentVault();
  if (!vault) {
    return;
  }

  const file = elements.addFileInput.files && elements.addFileInput.files[0];
  const targetPath = elements.addFilePathInput.value.trim();
  if (!file || !targetPath) {
    showResult('파일 추가 실패', '파일과 Vault 경로를 입력해주세요.');
    return;
  }

  const formData = new FormData();
  formData.append('file', file, file.name);
  formData.append('path', targetPath);
  formData.append('current_path', state.currentPath || '');

  setBusy(elements.addFileSubmitButton, true);
  try {
    const data = await apiJsonUpload(
      `/api/vaults/${encodeURIComponent(vault.name)}/add`,
      formData,
      '파일 추가',
      { files: [file] }
    );
    closeModal('addFileModal');
    elements.addFileForm.reset();
    elements.addFileSummary.textContent = '파일 선택 필요';
    applyMutationResult(data);
    showResult('파일 추가 완료', 'Vault에 파일을 추가했습니다.', {
      vault: data.vault,
      targetPath: data.targetPath,
      commit: data.commit,
      cachedTrees: data.cachedTrees,
      uploadedBytes: formatBytes(data.uploadedBytes)
    });
  } catch (error) {
    showResult('파일 추가 실패', error.message);
  } finally {
    setBusy(elements.addFileSubmitButton, false);
  }
}

async function handleMkdir(event) {
  event.preventDefault();
  const vault = currentVault();
  if (!vault) {
    return;
  }

  const folderName = elements.mkdirNameInput.value.trim();
  if (!folderName) {
    showResult('폴더 생성 실패', '폴더 이름을 입력해주세요.');
    return;
  }

  const targetPath = joinVaultPath(state.currentPath, folderName);
  setBusy(elements.mkdirSubmitButton, true);
  try {
    const data = await withProgress('폴더 생성 중', () => apiJson(`/api/vaults/${encodeURIComponent(vault.name)}/mkdir`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        path: targetPath,
        currentPath: state.currentPath || ''
      })
    }));

    closeModal('mkdirModal');
    elements.mkdirForm.reset();
    applyMutationResult(data);
    showResult('폴더 생성 완료', 'Vault에 폴더를 생성했습니다.', {
      vault: data.vault,
      targetPath: data.targetPath,
      commit: data.commit,
      cachedTrees: data.cachedTrees
    });
  } catch (error) {
    showResult('폴더 생성 실패', error.message);
  } finally {
    setBusy(elements.mkdirSubmitButton, false);
  }
}

async function handleUnlock(event) {
  event.preventDefault();
  const vaultName = elements.unlockVaultName.value;
  setBusy(elements.unlockSubmitButton, true);
  try {
    const data = await withProgress('Unlock 처리 중', () => apiJson(`/api/vaults/${encodeURIComponent(vaultName)}/unlock`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: elements.unlockPasswordInput.value })
    }));

    closeModal('unlockModal');
    state.vaults = data.vaults || state.vaults;
    state.activeVault = data.vault;
    state.currentPath = data.path || '';
    state.entries = data.entries || [];
    const localVault = state.vaults.find((item) => item.name === data.vault);
    if (localVault) {
      localVault.unlocked = true;
    }
    renderVaults();
    renderExplorer();
    showResult('Unlock 완료', 'Vault 메타데이터를 로컬에 준비했습니다.', {
      vault: data.vault,
      cachedTrees: data.cachedTrees,
      entries: state.entries.length
    });
  } catch (error) {
    showResult('Unlock 실패', error.message);
  } finally {
    setBusy(elements.unlockSubmitButton, false);
  }
}

async function handleLock() {
  const vault = currentVault();
  if (!vault) {
    return;
  }

  setBusy(elements.lockButton, true);
  try {
    const data = await withProgress('Lock 처리 중', () => apiJson(`/api/vaults/${encodeURIComponent(vault.name)}/lock`, {
      method: 'POST'
    }));

    state.vaults = data.vaults || state.vaults;
    state.currentPath = '';
    state.entries = [];
    renderVaults();
    renderExplorer();
    showResult('Lock 완료', '세션 비밀번호와 로컬 메타데이터 캐시를 지웠습니다.', {
      vault: data.vault,
      clearedTrees: data.clearedTrees || 0
    });
  } catch (error) {
    showResult('Lock 실패', error.message);
  } finally {
    setBusy(elements.lockButton, false);
  }
}

async function handleScan(mode) {
  const vault = currentVault();
  if (!vault) {
    return;
  }
  if (!vault.unlocked) {
    openUnlock(vault.name);
    return;
  }

  const isDeep = mode === 'deep';
  const button = isDeep ? elements.deepScanButton : elements.quickScanButton;
  const title = isDeep ? 'Deep Scan' : 'Quick Scan';
  const progressLabel = `${title} 실행 중`;
  setBusy(button, true);
  const progressId = beginProgress(progressLabel, 0);
  try {
    const endpoint = isDeep ? 'deep-scan' : 'quick-scan';
    const started = await apiJson(`/api/vaults/${encodeURIComponent(vault.name)}/${endpoint}/start`, {
      method: 'POST'
    });
    if (!started.jobId) {
      throw new Error('scan job id is missing');
    }
    const data = await waitForScanJob(started.jobId, progressId, progressLabel);
    const stats = data.stats || {};
    const issues = normalizeScanIssues(data.issues, stats, data.error);
    if (scanResultHasProblems(data, issues)) {
      showScanWarning(`${title} 경고`, issues, stats);
      return;
    }
    showResult(`${title} 완료`, '문제가 발견되지 않았습니다.', {
      vault: data.vault,
      stats,
      output: data.output || ''
    });
  } catch (error) {
    showResult(`${title} 실패`, error.message);
  } finally {
    endProgress(progressId);
    setBusy(button, false);
  }
}

async function handleDestroy(event) {
  event.preventDefault();
  const vaultName = elements.destroyVaultName.value;
  const confirmation = elements.destroyConfirmInput.value.trim();
  if (confirmation !== vaultName) {
    showResult('Destroy 실패', 'Vault 이름 확인이 일치하지 않습니다.');
    return;
  }

  setBusy(elements.destroySubmitButton, true);
  try {
    const data = await withProgress('Destroy 실행 중', () => apiJson(`/api/vaults/${encodeURIComponent(vaultName)}/destroy`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ confirm: confirmation })
    }));

    closeModal('destroyModal');
    state.vaults = data.vaults || [];
    if (state.activeVault === data.vault) {
      state.activeVault = null;
      state.currentPath = '';
      state.entries = [];
    }
    renderVaults();
    renderExplorer();
    showResult('Destroy 완료', '로컬 메타데이터와 원격 Vault 삭제를 처리했습니다.', {
      vault: data.vault,
      remoteDeleted: data.remoteDeleted,
      localDeleted: data.localDeleted
    });
  } catch (error) {
    showResult('Destroy 실패', error.message);
  } finally {
    setBusy(elements.destroySubmitButton, false);
  }
}

async function handleDeleteEntry(event) {
  event.preventDefault();
  const vault = currentVault();
  if (!vault) {
    return;
  }

  const path = elements.deleteEntryPath.value;
  const type = elements.deleteEntryType.value;
  const isDirectory = type === 'directory';
  const endpoint = isDirectory ? 'rmdir' : 'remove';
  const recursive = isDirectory && elements.deleteRecursiveInput.checked;

  elements.deleteEntryError.textContent = '';
  setBusy(elements.deleteEntrySubmitButton, true);
  try {
    const data = await withProgress(isDirectory ? '폴더 삭제 중' : '파일 삭제 중', () => apiJson(`/api/vaults/${encodeURIComponent(vault.name)}/${endpoint}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        path,
        currentPath: state.currentPath || '',
        recursive
      })
    }));

    closeModal('deleteEntryModal');
    applyMutationResult(data);
    showResult(isDirectory ? '폴더 삭제 완료' : '파일 삭제 완료', '선택한 항목을 Vault에서 삭제했습니다.', {
      vault: data.vault,
      targetPath: data.targetPath,
      recursive: data.recursive,
      commit: data.commit,
      cachedTrees: data.cachedTrees
    });
  } catch (error) {
    if (isDirectory && error.message.includes('directory not empty')) {
      elements.deleteRecursiveInput.checked = true;
      elements.deleteEntryError.textContent = '폴더가 비어있지 않습니다. 하위 항목까지 삭제를 확인한 뒤 다시 삭제하세요.';
      return;
    }
    showResult(isDirectory ? '폴더 삭제 실패' : '파일 삭제 실패', error.message);
  } finally {
    setBusy(elements.deleteEntrySubmitButton, false);
  }
}

function updateFolderSummary() {
  const files = Array.from(elements.folderInput.files || []);
  if (files.length === 0) {
    elements.folderSummary.textContent = '비어 있음';
    return;
  }
  const total = files.reduce((sum, file) => sum + file.size, 0);
  elements.folderSummary.textContent = `${files.length}개 파일 · ${formatBytes(total)}`;
}

function wireEvents() {
  elements.refreshButton.addEventListener('click', () => refreshStatus());
  elements.loginButton.addEventListener('click', handleLogin);
  elements.logoutButton.addEventListener('click', handleLogout);
  elements.createVaultButton.addEventListener('click', () => {
    elements.createForm.reset();
    updateFolderSummary();
    openModal('createModal');
    elements.vaultNameInput.focus();
  });
  elements.unlockButton.addEventListener('click', () => openUnlock(state.activeVault));
  elements.addFileButton.addEventListener('click', openAddFile);
  elements.mkdirButton.addEventListener('click', openMkdir);
  elements.lockButton.addEventListener('click', handleLock);
  elements.destroyButton.addEventListener('click', () => openDestroy(state.activeVault));
  elements.quickScanButton.addEventListener('click', () => handleScan('quick'));
  elements.deepScanButton.addEventListener('click', () => handleScan('deep'));
  elements.folderInput.addEventListener('change', updateFolderSummary);
  elements.addFileInput.addEventListener('change', updateAddFileSummary);
  elements.addFilePathInput.addEventListener('input', () => {
    elements.addFilePathInput.dataset.autofill = 'false';
  });
  elements.createForm.addEventListener('submit', handleCreate);
  elements.addFileForm.addEventListener('submit', handleAddFile);
  elements.mkdirForm.addEventListener('submit', handleMkdir);
  elements.unlockForm.addEventListener('submit', handleUnlock);
  elements.destroyForm.addEventListener('submit', handleDestroy);
  elements.deleteEntryForm.addEventListener('submit', handleDeleteEntry);

  document.querySelectorAll('[data-close]').forEach((button) => {
    button.addEventListener('click', () => closeModal(button.dataset.close));
  });

  document.querySelectorAll('.modal').forEach((modal) => {
    modal.addEventListener('click', (event) => {
      if (event.target === modal) {
        closeModal(modal.id);
      }
    });
  });

  document.addEventListener('keydown', (event) => {
    if (event.key !== 'Escape') {
      return;
    }
    document.querySelectorAll('.modal.is-open').forEach((modal) => closeModal(modal.id));
  });
}

wireEvents();
refreshStatus({ silent: true });
