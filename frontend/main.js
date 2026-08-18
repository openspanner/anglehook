const $ = s => document.querySelector(s);

let jobId = null;
let findings = [];
let pollTimer = null;
let es = null;
let selectedFiles = [];

const sevNames = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info' };
const UPLOAD_EXTS = ['.py', '.js', '.ts', '.jsx', '.tsx', '.java', '.go', '.php', '.rb',
  '.c', '.cpp', '.cs', '.swift', '.kt', '.rs', '.yaml', '.yml', '.toml', '.json', '.xml'];

// 可选 API Token（与后端 ANGLEHOOK_API_TOKEN 一致），通过 URL ?token= 传入
const API_TOKEN = new URLSearchParams(location.search).get('token') || '';
function authQuery(url) {
  if (!API_TOKEN) return url;
  return url + (url.includes('?') ? '&' : '?') + 'token=' + encodeURIComponent(API_TOKEN);
}

const phases = [
  { key: 'scan', label: '资产发现' },
  { key: 'graph', label: '项目理解' },
  { key: 'engine', label: '扫描引擎' },
  { key: 'ai', label: 'AI 分析' },
  { key: 'sandbox', label: '动态验证' },
  { key: 'report', label: '生成报告' },
];

function esc(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function setStatus(text, cls) {
  const el = $('#status');
  el.textContent = text;
  el.className = 'status ' + (cls || '');
}

function renderSteps() {
  $('#steps').innerHTML = phases.map(p =>
    `<div class="step" data-phase="${p.key}"><div class="step-dot"></div><div class="step-label">${p.label}</div></div>`
  ).join('');
}

function setPhase(key, message) {
  const idx = phases.findIndex(p => p.key === key);
  if (idx < 0) return;
  document.querySelectorAll('.step').forEach((el, i) => {
    el.classList.toggle('done', i < idx);
    el.classList.toggle('cur', i === idx);
  });
  const pct = Math.round(((idx + 1) / phases.length) * 100);
  $('#progress-fill').style.width = pct + '%';
  $('#progress-pct').textContent = pct + '%';
  $('#progress-label').textContent = message || phases[idx].label;
}

function appendLog(msg, level) {
  const el = document.createElement('div');
  el.className = 'log-line ' + (level === 'warning' ? 'warn' : (level || ''));
  const time = document.createElement('span');
  time.className = 'log-time';
  time.textContent = new Date().toLocaleTimeString('zh-CN', { hour12: false });
  const m = document.createElement('span');
  m.className = 'log-msg';
  m.textContent = msg;
  el.appendChild(time);
  el.appendChild(m);
  $('#live-log').appendChild(el);
  $('#live-log').scrollTop = $('#live-log').scrollHeight;
}

function closeStream() {
  if (es) { es.close(); es = null; }
}

function openStream(id) {
  closeStream();
  es = new EventSource(authQuery('/api/stream/' + id));
  es.onmessage = e => {
    let m;
    try { m = JSON.parse(e.data); } catch (_) { return; }
    if (m.type === 'phase') setPhase(m.phase, m.message);
    else if (m.type === 'log') appendLog(m.message, m.level);
    else if (m.type === 'done') { appendLog('—— 扫描完成 ——', 'done'); poll(); }
    else if (m.type === 'error') appendLog(m.message, 'error');
  };
}

function currentScanOptions() {
  const mode = document.querySelector('input[name="mode"]:checked').value;
  const enable_ai = $('#enable-ai').checked;
  return { mode, enable_ai };
}

function setBusy(busy) {
  $('#scan-btn').disabled = busy;
  $('#upload-btn').disabled = busy;
}

function beginScanUI() {
  setBusy(true);
  $('#result').classList.add('hidden');
  $('#empty').classList.add('hidden');
  $('#progress').classList.remove('hidden');
  renderSteps();
  $('#live-log').innerHTML = '';
  appendLog('扫描已启动，等待进度...');
  setStatus('扫描中...', 'running');
}

function beginJob(id) {
  jobId = id;
  openStream(jobId);
  pollTimer = setInterval(poll, 1000);
}

async function startScan() {
  const target = $('#target').value.trim() || '.';
  const { mode, enable_ai } = currentScanOptions();
  beginScanUI();
  try {
    const r = await fetch(authQuery('/api/scan'), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ target, mode, enable_ai }),
    });
    const j = await r.json();
    if (j.error) throw new Error(j.error);
    beginJob(j.job_id);
  } catch (e) {
    setBusy(false);
    setStatus('错误: ' + e.message, 'error');
    appendLog('启动失败: ' + e.message, 'error');
  }
}

async function startUploadScan(files) {
  const { mode, enable_ai } = currentScanOptions();
  beginScanUI();
  try {
    const fd = new FormData();
    files.forEach(f => fd.append('files', f));
    fd.append('mode', mode);
    fd.append('enable_ai', String(enable_ai));
    const r = await fetch(authQuery('/api/upload'), { method: 'POST', body: fd });
    const j = await r.json();
    if (j.error) throw new Error(j.error);
    beginJob(j.job_id);
  } catch (e) {
    setBusy(false);
    setStatus('错误: ' + e.message, 'error');
    appendLog('启动失败: ' + e.message, 'error');
  }
}

function isAllowedUpload(f) {
  const name = f.name.toLowerCase();
  return UPLOAD_EXTS.some(ext => name.endsWith(ext));
}

function renderFileList() {
  const box = $('#file-list');
  const summary = $('#file-name');
  if (!selectedFiles.length) {
    box.innerHTML = '';
    summary.textContent = '未选择文件';
    return;
  }
  summary.textContent = `已选择 ${selectedFiles.length} 个文件`;
  box.innerHTML = selectedFiles.map((f, i) =>
    `<span class="file-chip">${esc(f.name)}<button type="button" class="chip-x" data-i="${i}">×</button></span>`
  ).join('');
  box.querySelectorAll('.chip-x').forEach(btn => {
    btn.onclick = () => {
      selectedFiles.splice(parseInt(btn.dataset.i, 10), 1);
      renderFileList();
    };
  });
}

function addFiles(files) {
  let added = 0;
  for (const f of files) {
    if (!isAllowedUpload(f)) continue;
    const dup = selectedFiles.some(s => s.name === f.name && s.size === f.size);
    if (!dup) { selectedFiles.push(f); added++; }
  }
  renderFileList();
  if (added < files.length) setStatus(`已忽略 ${files.length - added} 个不支持或重复的文件`, 'error');
}

async function poll() {
  try {
    const r = await fetch(authQuery('/api/status/' + jobId));
    const j = await r.json();
    if (j.status === 'done') {
      clearInterval(pollTimer);
      closeStream();
      setBusy(false);
      setStatus('完成', 'done');
      $('#progress').classList.add('hidden');
      render(j.result);
    } else if (j.status === 'error') {
      clearInterval(pollTimer);
      closeStream();
      setBusy(false);
      setStatus('错误: ' + (j.error || '未知'), 'error');
    }
  } catch (e) {
    clearInterval(pollTimer);
    closeStream();
    setBusy(false);
    setStatus('连接中断', 'error');
  }
}

function render(result) {
  $('#empty').classList.add('hidden');
  $('#result').classList.remove('hidden');

  $('#download-report').href = authQuery('/api/report/' + jobId);

  $('#security-score').textContent = result.security_score ?? '-';
  $('#risk-score').textContent = result.overall_risk ?? '-';

  const verdict = $('#verdict');
  verdict.innerHTML = `
    <div class="v-label">可靠性结论 (${esc(result.risk_level)})</div>
    <div class="v-text">${esc(result.reliability_verdict)}</div>
    <div class="v-text" style="color:var(--dim);font-size:12px;margin-top:4px">
      ${result.total_files} 文件 · ${result.total_findings} 发现 · ${result.scan_duration_seconds}s
    </div>`;

  renderSubScores(result.category_scores);
  renderSevCounts(result.severity_counts);
  renderFindings(result.findings);
}

function renderSubScores(scores) {
  const box = $('#sub-scores');
  if (!scores) { box.innerHTML = ''; return; }
  box.innerHTML = Object.entries(scores).map(([name, score]) => `
    <div class="sub-bar">
      <div class="top"><span>${esc(name)}</span><span>${score}</span></div>
      <div class="track"><div class="fill" style="width:${Number(score) || 0}%"></div></div>
    </div>`).join('');
}

function renderSevCounts(counts) {
  const box = $('#sev-counts');
  if (!counts) { box.innerHTML = ''; return; }
  box.innerHTML = Object.entries(counts).map(([k, n]) => `
    <div class="sev-item ${esc(k)}"><div class="n">${n}</div><div class="l">${sevNames[k] || k}</div></div>`).join('');
}

function renderFindings(list) {
  findings = list || [];
  $('#finding-count').textContent = findings.length;
  const box = $('#findings');
  if (!findings.length) {
    box.innerHTML = '<div style="color:var(--faint)">未发现问题</div>';
    return;
  }
  box.innerHTML = findings.map((f, i) => `
    <div class="finding" data-index="${i}">
      <div class="f-top">
        <span class="badge ${esc((f.severity || 'info').toLowerCase())}">${esc(f.severity)}</span>
        <span class="f-title">${esc(f.vulnerability_type || f.title)}</span>
      </div>
      <div class="f-meta">${esc(f.file_path || '')}${f.line_no ? ':' + f.line_no : ''} · ${esc(f.category || '')}</div>
    </div>`).join('');
  box.querySelectorAll('.finding').forEach(el => {
    el.onclick = () => openDetail(parseInt(el.dataset.index, 10));
  });
}

function openDetail(i) {
  const f = findings[i];
  const sev = (f.severity || 'info').toLowerCase();
  const fix = f.fix_suggestion;
  $('#modal').innerHTML = `
    <div class="modal-head">
      <div>
        <span class="badge ${esc(sev)}">${esc(f.severity)}</span>
        <h3>${esc(f.vulnerability_type || f.title)}</h3>
      </div>
      <button class="modal-close" onclick="closeModal()">&#10005;</button>
    </div>
    <div class="modal-body">
      ${f.file_path ? `<div style="color:var(--dim);font-size:12px">${esc(f.file_path)}${f.line_no ? ':' + f.line_no : ''}</div>` : ''}
      ${f.ai_analysis ? `<div><h4>问题描述</h4><p>${esc(f.ai_analysis)}</p></div>` : ''}
      ${f.attack_path ? `<div><h4>攻击路径</h4><pre>${esc(f.attack_path)}</pre></div>` : ''}
      ${f.vulnerable_code ? `<div><h4>漏洞代码</h4><pre>${esc(f.vulnerable_code)}</pre></div>` : ''}
      ${fix ? `<div><h4>修复建议</h4><pre>${esc(fix.description)}</pre>${fix.safe_code ? `<pre>${esc(fix.safe_code)}</pre>` : ''}</div>` : ''}
      <div id="repair-area">
        <button class="btn primary" onclick="doRepair(${i})">AI 自动修复</button>
      </div>
    </div>`;
  $('#modal-overlay').classList.add('show');
}

function closeModal() {
  $('#modal-overlay').classList.remove('show');
}

async function doRepair(i) {
  const area = $('#repair-area');
  area.innerHTML = '<div style="color:var(--dim)">正在生成并应用修复...</div>';
  try {
    const r = await fetch(authQuery('/api/repair'), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ job_id: jobId, finding_index: i }),
    });
    const j = await r.json();
    if (j.error) { area.innerHTML = `<div style="color:var(--red)">${esc(j.error)}</div>`; return; }
    area.innerHTML = `
      <div class="repair-box">
        <div class="repair-scores">
          <div class="before">Before <b>${j.before_score}</b></div>
          <div class="after">After <b>${j.after_score}</b></div>
          <div>漏洞消失: <b style="color:${j.verified_fixed ? 'var(--green)' : 'var(--red)'}">${j.verified_fixed ? '是' : '否'}</b></div>
        </div>
        ${j.diff ? `<h4>变更</h4><pre class="repair-diff">${esc(j.diff)}</pre>` : ''}
        ${j.message ? `<div style="font-size:12px;color:var(--dim)">${esc(j.message)}</div>` : ''}
      </div>`;
  } catch (e) {
    area.innerHTML = `<div style="color:var(--red)">修复失败: ${esc(e.message)}</div>`;
  }
}

$('#scan-btn').onclick = startScan;
$('#upload-btn').onclick = () => {
  if (!selectedFiles.length) { setStatus('请先选择文件', 'error'); return; }
  startUploadScan(selectedFiles);
};

const dropZone = $('#drop-zone');
const fileInput = $('#file-input');
dropZone.onclick = e => {
  if (e.target === fileInput) return;
  fileInput.click();
};
dropZone.ondragover = e => { e.preventDefault(); dropZone.classList.add('drag'); };
dropZone.ondragleave = () => dropZone.classList.remove('drag');
dropZone.ondrop = e => {
  e.preventDefault();
  dropZone.classList.remove('drag');
  addFiles(Array.from(e.dataTransfer.files));
};
fileInput.onchange = () => {
  addFiles(Array.from(fileInput.files));
  fileInput.value = '';
};
$('#modal-overlay').onclick = e => { if (e.target === $('#modal-overlay')) closeModal(); };
document.addEventListener('keydown', e => { if (e.key === 'Escape') closeModal(); });
