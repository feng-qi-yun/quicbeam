(() => {
  'use strict';

  const MAX_POINTS = 120;
  const state = {
    ui: null,
    selectedRole: 'server',
    serverPresetId: 'moonlight-ssh',
    clientPresetId: 'moonlight-ssh',
    serverRules: [],
    clientRules: [],
    history: [],
    logs: [],
    es: null,
  };

  const $ = (id) => document.getElementById(id);

  function showToast(msg, ms = 2600) {
    const el = $('toast');
    el.textContent = msg;
    el.classList.remove('hidden');
    clearTimeout(showToast._t);
    showToast._t = setTimeout(() => el.classList.add('hidden'), ms);
  }

  async function api(path, opts = {}) {
    const res = await fetch(path, {
      headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
      ...opts,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    return data;
  }

  function cloneRules(rules) {
    return (rules || []).map((r) => ({
      name: r.name || '',
      proto: r.proto || 'tcp',
      listen: r.listen || '',
      target: r.target || '',
    }));
  }

  function findPreset(id) {
    const list = (state.ui && state.ui.presets) || [];
    return list.find((p) => p.id === id) || list[0] || { id: 'custom', forwards: [] };
  }

  // ==================== PRESETS & RULES EDITOR ====================
  function renderPresetGrid(containerId, activeId, onSelect) {
    const container = $(containerId);
    container.innerHTML = '';
    const presets = (state.ui && state.ui.presets) || [];
    presets.forEach((p) => {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = `preset-card${p.id === activeId ? ' active' : ''}`;
      btn.innerHTML = `
        <div class="preset-title">${escapeHtml(p.name)}</div>
        <div class="preset-desc">${escapeHtml(p.description)}</div>
        <div class="preset-count">${p.forwards.length} 条映射规则</div>
      `;
      btn.addEventListener('click', () => onSelect(p));
      container.appendChild(btn);
    });
  }

  function renderRulesEditor(containerId, rules, onChange) {
    const container = $(containerId);
    container.innerHTML = '';
    if (!rules.length) {
      container.innerHTML = '<div class="muted">暂无转发规则，点击右上角「+ 添加规则」添加。</div>';
      return;
    }
    rules.forEach((rule, idx) => {
      const row = document.createElement('div');
      row.className = 'rule-row';
      row.innerHTML = `
        <input type="text" data-k="name" placeholder="名称" value="${escapeAttr(rule.name)}" />
        <select data-k="proto">
          <option value="tcp" ${rule.proto === 'tcp' ? 'selected' : ''}>TCP</option>
          <option value="udp" ${rule.proto === 'udp' ? 'selected' : ''}>UDP</option>
        </select>
        <input type="text" data-k="listen" placeholder="127.0.0.1:2222" value="${escapeAttr(rule.listen)}" />
        <input type="text" data-k="target" placeholder="127.0.0.1:22" value="${escapeAttr(rule.target)}" />
        <button type="button" class="btn btn-ghost btn-sm">删除</button>
      `;
      row.querySelectorAll('input, select').forEach((inp) => {
        inp.addEventListener('input', () => {
          rules[idx][inp.dataset.k] = inp.value.trim();
          onChange();
        });
      });
      row.querySelector('button').addEventListener('click', () => {
        rules.splice(idx, 1);
        renderRulesEditor(containerId, rules, onChange);
        onChange();
      });
      container.appendChild(row);
    });
  }

  function switchRole(role) {
    state.selectedRole = role;
    $('card-role-server').classList.toggle('active', role === 'server');
    $('card-role-client').classList.toggle('active', role === 'client');
    $('panel-server').classList.toggle('hidden', role !== 'server');
    $('panel-client').classList.toggle('hidden', role !== 'client');
  }

  function selectServerPreset(p) {
    state.serverPresetId = p.id;
    state.serverRules = cloneRules(p.forwards);
    renderPresetGrid('server-presets', state.serverPresetId, selectServerPreset);
    renderRulesEditor('srv-rules-editor', state.serverRules, () => {});
  }

  function selectClientPreset(p) {
    state.clientPresetId = p.id;
    state.clientRules = cloneRules(p.forwards);
    renderPresetGrid('client-presets', state.clientPresetId, selectClientPreset);
    renderRulesEditor('cli-rules-editor', state.clientRules, () => {});
  }

  // ==================== VIEWS ====================
  function renderView() {
    const ui = state.ui;
    if (!ui) return;

    $('app-version').textContent = `v${ui.version || '0.1.0'}`;

    if (!ui.configured) {
      $('view-setup').classList.remove('hidden');
      $('view-dashboard').classList.add('hidden');
      $('topbar-actions').classList.add('hidden');

      renderPresetGrid('server-presets', state.serverPresetId, selectServerPreset);
      renderPresetGrid('client-presets', state.clientPresetId, selectClientPreset);
      renderRulesEditor('srv-rules-editor', state.serverRules, () => {});
      renderRulesEditor('cli-rules-editor', state.clientRules, () => {});
      return;
    }

    $('view-setup').classList.add('hidden');
    $('view-dashboard').classList.remove('hidden');
    $('topbar-actions').classList.remove('hidden');

    const cfg = ui.config || {};
    const isServer = cfg.role === 'server';
    $('dash-role').textContent = isServer ? 'SERVER · 服务端' : 'CLIENT · 客户端';
    $('btn-show-pairing').classList.toggle('hidden', !(isServer && cfg.pairing_code));

    const toggleBtn = $('btn-toggle-tunnel');
    if (ui.running) {
      toggleBtn.textContent = '停止隧道';
      toggleBtn.className = 'btn btn-danger';
    } else {
      toggleBtn.textContent = '启动隧道';
      toggleBtn.className = 'btn btn-primary';
    }

    if (ui.last_error) {
      $('dash-error').textContent = `运行异常: ${ui.last_error}`;
      $('dash-error').classList.remove('hidden');
      maybeShowPermDeniedModal(ui);
    } else {
      $('dash-error').classList.add('hidden');
      state.lastPermErrShown = '';
    }

    renderForwardsTable(cfg);
    renderLogs();
    if (state.history.length > 0) {
      updateMetricsUI(state.history[state.history.length - 1]);
    }
    drawAllCharts();
  }

  function renderForwardsTable(cfg) {
    const tbody = $('forwards-tbody');
    tbody.innerHTML = '';
    const forwards = cfg.forwards || [];
    forwards.forEach((f) => {
      const tr = document.createElement('tr');
      tr.innerHTML = `
        <td>${escapeHtml(f.name)}</td>
        <td>${escapeHtml((f.proto || '').toUpperCase())}</td>
        <td>${escapeHtml(f.listen)}</td>
        <td>${escapeHtml(f.target)}</td>
      `;
      tbody.appendChild(tr);
    });
    if (!forwards.length) {
      tbody.innerHTML = '<tr><td colspan="4" class="muted">当前无转发规则</td></tr>';
    }

    const tips = $('quick-connect-tips');
    tips.innerHTML = '';
    if (cfg.role === 'client') {
      const hasMoonlight = forwards.some((f) => (f.name || '').includes('sunshine'));
      const hasSSH = forwards.some((f) => (f.name || '').includes('ssh'));
      if (hasMoonlight) {
        tips.innerHTML += '<div class="tip-pill">🎮 Moonlight 串流：手动添加主机 <code>127.0.0.1</code> 即可</div>';
      }
      if (hasSSH) {
        tips.innerHTML += '<div class="tip-pill">🔐 SSH 连接：<code>ssh -p 2222 127.0.0.1</code></div>';
      }
    } else {
      tips.innerHTML = `<div class="tip-pill">📡 服务端监听 <code>${escapeHtml(cfg.listen_addr || ':443')}</code> · 放行目标 <code>${escapeHtml((cfg.allowed_targets || ['127.0.0.1']).join(', '))}</code></div>`;
    }
  }

  function renderLogs() {
    const list = $('log-list');
    list.innerHTML = '';
    const slice = state.logs.slice(-150);
    slice.forEach((e) => list.appendChild(createLogEl(e)));
    list.scrollTop = list.scrollHeight;
  }

  function createLogEl(e) {
    const div = document.createElement('div');
    div.className = 'log-item';
    const ts = new Date(e.time_ms).toLocaleTimeString();
    div.innerHTML = `<span class="log-time">${ts}</span><span class="log-lvl-${escapeAttr(e.level)}">[${escapeHtml(e.level)}]</span><span>${escapeHtml(e.msg)}</span> <span class="muted">${escapeHtml(e.attrs || '')}</span>`;
    return div;
  }

  function updateMetricsUI(pt) {
    if (!pt) return;
    const dot = $('dash-state-dot');
    const txt = $('dash-state-text');
    const map = {
      connected: ['dot-green', '已连接'],
      waiting: ['dot-yellow', '等待客户端连接'],
      connecting: ['dot-yellow', '正在连接 / 重连中'],
      stopped: ['dot-gray', '已停止'],
      error: ['dot-red', '启动异常'],
    };
    const [cls, label] = map[pt.state] || ['dot-gray', pt.state];
    dot.className = `status-dot ${cls}`;
    txt.textContent = label;

    $('dash-peer').textContent = pt.remote_addr ? `对端: ${pt.remote_addr}` : '';
    $('dash-uptime').textContent = pt.connected ? `已连接: ${formatDuration(pt.uptime_sec)}` : '运行时间: --';

    const mtuEl = $('dash-mtu');
    if (pt.max_datagram_size > 0) {
      mtuEl.textContent = `MaxDatagram: ${pt.max_datagram_size} B`;
      mtuEl.classList.toggle('warn', pt.max_datagram_size < 1200);
    } else {
      mtuEl.textContent = 'MaxDatagram: --';
      mtuEl.classList.remove('warn');
    }

    $('kpi-tx').textContent = fmt(pt.tx_mbps);
    $('kpi-rx').textContent = fmt(pt.rx_mbps);
    $('kpi-udp').textContent = `${fmt(pt.udp_tx_mbps)} / ${fmt(pt.udp_rx_mbps)}`;
    $('kpi-rtt').textContent = pt.connected ? fmt(pt.latest_rtt_ms) : '--';
    $('kpi-srtt').textContent = pt.connected ? fmt(pt.smoothed_rtt_ms) : '--';
    $('kpi-jitter').textContent = pt.connected ? fmt(pt.jitter_ms) : '--';
    $('kpi-loss').textContent = fmt(pt.loss_pct);
    $('kpi-frags').textContent = (pt.frags_per_sec || 0).toFixed(1);
    $('kpi-cwnd').textContent = Math.round(pt.cwnd_kb || 0);
    $('kpi-tcp-active').textContent = pt.tcp_active || 0;
    $('kpi-tcp-total').textContent = pt.tcp_total || 0;
  }

  // ==================== LIGHTWEIGHT CANVAS LINE CHARTS ====================
  function drawLineChart(canvasId, series, opts = {}) {
    const canvas = $(canvasId);
    if (!canvas || canvas.offsetWidth === 0) return;
    const dpr = window.devicePixelRatio || 1;
    const w = canvas.clientWidth;
    const h = canvas.clientHeight;
    if (canvas.width !== Math.round(w * dpr) || canvas.height !== Math.round(h * dpr)) {
      canvas.width = Math.round(w * dpr);
      canvas.height = Math.round(h * dpr);
    }
    const ctx = canvas.getContext('2d');
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);

    const pad = { top: 12, right: 12, bottom: 20, left: 44 };
    const pw = w - pad.left - pad.right;
    const ph = h - pad.top - pad.bottom;

    let maxVal = opts.minMax || 1;
    series.forEach((s) => {
      s.data.forEach((v) => {
        if (v > maxVal) maxVal = v;
      });
    });
    maxVal = niceCeil(maxVal * 1.15);

    // Grid lines & Y labels
    ctx.strokeStyle = 'rgba(148, 163, 184, 0.14)';
    ctx.fillStyle = '#94a3b8';
    ctx.font = '11px ui-monospace, monospace';
    ctx.textAlign = 'right';
    ctx.textBaseline = 'middle';

    const ticks = 4;
    for (let i = 0; i <= ticks; i++) {
      const y = pad.top + (ph * i) / ticks;
      const val = maxVal * (1 - i / ticks);
      ctx.beginPath();
      ctx.moveTo(pad.left, y);
      ctx.lineTo(w - pad.right, y);
      ctx.stroke();
      ctx.fillText(val >= 100 ? Math.round(val).toString() : val.toFixed(1), pad.left - 6, y);
    }

    // X time hint
    ctx.textAlign = 'left';
    ctx.fillText(`-${MAX_POINTS}s`, pad.left, h - 6);
    ctx.textAlign = 'right';
    ctx.fillText('now', w - pad.right, h - 6);

    // Draw series
    series.forEach((s) => {
      const data = s.data;
      if (data.length < 2) return;
      ctx.beginPath();
      ctx.strokeStyle = s.color;
      ctx.lineWidth = 2;
      ctx.lineJoin = 'round';
      const offset = MAX_POINTS - data.length;
      data.forEach((v, i) => {
        const x = pad.left + ((offset + i) / (MAX_POINTS - 1)) * pw;
        const y = pad.top + ph - (Math.min(v, maxVal) / maxVal) * ph;
        if (i === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      });
      ctx.stroke();
    });
  }

  function drawAllCharts() {
    const h = state.history;
    drawLineChart('chart-throughput', [
      { color: '#38bdf8', data: h.map((p) => p.tx_mbps || 0) },
      { color: '#34d399', data: h.map((p) => p.rx_mbps || 0) },
    ], { minMax: 1 });

    drawLineChart('chart-rtt', [
      { color: '#a78bfa', data: h.map((p) => p.latest_rtt_ms || 0) },
      { color: '#fbbf24', data: h.map((p) => p.jitter_ms || 0) },
    ], { minMax: 10 });

    drawLineChart('chart-loss', [
      { color: '#f87171', data: h.map((p) => p.loss_pct || 0) },
      { color: '#fb923c', data: h.map((p) => p.frags_per_sec || 0) },
    ], { minMax: 5 });

    drawLineChart('chart-cwnd', [
      { color: '#2dd4bf', data: h.map((p) => p.cwnd_kb || 0) },
      { color: '#60a5fa', data: h.map((p) => p.tcp_active || 0) },
    ], { minMax: 16 });
  }

  // ==================== SSE LIVE STREAM ====================
  function connectSSE() {
    if (state.es) state.es.close();
    const es = new EventSource('/api/events');
    state.es = es;

    es.addEventListener('metric', (ev) => {
      const pt = JSON.parse(ev.data);
      state.history.push(pt);
      if (state.history.length > MAX_POINTS) state.history.shift();
      if (state.ui && state.ui.configured) {
        updateMetricsUI(pt);
        drawAllCharts();
      }
    });

    es.addEventListener('log', (ev) => {
      const entry = JSON.parse(ev.data);
      state.logs.push(entry);
      if (state.logs.length > 200) state.logs.shift();
      const list = $('log-list');
      if (list && !$('tab-logs').classList.contains('hidden')) {
        list.appendChild(createLogEl(entry));
        if (list.children.length > 160) list.removeChild(list.firstChild);
        list.scrollTop = list.scrollHeight;
      }
    });

    es.addEventListener('state', (ev) => {
      state.ui = JSON.parse(ev.data);
      renderView();
    });
  }

  function setSetupProgress(prefix, pct, text) {
    const wrap = $(`${prefix}-progress`);
    const bar = $(`${prefix}-progress-bar`);
    const lbl = $(`${prefix}-progress-text`);
    if (pct === null) {
      wrap.classList.add('hidden');
      bar.style.width = '0%';
      lbl.textContent = '';
      return;
    }
    wrap.classList.remove('hidden');
    bar.style.width = `${pct}%`;
    lbl.textContent = text;
  }

  // ==================== SETUP ACTIONS ====================
  async function submitServerSetup(useDefault) {
    const btns = [$('btn-server-quick'), $('btn-server-submit')];
    btns.forEach((b) => { b.disabled = true; });
    try {
      setSetupProgress('srv', 25, '正在生成 TLS 1.3 自签证书与随机 PSK...');
      let body;
      if (useDefault) {
        const def = findPreset('moonlight-ssh');
        body = {
          listen_addr: ':443',
          public_addr: $('srv-public-addr').value.trim(),
          server_name: 'www.cloudflare.com',
          preset_id: def.id,
          forwards: def.forwards,
          allowed_targets: ['127.0.0.1'],
        };
      } else {
        const sigUrl = $('srv-signal-url').value.trim();
        body = {
          listen_addr: $('srv-listen-addr').value.trim() || ':443',
          public_addr: $('srv-public-addr').value.trim(),
          server_name: $('srv-sni').value.trim() || 'www.cloudflare.com',
          preset_id: state.serverPresetId,
          forwards: state.serverRules,
          allowed_targets: ['127.0.0.1'],
          signal: sigUrl ? {
            url: sigUrl,
            room: $('srv-signal-room').value.trim() || 'quicbeam-room',
            token: $('srv-signal-token').value.trim(),
            hole_punch: $('srv-hole-punch').checked,
            prefer_ipv6: $('srv-prefer-ipv6').checked,
          } : null,
        };
      }
      setSetupProgress('srv', 65, '正在保存配置、生成配对码并启动 QUIC 服务端...');
      state.ui = await api('/api/setup/server', { method: 'POST', body: JSON.stringify(body) });
      setSetupProgress('srv', 100, '服务端已就绪');
      state.history = state.ui.history || [];
      renderView();
      if (state.ui.config && state.ui.config.pairing_code) {
        openPairingModal(state.ui.config.pairing_code);
      }
      showToast('服务端已启动，请复制配对码到客户端');
    } catch (err) {
      showToast(`启动失败: ${err.message}`, 4000);
    } finally {
      btns.forEach((b) => { b.disabled = false; });
      setSetupProgress('srv', null, '');
    }
  }

  async function submitClientSetup(useDefault) {
    const code = $('cli-pairing-code').value.trim();
    if (!code) {
      showToast('请先粘贴服务端生成的配对码 (qb1://...)', 3500);
      $('cli-pairing-code').focus();
      return;
    }
    const btns = [$('btn-client-quick'), $('btn-client-submit')];
    btns.forEach((b) => { b.disabled = true; });
    try {
      setSetupProgress('cli', 35, '正在校验配对码与证书指纹...');
      const body = {
        pairing_code: code,
        remote_addr: $('cli-remote-addr').value.trim(),
        preset_id: useDefault ? '' : state.clientPresetId,
        forwards: useDefault ? [] : state.clientRules,
      };
      setSetupProgress('cli', 75, '正在绑定本地转发端口并启动 QUIC 客户端...');
      state.ui = await api('/api/setup/client', { method: 'POST', body: JSON.stringify(body) });
      setSetupProgress('cli', 100, '客户端已启动');
      state.history = state.ui.history || [];
      renderView();
      showToast('客户端已保存配置并开始连接');
    } catch (err) {
      showToast(`连接配置失败: ${err.message}`, 4000);
    } finally {
      btns.forEach((b) => { b.disabled = false; });
      setSetupProgress('cli', null, '');
    }
  }

  async function decodeClientCode() {
    const code = $('cli-pairing-code').value.trim();
    const hint = $('cli-decode-status');
    if (!code) {
      hint.textContent = '';
      hint.className = 'hint';
      return;
    }
    try {
      const p = await api('/api/pairing/decode', { method: 'POST', body: JSON.stringify({ code }) });
      if (p.addr) $('cli-remote-addr').value = p.addr;
      if (p.preset) state.clientPresetId = p.preset;
      if (p.forwards && p.forwards.length) {
        state.clientRules = cloneRules(p.forwards);
      }
      renderPresetGrid('client-presets', state.clientPresetId, selectClientPreset);
      renderRulesEditor('cli-rules-editor', state.clientRules, () => {});
      const pinShort = p.cert_sha256 ? `${p.cert_sha256.slice(0, 12)}...` : '默认';
      hint.textContent = `✓ 配对码有效 · 证书指纹 ${pinShort} · 包含 ${(p.forwards || []).length} 条转发规则`;
      hint.className = 'hint ok';
    } catch (err) {
      hint.textContent = `✗ ${err.message}`;
      hint.className = 'hint err';
    }
  }

  function openPairingModal(code) {
    $('modal-pairing-text').value = code;
    $('modal-pairing').classList.remove('hidden');
  }

  function maybeShowPermDeniedModal(ui) {
    const errText = (ui && ui.last_error) || '';
    const lower = errText.toLowerCase();
    if (!lower.includes('permission denied') || !lower.includes('bind')) {
      return;
    }
    if (state.lastPermErrShown === errText) {
      return;
    }
    state.lastPermErrShown = errText;
    $('modal-pairing').classList.add('hidden');
    $('perm-error-detail').textContent = errText;
    const exe = (ui && ui.executable) ? ui.executable : './quicbeam';
    $('perm-setcap-cmd').value = `sudo setcap cap_net_bind_service=+ep ${exe}`;
    $('modal-perm-denied').classList.remove('hidden');
  }

  // ==================== HELPERS ====================
  function fmt(v) { return (v || 0).toFixed(2); }
  function niceCeil(v) {
    if (v <= 1) return 1;
    const exp = Math.pow(10, Math.floor(Math.log10(v)));
    const f = v / exp;
    if (f <= 1.5) return 1.5 * exp;
    if (f <= 2) return 2 * exp;
    if (f <= 5) return 5 * exp;
    return 10 * exp;
  }
  function formatDuration(sec) {
    const s = Math.max(0, Math.floor(sec || 0));
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    const r = s % 60;
    return h > 0 ? `${h}h ${m}m ${r}s` : m > 0 ? `${m}m ${r}s` : `${r}s`;
  }
  function escapeHtml(s) {
    return String(s || '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }
  function escapeAttr(s) { return escapeHtml(s); }

  // ==================== BOOTSTRAP ====================
  async function init() {
    $('card-role-server').addEventListener('click', () => switchRole('server'));
    $('card-role-client').addEventListener('click', () => switchRole('client'));

    $('btn-server-quick').addEventListener('click', () => submitServerSetup(true));
    $('btn-server-submit').addEventListener('click', () => submitServerSetup(false));
    $('btn-client-quick').addEventListener('click', () => submitClientSetup(true));
    $('btn-client-submit').addEventListener('click', () => submitClientSetup(false));
    $('cli-pairing-code').addEventListener('input', decodeClientCode);

    $('btn-stun').addEventListener('click', async () => {
      const btn = $('btn-stun');
      const hint = $('stun-result');
      btn.disabled = true;
      hint.textContent = '正在通过 STUN 探测公网地址...';
      hint.className = 'hint';
      try {
        const res = await api('/api/stun', { method: 'POST' });
        const listen = ($('srv-listen-addr').value.trim() || ':443');
        const port = listen.includes(':') ? listen.split(':').pop() : '443';
        if (res.ipv4) {
          $('srv-public-addr').value = `${res.ipv4}:${port}`;
          hint.textContent = `✓ STUN (${res.stun_server}) 探测到公网 IPv4: ${res.ipv4}` + (res.ipv6 && res.ipv6.length ? ` · IPv6: ${res.ipv6[0]}` : '');
          hint.className = 'hint ok';
        } else if (res.ipv6 && res.ipv6.length) {
          $('srv-public-addr').value = `[${res.ipv6[0]}]:${port}`;
          hint.textContent = `✓ 探测到全局 IPv6: ${res.ipv6[0]}`;
          hint.className = 'hint ok';
        }
      } catch (err) {
        hint.textContent = `探测失败: ${err.message}`;
        hint.className = 'hint err';
      } finally {
        btn.disabled = false;
      }
    });

    $('btn-srv-add-rule').addEventListener('click', () => {
      state.serverPresetId = 'custom';
      state.serverRules.push({ name: 'custom', proto: 'tcp', listen: '127.0.0.1:8080', target: '127.0.0.1:8080' });
      renderRulesEditor('srv-rules-editor', state.serverRules, () => {});
    });
    $('btn-cli-add-rule').addEventListener('click', () => {
      state.clientPresetId = 'custom';
      state.clientRules.push({ name: 'custom', proto: 'tcp', listen: '127.0.0.1:8080', target: '127.0.0.1:8080' });
      renderRulesEditor('cli-rules-editor', state.clientRules, () => {});
    });

    $('btn-toggle-tunnel').addEventListener('click', async () => {
      try {
        const ep = state.ui.running ? '/api/tunnel/stop' : '/api/tunnel/start';
        state.ui = await api(ep, { method: 'POST' });
        renderView();
      } catch (err) {
        showToast(err.message, 3500);
      }
    });

    $('btn-restart-tunnel').addEventListener('click', async () => {
      try {
        state.ui = await api('/api/tunnel/restart', { method: 'POST' });
        renderView();
        showToast('已重启隧道');
      } catch (err) {
        showToast(err.message, 3500);
      }
    });

    $('btn-reset-setup').addEventListener('click', async () => {
      if (!confirm('确定要清除当前配对配置并重新选择服务端/客户端吗？')) return;
      state.ui = await api('/api/reset', { method: 'POST' });
      state.history = [];
      renderView();
    });

    $('btn-show-pairing').addEventListener('click', () => {
      if (state.ui && state.ui.config && state.ui.config.pairing_code) {
        openPairingModal(state.ui.config.pairing_code);
      }
    });
    $('btn-close-modal').addEventListener('click', () => $('modal-pairing').classList.add('hidden'));
    $('modal-pairing').querySelector('.modal-backdrop').addEventListener('click', () => $('modal-pairing').classList.add('hidden'));
    $('btn-copy-pairing').addEventListener('click', async () => {
      const txt = $('modal-pairing-text').value;
      try {
        await navigator.clipboard.writeText(txt);
        showToast('配对码已复制到剪贴板');
      } catch {
        $('modal-pairing-text').select();
        document.execCommand('copy');
        showToast('配对码已复制');
      }
    });

    $('btn-close-perm-modal').addEventListener('click', () => $('modal-perm-denied').classList.add('hidden'));
    $('modal-perm-denied').querySelector('.modal-backdrop').addEventListener('click', () => $('modal-perm-denied').classList.add('hidden'));
    $('btn-copy-setcap').addEventListener('click', async () => {
      const cmd = $('perm-setcap-cmd').value;
      try {
        await navigator.clipboard.writeText(cmd);
        showToast('授权命令已复制，请在终端执行后点击「启动隧道」');
      } catch {
        $('perm-setcap-cmd').select();
        document.execCommand('copy');
        showToast('授权命令已复制');
      }
    });
    $('btn-switch-8443').addEventListener('click', async () => {
      const btn = $('btn-switch-8443');
      btn.disabled = true;
      try {
        state.ui = await api('/api/server/listen', { method: 'POST', body: JSON.stringify({ listen_addr: ':8443' }) });
        $('modal-perm-denied').classList.add('hidden');
        state.lastPermErrShown = '';
        renderView();
        if (state.ui.config && state.ui.config.pairing_code) {
          openPairingModal(state.ui.config.pairing_code);
        }
        showToast('已切换到 :8443 并重新生成配对码');
      } catch (err) {
        showToast(`切换端口失败: ${err.message}`, 4000);
      } finally {
        btn.disabled = false;
      }
    });

    document.querySelectorAll('.tab').forEach((tab) => {
      tab.addEventListener('click', () => {
        document.querySelectorAll('.tab').forEach((t) => t.classList.remove('active'));
        tab.classList.add('active');
        const target = tab.dataset.tab;
        $('tab-forwards').classList.toggle('hidden', target !== 'forwards');
        $('tab-logs').classList.toggle('hidden', target !== 'logs');
        if (target === 'logs') renderLogs();
      });
    });

    window.addEventListener('resize', drawAllCharts);

    state.ui = await api('/api/state');
    const def = findPreset('moonlight-ssh');
    state.serverPresetId = def.id;
    state.clientPresetId = def.id;
    state.serverRules = cloneRules(def.forwards);
    state.clientRules = cloneRules(def.forwards);
    state.history = state.ui.history || [];
    state.logs = state.ui.logs || [];

    renderView();
    connectSSE();
  }

  init().catch((err) => {
    document.body.innerHTML = `<div style="padding:32px;color:#f87171">初始化失败: ${escapeHtml(err.message)}</div>`;
  });
})();
