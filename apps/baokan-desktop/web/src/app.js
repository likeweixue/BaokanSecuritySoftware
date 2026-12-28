/* 堡坎安全软件 · 桌面界面逻辑（原生 JS，零前端依赖） */
(() => {
  'use strict';

  const IN_TAURI = Boolean(window.__TAURI_INTERNALS__ && window.__TAURI_INTERNALS__.invoke);
  const $ = (s) => document.querySelector(s);
  const $$ = (s) => Array.from(document.querySelectorAll(s));

  if (!IN_TAURI) $('#demo-banner').hidden = false;

  // 浏览器预览用的示例数据（仅用于确认布局，不代表真实扫描结果）
  const demo = {
    config: {
      data_dir: 'C:\\Users\\likeweixue\\AppData\\Local\\BaokanSecurity',
      max_scan_file_size_mb: 64,
      max_scan_files: 200000,
      excluded_paths: [],
      popup_auto_close: false,
      popup_rules: [],
      disabled_handlers: [],
      cloud_lookup_enabled: false,
      cloud_endpoint: 'https://www.virustotal.com/api/v3/files/',
      secure_wipe_passes: 1,
    },
    info: null,
    lastScan: null,
    quarantine: [
      {
        id: '1766900000000_275a021bbfb6',
        file_name: 'eicar_test.txt',
        original_path: 'C:\\Users\\likeweixue\\Desktop\\eicar_test.txt',
        reason: '命中 ClamAV HDB 特征：Eicar-Test-Signature',
        quarantined_at: '2026-12-28T16:20:00+08:00',
        sha256: '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f',
        size: 68,
      },
    ],
    context: [
      { reg_path: 'HKCU\\Software\\Classes\\*\\shellex\\ContextMenuHandlers\\Adobe.Acrobat.ContextMenu', display_name: 'Adobe Acrobat', clsid: '{D25B2CAB-8A9A-4517-A9B2-CB869F705C60}', dll_path: 'C:\\Program Files\\Adobe\\Acrobat DC\\Acrobat\\Acrobat.dll', risk: 'normal', risk_reason: '常规第三方扩展', disabled: false },
      { reg_path: 'HKCU\\Software\\Classes\\*\\shellex\\ContextMenuHandlers\\7-Zip', display_name: '7-Zip', clsid: '{23170F69-40C1-278A-1000-000100020000}', dll_path: 'C:\\Program Files\\7-Zip\\7-zip.dll', risk: 'normal', risk_reason: '常规第三方扩展', disabled: false },
      { reg_path: 'HKCU\\Software\\Classes\\*\\shellex\\ContextMenuHandlers\\AdPromoExt', display_name: '极速推广助手', clsid: '{8C3E2B11-1F4A-4D7B-9C22-6E5A8D0B1F33}', dll_path: 'C:\\Users\\likeweixue\\AppData\\Local\\Temp\\adpromo.dll', risk: 'suspicious', risk_reason: '扩展 DLL 位于用户可写目录，流氓软件常用位置', disabled: false },
      { reg_path: 'HKLM\\Software\\Classes\\*\\shellex\\ContextMenuHandlers\\EncryptionMenu', display_name: '加密文件系统', clsid: '{A470F8CF-A1E8-4f65-8335-227475AA5C46}', dll_path: 'C:\\Windows\\System32\\shell32.dll', risk: 'system', risk_reason: '位于系统目录的内置扩展', disabled: false },
    ],
    trafficTick: 0,
  };

  async function invoke(cmd, args = {}) {
    if (IN_TAURI) return window.__TAURI_INTERNALS__.invoke(cmd, args);
    return demoInvoke(cmd, args);
  }

  function demoInvoke(cmd, args) {
    const ok = (v) => Promise.resolve(v);
    switch (cmd) {
      case 'engine_info':
        return ok(demo.info || {
          name: '堡坎安全软件', version: '0.1.0', platform: 'windows', arch: 'x86_64',
          user_mode_only: true, data_dir: demo.config.data_dir,
          rules: [
            { source: '内置 YARA', count: 1, hash_indicators: 1, pattern_indicators: 2 },
            { source: 'ClamAV HDB', count: 1, hash_indicators: 1, pattern_indicators: 0 },
            { source: '公开 IOC', count: 1, hash_indicators: 1, pattern_indicators: 0 },
          ],
        });
      case 'get_config': return ok(JSON.parse(JSON.stringify(demo.config)));
      case 'save_config': Object.assign(demo.config, args.config); return ok(null);
      case 'reload_rules': return ok((demo.info || {}).rules || []);
      case 'scan_path': {
        const report = {
          target: args.target, started_at: new Date().toISOString(), finished_at: new Date().toISOString(),
          files_scanned: 1286, files_skipped: 0, bytes_scanned: 348192244, rule_count: 3,
          detections: [{
            path: 'C:\\Users\\likeweixue\\Desktop\\eicar_test.txt', file_name: 'eicar_test.txt',
            sha256: '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f',
            size: 68, rule_id: 'BK-BUILTIN-EICAR', rule_name: 'EICAR 标准反病毒测试文件',
            severity: 'info', category: 'test', description: '国际通用的无害反病毒测试样本',
            source: 'builtin_yara', quarantined: false, quarantine_id: null,
          }],
          quarantined_items: [], errors: [],
        };
        demo.lastScan = report;
        return ok(report);
      }
      case 'cloud_lookup': return ok({ status: 'disabled', malicious: 0, suspicious: 0, engine: 'none', detail: '云查询默认关闭', checked_at: new Date().toISOString(), sha256: args.sha256 });
      case 'list_quarantine': return ok(demo.quarantine);
      case 'restore_quarantine': demo.quarantine = demo.quarantine.filter(x => x.id !== args.id); return ok('已还原');
      case 'delete_quarantine': demo.quarantine = demo.quarantine.filter(x => x.id !== args.id); return ok(null);
      case 'empty_quarantine': { const n = demo.quarantine.length; demo.quarantine = []; return ok(n); }
      case 'traffic_snapshot': {
        demo.trafficTick++;
        const base = demo.trafficTick * 48210;
        return ok({
          timestamp: new Date().toISOString(),
          total_bytes_sent: 2410000 + base, total_bytes_received: 18740000 + base * 7,
          note: '基于 TCP 连接 ESTATS 增量统计；UDP 仅显示连接数，不含字节数',
          interfaces: [
            { name: '以太网', index: 12, bytes_sent: 2410000 + base, bytes_received: 18740000 + base * 7 },
            { name: 'WLAN', index: 15, bytes_sent: 0, bytes_received: 0 },
          ],
          processes: [
            { pid: 4820, process_name: 'msedge.exe', process_path: 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe', bytes_sent: 980400 + base / 2, bytes_received: 12400200 + base * 4, connections: 14 },
            { pid: 9132, process_name: 'chrome.exe', process_path: 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe', bytes_sent: 642000 + base / 3, bytes_received: 4920000 + base * 2, connections: 9 },
            { pid: 2604, process_name: 'WeChat.exe', process_path: 'C:\\Program Files\\Tencent\\WeChat\\WeChat.exe', bytes_sent: 318000, bytes_received: 924000, connections: 5 },
            { pid: 7716, process_name: 'baokan-desktop.exe', process_path: 'C:\\Program Files\\Baokan\\baokan-desktop.exe', bytes_sent: 12000, bytes_received: 86000, connections: 2 },
          ],
        });
      }
      case 'list_popups': return ok([
        { hwnd: '0x2A0F18', title: '限时优惠！免费领取安装包', class_name: '#32770', pid: 12408, process_name: 'AdPromo.exe', process_path: 'C:\\Users\\likeweixue\\AppData\\Local\\Temp\\AdPromo.exe', topmost: true, suspicious: true, suspicion_reason: '标题含广告/推广关键词；进程位于用户可写目录', matched_rule: null, width: 460, height: 320 },
        { hwnd: '0x1C04A2', title: '资源管理器', class_name: 'CabinetWClass', pid: 5104, process_name: 'explorer.exe', process_path: 'C:\\Windows\\explorer.exe', topmost: false, suspicious: false, suspicion_reason: '', matched_rule: null, width: 1024, height: 680 },
      ]);
      case 'close_popup': case 'minimize_popup': case 'popup_auto_close': return ok([]);
      case 'add_popup_rule': demo.config.popup_rules.push(args.rule); return ok(null);
      case 'remove_popup_rule': demo.config.popup_rules = demo.config.popup_rules.filter(r => r.key !== args.key); return ok(null);
      case 'list_context_handlers': return ok(demo.context);
      case 'toggle_context_handler': {
        const item = demo.context.find(c => c.reg_path === args.reg_path);
        if (item) item.disabled = args.enable;
        return ok(args.enable ? '已恢复右键菜单项' : '已禁用右键菜单项（可随时恢复）');
      }
      case 'inspect_destroy': return ok({
        path: args.path, exists: true, is_file: true, size: 245760,
        guarded: false, guard_reason: null, can_wipe: true,
        locks: [{ pid: 12408, process_name: 'AdPromo.exe', app_name: 'AdPromo.exe', service_name: '', restartable: true, trusted: false }],
        advice: '检测到占用进程；可先关闭相关程序，或勾选「请求占用程序退出」',
      });
      case 'destroy_file': return ok({
        path: args.path, success: true, method: '覆盖 1 遍后删除', bytes_wiped: 245760,
        locks: [], backup_id: null, message: '文件已彻底删除',
      });
      default: return ok(null);
    }
  }

  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const fmtBytes = (n) => {
    const v = Number(n || 0);
    if (v < 1024) return `${v} B`;
    if (v < 1024 ** 2) return `${(v / 1024).toFixed(1)} KB`;
    if (v < 1024 ** 3) return `${(v / 1024 ** 2).toFixed(2)} MB`;
    return `${(v / 1024 ** 3).toFixed(2)} GB`;
  };
  const badge = (text, cls = 'info') => `<span class="badge ${cls}">${esc(text)}</span>`;

  let toastTimer = null;
  function toast(msg, isError = false) {
    const el = $('#toast');
    el.textContent = msg;
    el.className = isError ? 'toast error' : 'toast';
    el.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { el.hidden = true; }, 4200);
  }

  async function run(cmd, args) {
    try {
      return await invoke(cmd, args);
    } catch (e) {
      toast(String(e), true);
      throw e;
    }
  }

  const VIEW_META = {
    dashboard: ['概览', '像贵州山地的堡坎护墙一样，守住系统边界'],
    scan: ['病毒扫描', 'YARA 子集规则 · ClamAV 特征 · 公开 IOC 哈希 · 隔离区'],
    traffic: ['流量监控', '逐进程上传 / 下载统计，纯用户态 IP Helper 实现'],
    popup: ['弹窗管理', '识别并管控广告弹窗，绝不触碰系统窗口'],
    context: ['右键管理', '枚举并可逆禁用资源管理器右键扩展，防止流氓软件占用'],
    destroy: ['文件毁灭', 'Restart Manager 查占用 + 安全覆盖 + 关键路径保护'],
    quarantine: ['隔离区', '命中文件可还原，误操作有退路'],
    settings: ['设置', '扫描边界、云查询与规则说明'],
  };

  let currentView = 'dashboard';
  function setView(name) {
    currentView = name;
    $$('.nav-item').forEach(b => b.classList.toggle('active', b.dataset.view === name));
    $$('.view').forEach(v => v.classList.toggle('active', v.id === `view-${name}`));
    $('#view-title').textContent = VIEW_META[name][0];
    $('#view-sub').textContent = VIEW_META[name][1];
    if (name === 'dashboard') loadDashboard();
    if (name === 'traffic') refreshTraffic();
    if (name === 'popup') { refreshPopups(); refreshPopupRules(); }
    if (name === 'context') refreshContext();
    if (name === 'quarantine') refreshQuarantine();
    if (name === 'settings') loadSettings();
  }

  async function loadEngine() {
    try {
      const info = await run('engine_info');
      const total = info.rules.reduce((a, r) => a + r.count, 0);
      $('#engine-chip').textContent = `规则 ${total} 条 · 用户态 v${info.version}`;
      $('#foot-version').textContent = `版本 ${info.version} · WorkBuddy & likeweixue`;
      $('#rule-summary').textContent = info.rules.map(r => `${r.source} ${r.count}`).join(' · ');
      $('#about-box').innerHTML = `
        <p><strong>堡坎</strong>是贵州山地民居中保护宅基地、防止垮塌的护墙，不是供人居住的堡垒。
        本软件把自己定位成系统边界的护墙：不追求大而全，先把扫描、流量、弹窗、右键、强力删除做扎实。</p>
        <p>核心架构：<strong>Rust (baokan-core) + Tauri v2 + 原生 JS</strong>。核心引擎与 Windows 模块可在
        macOS/Linux 上交叉编译检查，界面零 npm 依赖。</p>
        <p>数据目录：<span class="mono">${esc(info.data_dir)}</span><br/>
        平台：${esc(info.platform)} / ${esc(info.arch)} · 用户态运行：${info.user_mode_only ? '是' : '否'}</p>
        <div class="rule-tags">${info.rules.map(r => badge(`${r.source} × ${r.count}`, 'info')).join('')}</div>`;
    } catch (_) { /* run() 已提示 */ }
  }

  async function loadDashboard() {
    const [info, quar] = await Promise.all([
      invoke('engine_info').catch(() => null),
      invoke('list_quarantine').catch(() => []),
    ]);
    const ruleCount = info ? info.rules.reduce((a, r) => a + r.count, 0) : 0;
    $('#dash-stats').innerHTML = `
      <div class="stat-box"><div class="stat-num">${ruleCount}</div><div class="stat-label">生效规则</div></div>
      <div class="stat-box"><div class="stat-num">${(quar || []).length}</div><div class="stat-label">隔离文件</div></div>
      <div class="stat-box"><div class="stat-num">0</div><div class="stat-label">内核驱动</div></div>
      <div class="stat-box"><div class="stat-num">5</div><div class="stat-label">核心能力</div></div>`;

    const modules = [
      ['◎', '病毒库扫描', 'SHA-256 哈希、YARA 子集特征、ClamAV HDB/LDB 与公开 IOC；只读扫描 + 保守隔离。', 'scan'],
      ['⇅', '流量监控', '基于 GetExtendedTcpTable 与 ESTATS 统计每个进程的上传、下载增量，含网卡总流量。', 'traffic'],
      ['⊞', '弹窗管理', '枚举可见顶层窗口，识别广告关键词与可疑进程，支持手动关闭与黑名单自动清理。', 'popup'],
      ['☰', '右键管理', '读取注册表 Shell 扩展并解析 CLSID/DLL，可疑项可一键禁用并随时恢复。', 'context'],
      ['✕', '文件毁灭', 'Restart Manager 查占用、多遍覆盖、FileDispositionInfo 延迟删除，系统路径硬性保护。', 'destroy'],
      ['▣', '隔离区', '命中文件归档至独立目录并记录原始路径与哈希，支持校验后还原或彻底清除。', 'quarantine'],
    ];
    $('#dash-modules').innerHTML = modules.map(([ico, title, desc, view]) => `
      <div class="module-card" data-go="${view}">
        <div class="module-head"><span class="module-ico">${ico}</span>${title}</div>
        <p>${desc}</p><div class="module-link">进入模块 →</div>
      </div>`).join('');
    $$('#dash-modules [data-go]').forEach(el => el.addEventListener('click', () => setView(el.dataset.go)));
  }

  function renderScan(report) {
    const meta = `扫描 ${report.files_scanned} 个文件 · ${fmtBytes(report.bytes_scanned)} · 命中 ${report.detections.length} 项`;
    $('#scan-meta').textContent = meta;
    if (!report.detections.length) {
      $('#scan-result').innerHTML = `<div class="result-box">✅ 未命中任何规则。${report.errors.length ? `<pre>${esc(report.errors.join('\n'))}</pre>` : ''}</div>`;
      return;
    }
    const sevCls = { info: 'info', low: 'ok', medium: 'warn', high: 'high', critical: 'critical' };
    $('#scan-result').innerHTML = `
      <div class="table-wrap"><table>
        <thead><tr><th>级别</th><th>规则</th><th>文件</th><th>SHA-256</th><th>处理</th></tr></thead>
        <tbody>${report.detections.map(d => `
          <tr>
            <td>${badge(d.severity === 'info' ? '提示' : d.severity, sevCls[d.severity] || 'warn')}</td>
            <td><strong>${esc(d.rule_name)}</strong><div class="hint">${esc(d.rule_id)}</div></td>
            <td><span class="ellipsis" title="${esc(d.path)}">${esc(d.file_name)}</span><div class="hint ellipsis">${esc(d.path)}</div></td>
            <td><span class="mono">${esc(d.sha256.slice(0, 16))}…</span><button class="btn sm ghost" data-cloud="${esc(d.sha256)}">云查询</button></td>
            <td>${d.quarantined ? badge('已隔离', 'warn') : badge('仅报告', 'info')}</td>
          </tr>`).join('')}</tbody>
      </table></div>
      ${report.errors.length ? `<div class="hint" style="margin-top:8px">跳过/错误：${esc(report.errors.slice(0, 5).join('；'))}</div>` : ''}`;
    $$('[data-cloud]').forEach(btn => btn.addEventListener('click', async () => {
      const r = await run('cloud_lookup', { sha256: btn.dataset.cloud });
      toast(`云查询：${r.status}（${r.detail || r.engine}）`);
    }));
  }

  async function refreshTraffic() {
    try {
      const s = await run('traffic_snapshot');
      $('#traffic-kpi').innerHTML = `
        <div class="kpi"><div class="kpi-label">进程累计上传 ↑</div><div class="kpi-val">${fmtBytes(s.total_bytes_sent)}</div></div>
        <div class="kpi"><div class="kpi-label">进程累计下载 ↓</div><div class="kpi-val">${fmtBytes(s.total_bytes_received)}</div></div>
        <div class="kpi"><div class="kpi-label">活跃进程</div><div class="kpi-val">${s.processes.length}</div></div>
        <div class="kpi"><div class="kpi-label">采样时间</div><div class="kpi-val" style="font-size:13px">${esc((s.timestamp || '').slice(11, 19))}</div></div>`;
      $('#traffic-body').innerHTML = s.processes.length ? s.processes.map(p => `
        <tr>
          <td><strong>${esc(p.process_name)}</strong></td>
          <td class="mono">${p.pid}</td>
          <td class="num">${p.connections}</td>
          <td class="num" style="color:#c0392b">${fmtBytes(p.bytes_sent)}</td>
          <td class="num" style="color:#1f8a5b">${fmtBytes(p.bytes_received)}</td>
          <td><span class="ellipsis mono" title="${esc(p.process_path)}">${esc(p.process_path || '—')}</span></td>
        </tr>`).join('') : '<tr><td colspan="6" class="empty">暂无 TCP 连接数据</td></tr>';
      $('#iface-body').innerHTML = (s.interfaces || []).map(i => `
        <tr><td>${esc(i.name)}</td><td class="mono">${i.index}</td>
        <td class="num">${fmtBytes(i.bytes_sent)}</td><td class="num">${fmtBytes(i.bytes_received)}</td></tr>`).join('')
        || '<tr><td colspan="4" class="empty">暂无网卡数据</td></tr>';
      $('#traffic-note').textContent = s.note || '';
    } catch (e) { $('#traffic-body').innerHTML = `<tr><td colspan="6" class="empty">${esc(e)}</td></tr>`; }
  }

  async function refreshPopups() {
    try {
      const list = await run('list_popups');
      $('#popup-body').innerHTML = list.length ? list.map(w => `
        <tr>
          <td>${w.suspicious ? badge('可疑', 'suspicious') : badge('普通', 'info')}</td>
          <td><strong>${esc(w.title)}</strong>${w.topmost ? ' ' + badge('置顶', 'warn') : ''}<div class="hint">${esc(w.suspicion_reason)}</div></td>
          <td>${esc(w.process_name)}<div class="hint mono">PID ${w.pid}</div></td>
          <td class="mono">${esc(w.class_name)}</td>
          <td>${w.matched_rule ? badge(w.matched_rule, 'warn') : '—'}</td>
          <td>
            <button class="btn sm" data-popup-close="${esc(w.hwnd)}">关闭</button>
            <button class="btn sm ghost" data-popup-min="${esc(w.hwnd)}">最小化</button>
            <button class="btn sm ghost" data-popup-rule="${esc(w.hwnd)}">加黑名单</button>
          </td>
        </tr>`).join('') : '<tr><td colspan="6" class="empty">未发现可见窗口</td></tr>';
      const byHwnd = Object.fromEntries(list.map(w => [w.hwnd, w]));
      $$('[data-popup-close]').forEach(b => b.addEventListener('click', async () => {
        const r = await run('close_popup', { hwnd: b.dataset.popupClose });
        toast(r.reason, !r.closed);
        refreshPopups();
      }));
      $$('[data-popup-min]').forEach(b => b.addEventListener('click', async () => {
        const r = await run('minimize_popup', { hwnd: b.dataset.popupMin });
        toast(r.reason, !r.closed);
      }));
      $$('[data-popup-rule]').forEach(b => b.addEventListener('click', async () => {
        const w = byHwnd[b.dataset.popupRule];
        if (!w) return;
        await run('add_popup_rule', {
          key: `PR-${Date.now()}`,
          match_type: w.process_path && !w.process_path.toLowerCase().includes('windows') ? 'process_path_contains' : 'title_contains',
          pattern: w.process_path && !w.process_path.toLowerCase().includes('windows') ? w.process_path : w.title,
          note: `来自窗口「${w.title}」`, enabled: true, created_at: new Date().toISOString(),
        });
        toast('已添加到弹窗黑名单');
        refreshPopupRules();
      }));
    } catch (e) { $('#popup-body').innerHTML = `<tr><td colspan="6" class="empty">${esc(e)}</td></tr>`; }
  }

  async function refreshPopupRules() {
    const cfg = await invoke('get_config').catch(() => ({ popup_rules: [] }));
    $('#popup-auto').checked = !!cfg.popup_auto_close;
    const rules = cfg.popup_rules || [];
    $('#popup-rules').innerHTML = rules.length ? rules.map(r => `
      <div class="form-row" style="justify-content:space-between;border-top:1px solid #edf1f5;padding-top:8px">
        <div><span class="badge info">${esc(r.match_type)}</span> <span class="mono">${esc(r.pattern)}</span> <span class="hint">${esc(r.note || '')}</span></div>
        <button class="btn sm danger-ghost" data-rule-del="${esc(r.key)}">移除</button>
      </div>`).join('') : '<div class="empty">暂无自定义规则</div>';
    $$('[data-rule-del]').forEach(b => b.addEventListener('click', async () => {
      await run('remove_popup_rule', { key: b.dataset.ruleDel });
      toast('规则已移除'); refreshPopupRules();
    }));
  }

  async function refreshContext() {
    try {
      const list = await run('list_context_handlers');
      const riskText = { system: '系统内置', normal: '常规', suspicious: '可疑', missing: '失效' };
      const riskCls = { system: 'system', normal: 'ok', suspicious: 'suspicious', missing: 'high' };
      $('#context-count').textContent = `共 ${list.length} 项 · 已禁用 ${list.filter(x => x.disabled).length} 项`;
      $('#context-body').innerHTML = list.length ? list.map(h => `
        <tr>
          <td>${badge(riskText[h.risk] || h.risk, riskCls[h.risk] || 'info')}<div class="hint">${esc(h.risk_reason)}</div></td>
          <td><strong>${esc(h.display_name)}</strong><div class="hint mono">${esc(h.clsid)}</div></td>
          <td class="mono">${esc(h.hive)}</td>
          <td><span class="ellipsis mono" title="${esc(h.dll_path)}">${esc(h.dll_path || '—')}</span></td>
          <td>${h.disabled ? badge('已禁用', 'disabled') : badge('启用中', 'ok')}</td>
          <td><button class="btn sm ${h.disabled ? 'primary' : 'danger-ghost'}" data-ctx-toggle="${esc(h.reg_path)}" data-enable="${h.disabled ? 'true' : 'false'}">${h.disabled ? '恢复' : '禁用'}</button></td>
        </tr>`).join('') : '<tr><td colspan="6" class="empty">未发现右键扩展</td></tr>';
      $$('[data-ctx-toggle]').forEach(b => b.addEventListener('click', async () => {
        const msg = await run('toggle_context_handler', { reg_path: b.dataset.ctxToggle, enable: b.dataset.enable === 'true' });
        toast(msg); refreshContext();
      }));
    } catch (e) { $('#context-body').innerHTML = `<tr><td colspan="6" class="empty">${esc(e)}</td></tr>`; }
  }

  async function refreshQuarantine() {
    const items = await run('list_quarantine');
    $('#quar-count').textContent = `${items.length} 个文件`;
    $('#quar-body').innerHTML = items.length ? items.map(i => `
      <tr>
        <td><strong>${esc(i.file_name)}</strong><div class="hint mono">${fmtBytes(i.size)}</div></td>
        <td>${esc(i.reason)}<div class="hint mono">${esc(i.rule_ids.join(', '))}</div></td>
        <td><span class="ellipsis mono" title="${esc(i.original_path)}">${esc(i.original_path)}</span></td>
        <td class="hint">${esc(i.quarantined_at)}</td>
        <td>
          <button class="btn sm" data-restore="${esc(i.id)}">还原</button>
          <button class="btn sm danger-ghost" data-qdel="${esc(i.id)}">删除</button>
        </td>
      </tr>`).join('') : '<tr><td colspan="5" class="empty">隔离区为空</td></tr>';
    $$('[data-restore]').forEach(b => b.addEventListener('click', async () => {
      const p = await run('restore_quarantine', { id: b.dataset.restore });
      toast(`已还原到 ${p}`); refreshQuarantine();
    }));
    $$('[data-qdel]').forEach(b => b.addEventListener('click', async () => {
      await run('delete_quarantine', { id: b.dataset.qdel });
      toast('已彻底删除隔离文件'); refreshQuarantine();
    }));
  }

  async function loadSettings() {
    const cfg = await run('get_config');
    $('#cfg-max-mb').value = cfg.max_scan_file_size_mb;
    $('#cfg-max-files').value = cfg.max_scan_files;
    $('#cfg-excluded').value = (cfg.excluded_paths || []).join('\n');
    $('#cfg-cloud').checked = !!cfg.cloud_lookup_enabled;
    $('#cfg-endpoint').value = cfg.cloud_endpoint || '';
  }

  function bindEvents() {
    $$('.nav-item').forEach(b => b.addEventListener('click', () => setView(b.dataset.view)));
    $$('[data-go]').forEach(b => b.addEventListener('click', () => setView(b.dataset.go)));
    $('#btn-refresh').addEventListener('click', () => {
      if (currentView === 'traffic') refreshTraffic();
      else if (currentView === 'popup') { refreshPopups(); refreshPopupRules(); }
      else if (currentView === 'context') refreshContext();
      else if (currentView === 'quarantine') refreshQuarantine();
      else if (currentView === 'dashboard') loadDashboard();
      else if (currentView === 'settings') loadSettings();
      else toast('已刷新');
    });

    $('#btn-scan').addEventListener('click', async () => {
      const btn = $('#btn-scan');
      btn.disabled = true; btn.textContent = '扫描中…';
      try {
        const report = await run('scan_path', {
          target: $('#scan-target').value,
          recursive: $('#scan-recursive').checked,
          auto_quarantine: $('#scan-quarantine').checked,
        });
        renderScan(report);
        toast(`扫描完成：${report.files_scanned} 个文件，命中 ${report.detections.length} 项`);
      } catch (_) { /* 已提示 */ }
      finally { btn.disabled = false; btn.textContent = '开始扫描'; }
    });
    $('#btn-reload-rules').addEventListener('click', async () => {
      const rules = await run('reload_rules');
      toast(`规则已重载：${rules.reduce((a, r) => a + r.count, 0)} 条`);
      loadEngine();
    });

    $('#btn-traffic-refresh').addEventListener('click', refreshTraffic);
    $('#btn-popup-refresh').addEventListener('click', refreshPopups);
    $('#btn-popup-auto-close').addEventListener('click', async () => {
      const r = await run('popup_auto_close');
      toast(`自动清理尝试关闭 ${r.length} 个窗口`); refreshPopups();
    });
    $('#popup-auto').addEventListener('change', async (e) => {
      const cfg = await run('get_config');
      cfg.popup_auto_close = e.target.checked;
      await run('save_config', { config: cfg });
      toast(e.target.checked ? '已开启自动关闭黑名单弹窗' : '已关闭自动清理');
    });
    $('#btn-popup-add-rule').addEventListener('click', async () => {
      const pattern = $('#popup-pattern').value.trim();
      if (!pattern) return toast('请输入匹配关键字', true);
      await run('add_popup_rule', {
        key: `PR-${Date.now()}`,
        match_type: $('#popup-match').value,
        pattern, note: '手动添加', enabled: true, created_at: new Date().toISOString(),
      });
      $('#popup-pattern').value = '';
      toast('已添加弹窗黑名单规则'); refreshPopupRules();
    });

    $('#btn-context-refresh').addEventListener('click', refreshContext);

    $('#btn-inspect').addEventListener('click', async () => {
      const path = $('#destroy-target').value.trim();
      if (!path) return toast('请输入文件路径', true);
      const info = await run('inspect_destroy', { path });
      $('#destroy-result').innerHTML = `<div class="result-box">
        ${info.guarded ? badge('受保护', 'high') : badge('可操作', 'ok')}
        ${info.guard_reason ? `<div style="color:#c0392b">${esc(info.guard_reason)}</div>` : ''}
        <div>文件大小：${fmtBytes(info.size)} · 可安全覆盖：${info.can_wipe ? '是' : '否（超大文件仅直接删除）'}</div>
        <div>${esc(info.advice)}</div>
        ${info.locks.length ? `<pre>占用进程：${esc(info.locks.map(l => `${l.process_name} (PID ${l.pid})${l.trusted ? ' [系统]' : ''}`).join('、'))}</pre>` : ''}
      </div>`;
    });
    $('#btn-destroy').addEventListener('click', async () => {
      const path = $('#destroy-target').value.trim();
      if (!path) return toast('请输入文件路径', true);
      if (!confirm(`确认永久毁灭以下文件？\n${path}\n\n此操作不可恢复。`)) return;
      const report = await run('destroy_file', {
        path,
        options: {
          wipe_passes: Number($('#destroy-passes').value),
          close_locks: $('#destroy-close-locks').checked,
          quarantine_backup: $('#destroy-backup').checked,
        },
      });
      $('#destroy-result').innerHTML = `<div class="result-box">
        ${report.success ? badge('完成', 'ok') : badge('失败', 'high')}
        <div>${esc(report.method)}：${esc(report.message)}</div>
        <div class="hint">已覆盖 ${fmtBytes(report.bytes_wiped)}</div>
      </div>`;
      toast(report.message, !report.success);
    });

    $('#btn-quar-refresh').addEventListener('click', refreshQuarantine);
    $('#btn-quar-clear').addEventListener('click', async () => {
      if (!confirm('确认彻底清空隔离区？此操作不可恢复。')) return;
      const n = await run('empty_quarantine');
      toast(`已清空 ${n} 个隔离文件`); refreshQuarantine();
    });

    $('#btn-save-config').addEventListener('click', async () => {
      const cfg = await run('get_config');
      cfg.max_scan_file_size_mb = Number($('#cfg-max-mb').value) || 64;
      cfg.max_scan_files = Number($('#cfg-max-files').value) || 200000;
      cfg.excluded_paths = $('#cfg-excluded').value.split('\n').map(s => s.trim()).filter(Boolean);
      cfg.cloud_lookup_enabled = $('#cfg-cloud').checked;
      cfg.cloud_endpoint = $('#cfg-endpoint').value.trim();
      await run('save_config', { config: cfg });
      toast('设置已保存');
    });

    setInterval(() => {
      if (currentView === 'traffic' && $('#traffic-auto').checked) refreshTraffic();
    }, 2000);
  }

  document.addEventListener('DOMContentLoaded', () => {
    bindEvents();
    loadEngine();
    loadDashboard();
    refreshPopupRules();
  });
})();
