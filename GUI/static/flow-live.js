(function () {
  'use strict';
  const $ = id => document.getElementById(id);
  const n = (tag, text, cls) => {
    const e = document.createElement(tag);
    if (text !== undefined) e.textContent = text;
    if (cls) e.className = cls;
    return e;
  };
  const svgEl = (tag, attrs) => {
    const e = document.createElementNS('http://www.w3.org/2000/svg', tag);
    for (const [k, v] of Object.entries(attrs || {})) e.setAttribute(k, String(v));
    return e;
  };
  const unref = tid => { if (tid && typeof tid.unref === 'function') tid.unref(); return tid; };

  if (!$('flow-view') || !$('flow-inspector-heading') || !document.querySelector('.flow-inspector')) return;

  const sourceCache = new Map();
  let sourceVersion = 0;
  async function source(node, container) {
    const version = ++sourceVersion;
    container.replaceChildren(n('p', 'Đang đọc mã xử lý…'));
    try {
      let data = sourceCache.get(node);
      if (!data) {
        const res = await fetch('/api/flow/source/' + encodeURIComponent(node));
        if (!res.ok) throw Error('Đoạn mã chưa sẵn sàng.');
        data = await res.json();
        sourceCache.set(node, data);
      }
      if (version !== sourceVersion) return;
      container.replaceChildren(
        n('p', `${data.path}:${data.start_line} · ${data.function}()`),
        n('pre', data.code),
        n('p', data.note + (data.truncated ? ' Chỉ hiển thị 80 dòng đầu.' : '')),
        n('p', 'SHA-256 file: ' + data.sha256)
      );
    } catch (error) {
      if (version === sourceVersion) container.replaceChildren(n('p', error.message));
    }
  }

  const sourceDetail = n('details', undefined, 'flow-source'), sourceBody = n('div');
  sourceDetail.append(n('summary', 'Xem mã xử lý hiện tại'), sourceBody);
  document.querySelector('.flow-inspector').append(sourceDetail);
  let selected = 'target', lastLoadedNode = null;
  const selectSource = (force) => {
    const active = document.querySelector('.flow-node[aria-pressed=true]');
    const next = active?.dataset.flowNode || selected;
    if (!sourceDetail.open) return;
    if (!force && next === lastLoadedNode) return;
    selected = next; lastLoadedNode = next; source(selected, sourceBody);
  };
  sourceDetail.addEventListener('toggle', () => { if (sourceDetail.open) selectSource(true); });
  const observer = new MutationObserver(() => selectSource(false));
  observer.observe($('flow-inspector-heading'), { childList: true, characterData: true, subtree: true });

  // Section 1: Live execution session viewer (read-only)
  const panel = n('section', undefined, 'insight-panel');
  panel.id = 'flow-live';
  panel.append(
    n('h2', 'Theo dõi một phiên thực tế'),
    n('p', 'Đọc kết quả đã lưu từ khảo sát đến báo cáo. Không tự chạy lại công cụ.')
  );
  const controls = n('div', undefined, 'flow-live-controls');
  const select = n('select');
  select.setAttribute('aria-label', 'Chọn phiên thực tế');
  select.append(n('option', 'Chọn phiên…'));
  select.firstChild.value = '';
  const reload = n('button', 'Làm mới phiên', 'button secondary');
  reload.type = 'button';
  controls.append(select, reload);
  const status = n('p'), grid = n('div', undefined, 'flow-live-grid'), detail = n('div', undefined, 'flow-live-detail');
  status.setAttribute('role', 'status');
  panel.append(controls, status, grid, detail);
  $('flow-view').prepend(panel);

  // Section 2: Survey Agent & Scenario Agent architecture diagrams
  const architecture = n('section', undefined, 'insight-panel flow-architecture');
  architecture.id = 'flow-architecture';
  architecture.setAttribute('aria-labelledby', 'flow-architecture-title');
  const architectureTitle = n('h2', 'Sơ đồ hoạt động Survey Agent & Scenario Agent');
  architectureTitle.id = 'flow-architecture-title';
  const architectureLead = n('p', 'Hiển thị đúng luồng xử lý thực tế: Survey chỉ đọc qua CALDERA/HTTP, Scenario truy xuất RAG từ catalog và dừng trước bước xác nhận thực thi.');

  const modeBar = n('div', undefined, 'agent-mode-bar');
  const modeTabs = n('div', undefined, 'agent-mode-tabs');
  modeTabs.setAttribute('role', 'group');
  modeTabs.setAttribute('aria-label', 'Chế độ dữ liệu sơ đồ Agent');
  const demoBtn = n('button', 'Minh họa luồng', 'button secondary');
  const realBtn = n('button', 'Theo dõi phiên thực tế', 'button secondary');
  demoBtn.type = realBtn.type = 'button';
  const modeNotice = n('span', '', 'agent-mode-badge');
  modeTabs.append(demoBtn, realBtn);
  modeBar.append(modeTabs, modeNotice);

  const demoControls = n('div', undefined, 'flow-live-controls agent-demo-controls');
  const playBtn = n('button', 'Phát minh họa', 'button secondary');
  const stepBtn = n('button', 'Bước tiếp', 'button secondary');
  const resetBtn = n('button', 'Đặt lại', 'button secondary');
  playBtn.type = stepBtn.type = resetBtn.type = 'button';
  const demoStatus = n('p', '', 'agent-status-line');
  demoStatus.setAttribute('role', 'status');
  demoStatus.setAttribute('aria-live', 'polite');
  demoControls.append(playBtn, stepBtn, resetBtn, demoStatus);

  const realControls = n('div', undefined, 'flow-live-controls agent-real-controls');
  realControls.hidden = true;
  const surveySel = n('select');
  surveySel.setAttribute('aria-label', 'Chọn lượt khảo sát thực tế');
  surveySel.append(n('option', 'Khảo sát: tự chọn gần nhất'));
  surveySel.firstChild.value = '';
  const scenarioSel = n('select');
  scenarioSel.setAttribute('aria-label', 'Chọn lượt sinh kịch bản thực tế');
  scenarioSel.append(n('option', 'Sinh kịch bản: tự chọn gần nhất'));
  scenarioSel.firstChild.value = '';
  const syncRealBtn = n('button', 'Đồng bộ dữ liệu thực', 'button secondary');
  syncRealBtn.type = 'button';
  const realStatus = n('p', 'Đang chờ dữ liệu thực…', 'agent-status-line');
  realStatus.setAttribute('role', 'status');
  realStatus.setAttribute('aria-live', 'polite');
  realControls.append(surveySel, scenarioSel, syncRealBtn, realStatus);

  function makeArrowSvg(dir) {
    const svg = svgEl('svg', { viewBox: dir === 'bi' ? '0 0 36 22' : dir === 'loop' ? '0 0 36 22' : '0 0 28 18', class: 'agent-arrow-svg', 'aria-hidden': 'true' });
    if (dir === 'right') {
      svg.append(svgEl('path', { d: 'M2 9 H23 M18 4 L24 9 L18 14', fill: 'none', stroke: 'currentColor', 'stroke-width': 2, 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }));
    } else if (dir === 'bi') {
      svg.append(svgEl('path', { d: 'M4 7 H31 M26 3 L32 7 L26 11 M32 15 H5 M10 11 L4 15 L10 19', fill: 'none', stroke: 'currentColor', 'stroke-width': 1.8, 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }));
    } else if (dir === 'loop') {
      svg.append(svgEl('path', { d: 'M6 15 C6 5, 30 5, 30 14 M25 10 L30 15 L34 10', fill: 'none', stroke: 'currentColor', 'stroke-width': 1.8, 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }));
    }
    return svg;
  }

  const SURVEY_NODES = [
    {
      id: 's-input', kind: 'input', kindLabel: 'ĐẦU VÀO',
      title: 'Nhập mục tiêu',
      subtitle: 'IP mục tiêu và phạm vi cho phép',
      role: 'Nhận địa chỉ IPv4, phạm vi endpoint hoặc web và kiểm tra danh sách mạng được phép.',
      demoIn: 'IP mục tiêu, phạm vi khảo sát',
      demoOut: 'Yêu cầu khảo sát đã chuẩn hóa'
    },
    {
      id: 's-precheck', kind: 'gate', kindLabel: 'KIỂM TRA',
      title: 'Kiểm tra kết nối',
      subtitle: 'CALDERA API, Sandcat và khóa endpoint',
      role: 'Xác minh CALDERA đang chạy, có đúng một Sandcat online theo IP và không có operation đang bận.',
      demoIn: 'Yêu cầu khảo sát + trạng thái Sandcat',
      demoOut: 'Đủ điều kiện khảo sát · gắn chính sách chỉ đọc'
    },
    {
      id: 's-llm', kind: 'agent', kindLabel: 'AI',
      title: 'AI chọn công cụ',
      subtitle: 'Điều phối công cụ theo ngữ cảnh',
      role: 'AI chọn công cụ tiếp theo trong danh sách cho phép dựa trên dữ liệu đã thu thập.',
      demoIn: 'Lược đồ công cụ và dữ liệu đã có',
      demoOut: 'Lệnh gọi công cụ hợp lệ'
    },
    {
      id: 's-tools', kind: 'tool', kindLabel: 'CÔNG CỤ',
      title: 'Thu thập qua công cụ được phép',
      subtitle: 'CALDERA/Sandcat và kiểm tra HTTP chỉ đọc',
      role: 'Chạy script khảo sát Windows qua Sandcat và kiểm tra HTTP/DVWA qua urllib; không dùng WinRM/SSH.',
      demoIn: 'Công cụ thu thập chỉ đọc được phép',
      demoOut: 'Bằng chứng máy chủ và phản hồi web'
    },
    {
      id: 's-validate', kind: 'validator', kindLabel: 'KIỂM TRA',
      title: 'Kiểm tra dữ liệu',
      subtitle: 'Đối chiếu schema và nguồn bằng chứng',
      role: 'Xác thực cấu trúc Target Profile; mọi trường thiếu bằng chứng giữ ở trạng thái chưa xác minh.',
      demoIn: 'Dữ liệu thô từ các công cụ',
      demoOut: 'Hồ sơ hợp lệ kèm danh sách thiếu thông tin'
    },
    {
      id: 's-snapshot', kind: 'artifact', kindLabel: 'KẾT QUẢ',
      title: 'Hồ sơ mục tiêu',
      subtitle: 'Lưu target_profile.json và snapshot',
      role: 'Lưu hồ sơ bất biến kèm mã băm và thời điểm khảo sát để làm đầu vào cho Scenario Agent.',
      demoIn: 'Hồ sơ đã xác thực',
      demoOut: 'target_profile.json và gói survey_v2'
    }
  ];

  const SCENARIO_NODES = [
    {
      id: 'c-context', kind: 'input', kindLabel: 'ĐẦU VÀO',
      title: 'Yêu cầu + hồ sơ',
      subtitle: 'Yêu cầu kiểm thử và snapshot khảo sát',
      role: 'Nhận mô tả mục tiêu, phạm vi, số bước tối đa và đối chiếu chữ ký snapshot từ Survey.',
      demoIn: 'Hồ sơ mục tiêu + yêu cầu + số bước',
      demoOut: 'Ngữ cảnh lập kế hoạch đã khóa phạm vi'
    },
    {
      id: 'c-rag', kind: 'tool', kindLabel: 'RAG',
      title: 'Tìm hành vi phù hợp',
      subtitle: 'Truy xuất RAG từ catalog trên máy chủ',
      role: 'Kết hợp embedding E5, FAISS và BM25 để tìm ability phù hợp từ catalog rồi đối chiếu bằng chứng.',
      demoIn: 'Hành vi đã phân tích + chỉ mục catalog',
      demoOut: 'Tập ability ứng viên đã đối chiếu hồ sơ'
    },
    {
      id: 'c-planner', kind: 'agent', kindLabel: 'AI',
      title: 'AI lập kế hoạch',
      subtitle: 'Soạn thứ tự bước và tham số hợp lệ',
      role: 'Sắp xếp thứ tự bước kiểm thử từ các ability đã đối chiếu, đảm bảo phù hợp nền tảng mục tiêu.',
      demoIn: 'Ability ứng viên + ràng buộc phạm vi',
      demoOut: 'Bản nháp kế hoạch YAML'
    },
    {
      id: 'c-validator', kind: 'validator', kindLabel: 'KIỂM TRA',
      title: 'Kiểm tra kế hoạch',
      subtitle: 'Kiểm tra schema, phạm vi và độ an toàn',
      role: 'Kiểm tra định dạng ScenarioPlan, số bước tối đa, nguồn ability và quy tắc an toàn tĩnh.',
      demoIn: 'Bản nháp kế hoạch YAML',
      demoOut: 'Đạt kiểm tra hoặc danh sách lỗi cụ thể'
    },
    {
      id: 'c-repair', kind: 'loop', kindLabel: 'VÒNG SỬA',
      title: 'Sửa kế hoạch khi lỗi',
      subtitle: 'Vòng sửa có giới hạn dưới 2 lượt',
      role: 'Khi kiểm tra phát hiện lỗi cấu trúc hoặc thiếu thông tin, AI nhận lỗi cụ thể để sửa lại có giới hạn.',
      demoIn: 'Lỗi kiểm tra kế hoạch',
      demoOut: 'Phản hồi sửa bản nháp hoặc dừng an toàn'
    },
    {
      id: 'c-plan', kind: 'artifact', kindLabel: 'KẾT QUẢ',
      title: 'Kế hoạch sẵn sàng xem xét',
      subtitle: 'Lưu YAML và SHA-256 · chưa chạy lệnh',
      role: 'Xuất scenario_plan.yml với execution_authorized=false; hoàn toàn chưa gửi tới CALDERA.',
      demoIn: 'Kế hoạch đã vượt qua kiểm tra',
      demoOut: 'scenario_plan.yml + plan_sha256'
    },
    {
      id: 'c-gate', kind: 'gate-sep', kindLabel: 'RANH GIỚI',
      title: 'Người dùng xác nhận',
      subtitle: 'Xem lệnh, tick xác nhận và nhập lại IP',
      role: 'Ranh giới tách biệt cứng: người vận hành phải kiểm tra lệnh nguồn, xác nhận và nhập đúng IP mục tiêu.',
      demoIn: 'Bản xem trước thực thi + mã băm kế hoạch',
      demoOut: 'Quyết định xác nhận từ người dùng'
    },
    {
      id: 'c-caldera', kind: 'execution', kindLabel: 'THỰC THI',
      title: 'Thực thi CALDERA',
      subtitle: 'Preflight và chạy operation Sandcat',
      role: 'Kiểm tra lại điều kiện trên endpoint, đăng ký ability riêng và chạy operation khi đã xác nhận.',
      demoIn: 'Lệnh xác nhận hợp lệ',
      demoOut: 'Kết quả các bước thực thi'
    },
    {
      id: 'c-report', kind: 'artifact', kindLabel: 'BÁO CÁO',
      title: 'Báo cáo SOC',
      subtitle: 'Thu thập Wazuh và đánh giá tiêu chí',
      role: 'Thu thập log Wazuh trong cửa sổ phiên, xác minh hành vi và đánh giá theo bộ tiêu chí đã ghim.',
      demoIn: 'Kết quả thực thi + dữ liệu Wazuh',
      demoOut: 'Báo cáo phân bố và đề xuất cải thiện'
    }
  ];

  const DEMO_SEQUENCE = [
    { id: 's-input', label: 'Survey nhận IP mục tiêu và phạm vi kiểm tra' },
    { id: 's-precheck', label: 'Kiểm tra kết nối CALDERA và Sandcat online' },
    { id: 's-llm', label: 'AI chọn công cụ khảo sát tiếp theo' },
    { id: 's-tools', label: 'Thu thập dữ liệu máy chủ và HTTP chỉ đọc' },
    { id: 's-llm', label: 'AI tổng hợp kết quả và chọn bước tiếp hoặc kết thúc' },
    { id: 's-validate', label: 'Kiểm tra JSON Schema và giữ trống phần chưa xác minh' },
    { id: 's-snapshot', label: 'Lưu Hồ sơ mục tiêu bất biến' },
    { id: 'c-context', label: 'Scenario nhận yêu cầu và snapshot khảo sát' },
    { id: 'c-rag', label: 'Truy xuất RAG tìm hành vi phù hợp từ catalog' },
    { id: 'c-planner', label: 'AI soạn bản nháp kế hoạch YAML' },
    { id: 'c-validator', label: 'Kiểm tra cấu trúc phát hiện điểm cần chỉnh' },
    { id: 'c-repair', label: 'Gửi lỗi cụ thể về AI sửa trong giới hạn lượt' },
    { id: 'c-planner', label: 'AI cập nhật bản kế hoạch hợp lệ' },
    { id: 'c-validator', label: 'Xác nhận kế hoạch đạt chuẩn an toàn và phạm vi' },
    { id: 'c-plan', label: 'Lưu kế hoạch sẵn sàng xem xét (chưa thực thi)' },
    { id: 'c-gate', label: 'Dừng chờ người dùng xem trước và xác nhận IP' },
    { id: 'c-caldera', label: 'Thực thi qua CALDERA sau khi có xác nhận' },
    { id: 'c-report', label: 'Thu thập Wazuh và xuất báo cáo đánh giá SOC' }
  ];

  const stateLabels = {
    idle: 'Chờ',
    active: 'Đang xử lý',
    done: 'Hoàn tất',
    waiting: 'Chờ xác nhận',
    warning: 'Cần chú ý',
    error: 'Lỗi / Dừng'
  };

  let currentMode = 'demo';
  let selectedNodeId = 's-llm';
  let demoStepIdx = -1;
  let demoTimer = null;
  let realState = {
    surveyJob: null,
    scenarioJob: null,
    executionRecord: null
  };

  const nodeButtons = new Map();
  const nodeStateBadges = new Map();
  const nodeMetaLines = new Map();

  function makeNodeBtn(def, list) {
    const btn = n('button', undefined, 'agent-node');
    btn.type = 'button';
    btn.dataset.nodeId = def.id;
    btn.dataset.kind = def.kind;
    btn.dataset.state = 'idle';
    btn.setAttribute('aria-pressed', String(def.id === selectedNodeId));

    const top = n('div', undefined, 'agent-node-top');
    const kindPill = n('span', def.kindLabel, 'agent-node-kind');
    const stPill = n('span', stateLabels.idle, 'agent-node-state');
    top.append(kindPill, stPill);

    const ttl = n('strong', def.title, 'agent-node-title');
    const sub = n('small', def.subtitle, 'agent-node-sub');
    const meta = n('span', '', 'agent-node-meta');

    btn.append(top, ttl, sub, meta);
    btn.onclick = () => selectNode(def.id, true);
    btn.onkeydown = (ev) => handleNodeKey(ev, list, def.id);
    nodeButtons.set(def.id, btn);
    nodeStateBadges.set(def.id, stPill);
    nodeMetaLines.set(def.id, meta);
    return btn;
  }

  function buildSurveyCard() {
    const card = n('article', undefined, 'agent-diagram-card');
    card.dataset.agent = 'survey';
    const head = n('div', undefined, 'agent-diagram-head');
    head.append(n('h3', '1. Survey Agent · Khảo sát chỉ đọc'), n('span', 'CALDERA & HTTP chỉ đọc', 'agent-diagram-badge'));

    const lanes = n('div', undefined, 'agent-lane-headers agent-lanes-survey');
    lanes.append(
      n('span', 'Đầu vào & kiểm tra', 'agent-lane-tag'),
      n('span', 'Vòng lặp AI ↔ Công cụ', 'agent-lane-tag'),
      n('span', 'Xác thực & hồ sơ', 'agent-lane-tag')
    );

    const canvas = n('div', undefined, 'agent-diagram-canvas agent-grid-survey');
    canvas.setAttribute('role', 'region');
    canvas.setAttribute('aria-label', 'Sơ đồ Survey Agent');
    const edgeSvg = svgEl('svg', { class: 'agent-edge-svg', 'aria-hidden': 'true' });
    const defs = svgEl('defs');
    const mk = svgEl('marker', { id: 'arrow-survey', viewBox: '0 0 10 10', refX: '8', refY: '5', markerWidth: '6', markerHeight: '6', orient: 'auto-start-reverse' });
    mk.append(svgEl('path', { d: 'M 0 1 L 10 5 L 0 9 z', fill: 'currentColor' }));
    defs.append(mk);
    edgeSvg.append(defs);
    canvas.append(edgeSvg);

    for (const def of SURVEY_NODES) canvas.append(makeNodeBtn(def, SURVEY_NODES));

    const legendRow = n('div', undefined, 'agent-loop-strip');
    const loopTag = n('span', '', 'agent-loop-pill');
    loopTag.append(makeArrowSvg('bi'), n('span', 'AI chọn công cụ ↔ Thu thập qua Sandcat & HTTP chỉ đọc (không chỉnh sửa mục tiêu)'));
    legendRow.append(loopTag);

    card.append(head, lanes, canvas, legendRow);
    return card;
  }

  function buildScenarioCard() {
    const card = n('article', undefined, 'agent-diagram-card');
    card.dataset.agent = 'scenario';
    const head = n('div', undefined, 'agent-diagram-head');
    head.append(n('h3', '2. Scenario Agent · Lập kế hoạch & ranh giới thực thi'), n('span', 'RAG + Sửa có giới hạn + Xác nhận tay', 'agent-diagram-badge'));

    const canvas = n('div', undefined, 'agent-diagram-canvas agent-grid-scenario');
    canvas.setAttribute('role', 'region');
    canvas.setAttribute('aria-label', 'Sơ đồ Scenario Agent');
    const edgeSvg = svgEl('svg', { class: 'agent-edge-svg', 'aria-hidden': 'true' });
    const defs = svgEl('defs');
    const mk = svgEl('marker', { id: 'arrow-scenario', viewBox: '0 0 10 10', refX: '8', refY: '5', markerWidth: '6', markerHeight: '6', orient: 'auto-start-reverse' });
    mk.append(svgEl('path', { d: 'M 0 1 L 10 5 L 0 9 z', fill: 'currentColor' }));
    defs.append(mk);
    edgeSvg.append(defs);
    canvas.append(edgeSvg);

    const group1 = n('div', 'GIAI ĐOẠN 1 · LẬP KẾ HOẠCH VÀ KIỂM TRA (CHƯA CHẠM MỤC TIÊU)', 'agent-band-label agent-band-top');
    const group2 = n('div', 'GIAI ĐOẠN 2 · XEM XÉT, XÁC NHẬN VÀ THỰC THI ĐỘC LẬP', 'agent-band-label agent-band-bottom');
    canvas.append(group1);
    for (const def of SCENARIO_NODES.slice(0, 5)) canvas.append(makeNodeBtn(def, SCENARIO_NODES));
    canvas.append(group2);
    for (const def of SCENARIO_NODES.slice(5)) canvas.append(makeNodeBtn(def, SCENARIO_NODES));

    const legendRow = n('div', undefined, 'agent-loop-strip');
    const loopTag = n('span', '', 'agent-loop-pill');
    loopTag.append(makeArrowSvg('loop'), n('span', 'Vòng lặp sửa có giới hạn: Kiểm tra kế hoạch ↔ AI lập kế hoạch (< 2 lượt)'));
    const sepTag = n('span', '', 'agent-loop-pill agent-sep-pill');
    sepTag.append(makeArrowSvg('right'), n('span', 'Tách biệt cứng: Kế hoạch YAML chỉ sẵn sàng xem xét, cần người dùng xác nhận mới thực thi'));
    legendRow.append(loopTag, sepTag);

    card.append(head, canvas, legendRow);
    return card;
  }

  function handleNodeKey(ev, list, id) {
    const idx = list.findIndex(x => x.id === id);
    if (idx < 0) return;
    let next = -1;
    if (ev.key === 'ArrowRight' || ev.key === 'ArrowDown') next = (idx + 1) % list.length;
    else if (ev.key === 'ArrowLeft' || ev.key === 'ArrowUp') next = (idx - 1 + list.length) % list.length;
    else if (ev.key === 'Home') next = 0;
    else if (ev.key === 'End') next = list.length - 1;
    if (next >= 0) {
      ev.preventDefault();
      const targetId = list[next].id;
      selectNode(targetId, true);
      nodeButtons.get(targetId)?.focus();
    }
  }

  const diagramsWrap = n('div', undefined, 'agent-diagrams-wrap');
  const surveyCard = buildSurveyCard();
  const scenarioCard = buildScenarioCard();
  diagramsWrap.append(surveyCard, scenarioCard);

  const SURVEY_EDGES = [
    ['s-input', 's-precheck', 'fwd'],
    ['s-precheck', 's-llm', 'fwd'],
    ['s-llm', 's-tools', 'bi'],
    ['s-llm', 's-validate', 'fwd'],
    ['s-validate', 's-snapshot', 'fwd']
  ];
  const SCENARIO_EDGES = [
    ['c-context', 'c-rag', 'fwd'],
    ['c-rag', 'c-planner', 'fwd'],
    ['c-planner', 'c-validator', 'fwd'],
    ['c-validator', 'c-repair', 'loop'],
    ['c-repair', 'c-planner', 'loop'],
    ['c-plan', 'c-gate', 'sep'],
    ['c-gate', 'c-caldera', 'fwd'],
    ['c-caldera', 'c-report', 'fwd']
  ];

  function drawEdgesFor(card, edges, type) {
    const canvas = card.querySelector('.agent-diagram-canvas');
    const svg = canvas?.querySelector('.agent-edge-svg');
    if (!canvas || !svg || canvas.clientWidth === 0) return;
    const w = canvas.clientWidth, h = canvas.clientHeight;
    svg.setAttribute('viewBox', `0 0 ${w} ${h}`);
    svg.querySelectorAll('.agent-edge-path').forEach(p => p.remove());
    const box = id => {
      const b = nodeButtons.get(id);
      if (!b) return null;
      return { x: b.offsetLeft, y: b.offsetTop, w: b.offsetWidth, h: b.offsetHeight };
    };
    for (const [fromId, toId, kind] of edges) {
      const a = box(fromId), b = box(toId);
      if (!a || !b) continue;
      let d = '';
      const sameRow = Math.abs(a.y - b.y) < 16;
      if (sameRow && b.x > a.x) {
        const x1 = a.x + a.w, y1 = a.y + a.h / 2, x2 = b.x, y2 = b.y + b.h / 2;
        d = `M ${x1} ${y1} L ${x2} ${y2}`;
      } else if (Math.abs(a.x - b.x) < 16) {
        const down = b.y > a.y;
        const x1 = a.x + a.w / 2, y1 = down ? a.y + a.h : a.y, y2 = down ? b.y : b.y + b.h;
        d = `M ${x1} ${y1} L ${x1} ${y2}`;
      } else {
        const x1 = a.x + a.w / 2, y1 = a.y + (b.y > a.y ? a.h : 0);
        const x2 = b.x + b.w / 2, y2 = b.y + (b.y > a.y ? 0 : b.h);
        const cy = (y1 + y2) / 2;
        d = `M ${x1} ${y1} C ${x1} ${cy}, ${x2} ${cy}, ${x2} ${y2}`;
      }
      const path = svgEl('path', {
        d,
        class: `agent-edge-path agent-edge-${kind}`,
        'marker-end': `url(#arrow-${type})`
      });
      if (kind === 'bi') path.setAttribute('marker-start', `url(#arrow-${type})`);
      svg.append(path);
    }
  }

  function drawAllEdges() {
    drawEdgesFor(surveyCard, SURVEY_EDGES, 'survey');
    drawEdgesFor(scenarioCard, SCENARIO_EDGES, 'scenario');
  }

  const flowViewObs = new MutationObserver(() => {
    if (!$('flow-view').hidden) {
      drawAllEdges();
      if (currentMode === 'real') loadRealData();
    }
  });
  flowViewObs.observe($('flow-view'), { attributes: true, attributeFilter: ['hidden'] });
  let ro = null;
  if (typeof ResizeObserver !== 'undefined') {
    ro = new ResizeObserver(drawAllEdges);
    ro.observe(diagramsWrap);
  }
  window.addEventListener('resize', drawAllEdges);

  const inspector = n('section', undefined, 'agent-inspector');
  inspector.setAttribute('aria-label', 'Chi tiết khối đang chọn');
  const inspHeader = n('div', undefined, 'agent-inspector-head');
  const inspTitle = n('h3', '');
  const inspBadge = n('span', '', 'agent-node-state');
  inspHeader.append(inspTitle, inspBadge);
  const inspRole = n('p', '', 'agent-inspector-role');
  const inspGrid = n('dl', undefined, 'agent-inspector-dl');
  const inspExpand = n('details', undefined, 'agent-inspector-details');
  const inspExpandSummary = n('summary', 'Nhật ký bước của phiên');
  const inspExpandBody = n('div', '', 'agent-inspector-events');
  inspExpand.append(inspExpandSummary, inspExpandBody);
  inspector.append(inspHeader, inspRole, inspGrid, inspExpand);

  const ALL_NODES = [...SURVEY_NODES, ...SCENARIO_NODES];
  const nodeLookup = new Map(ALL_NODES.map(x => [x.id, x]));

  function computeNodeRuntime(id) {
    if (currentMode === 'demo') {
      const curStep = DEMO_SEQUENCE[demoStepIdx];
      const visited = new Set(DEMO_SEQUENCE.slice(0, Math.max(0, demoStepIdx)).map(s => s.id));
      let st = 'idle';
      if (curStep && curStep.id === id) {
        st = id === 'c-gate' ? 'waiting' : (id === 'c-repair' ? 'warning' : 'active');
      } else if (visited.has(id)) {
        st = 'done';
      }
      const def = nodeLookup.get(id);
      return {
        state: st,
        meta: st === 'idle' ? 'Minh họa' : (stateLabels[st] || st),
        input: def.demoIn,
        output: def.demoOut,
        events: curStep && curStep.id === id ? [{ time: 'Minh họa', stage: def.title, text: curStep.label }] : []
      };
    }

    const sj = realState.surveyJob;
    const cj = realState.scenarioJob;
    const ex = realState.executionRecord;
    const sEvents = Array.isArray(sj?.events) ? sj.events : [];
    const cEvents = Array.isArray(cj?.events) ? cj.events : [];

    const sState = sj?.status;
    const sStage = sj?.stage || '';
    const cState = cj?.status;
    const cPhase = cj?.phase || cj?.result?.resume_phase || cj?.result?.phase || '';

    if (id.startsWith('s-')) {
      if (!sj) return { state: 'idle', meta: 'Chưa chọn phiên', input: 'Chưa chọn lượt khảo sát', output: '—', events: [] };
      const done = ['completed', 'completed_with_unknowns', 'partial'].includes(sState);
      const failed = ['failed', 'cancelled', 'interrupted'].includes(sState);
      const running = sState === 'running';
      const dur = sj.finished_at && sj.created_at ? `${Math.max(0, Math.round((Date.parse(sj.finished_at) - Date.parse(sj.created_at)) / 1000))} giây` : (running ? 'Đang chạy' : 'Đã lưu');
      const mapStage = {
        's-input': () => ({ state: 'done', input: `${sj.request?.target_ip || 'Mục tiêu'} · ${(sj.request?.survey_scope || []).join(', ') || 'mặc định'}`, output: `Phiên ${(sj.id || '').slice(0, 8)}` }),
        's-precheck': () => ({
          state: running && sStage === 'preflight' ? 'active' : (failed && !sEvents.length ? 'error' : 'done'),
          input: 'IP mục tiêu và khóa endpoint',
          output: sj.error && !sEvents.length ? sj.error : 'Đã kiểm tra điều kiện kết nối'
        }),
        's-llm': () => ({
          state: running && ['model', 'tool_selected'].includes(sStage) ? 'active' : (done ? 'done' : (sStage === 'llm_error' || failed ? 'warning' : 'idle')),
          input: `Chế độ: ${sj.mode === 'ai' ? (sj.model || 'AI') : 'Scripts'} · ${sEvents.length} sự kiện`,
          output: sj.token_metrics ? `Đã ghi ${sj.token_metrics.requests || 0} lượt gọi` : 'Điều phối thu thập dữ liệu'
        }),
        's-tools': () => ({
          state: running && ['tool_running', 'tool_result', 'telemetry'].includes(sStage) ? 'active' : (done || sEvents.some(e => String(e.stage || '').startsWith('tool')) ? 'done' : 'idle'),
          input: 'Sandcat PowerShell và HTTP chỉ đọc',
          output: `${(sj.profile?.services || []).length} dịch vụ đã quan sát`
        }),
        's-validate': () => ({
          state: running && sStage === 'profile' ? 'active' : (done ? 'done' : (failed ? 'error' : 'idle')),
          input: 'Dữ liệu thu thập từ công cụ',
          output: done ? 'Đã chuẩn hóa Target Profile' : (sj.message || 'Đang chờ xác thực')
        }),
        's-snapshot': () => ({
          state: done ? 'done' : (failed ? 'warning' : 'idle'),
          input: 'Hồ sơ đã xác thực',
          output: done ? `Đã lưu snapshot lúc ${sj.finished_at ? new Date(sj.finished_at).toLocaleTimeString('vi-VN') : 'hoàn tất'}` : 'Chưa lưu snapshot'
        })
      };
      return { ...mapStage[id](), meta: dur, events: sEvents.slice(-8) };
    }

    if (!cj && !ex) return { state: 'idle', meta: 'Chưa chọn phiên', input: 'Chưa chọn lượt sinh kịch bản', output: '—', events: [] };
    const cDone = cState === 'completed';
    const cFailed = ['error', 'invalid_plan', 'invalid_request', 'cancelled', 'interrupted', 'budget_exceeded'].includes(cState);
    const cWait = ['needs_information', 'insufficient_coverage', 'waiting_quota', 'waiting_budget', 'waiting_service'].includes(cState);
    const cRun = ['running', 'cancelling'].includes(cState);
    const repairCount = cEvents.filter(e => /repair|retry|sửa/i.test(String(e.phase || e.stage || '') + ' ' + String(e.text || ''))).length;
    const execState = ex?.execution_state || ex?.state;
    const scenDur = Number.isFinite(ex?.operations?.scenario_seconds)
      ? `${ex.operations.scenario_seconds.toFixed(1)} giây`
      : (cj?.finished_at && cj?.created_at ? `${Math.max(0, Math.round((Date.parse(cj.finished_at) - Date.parse(cj.created_at)) / 1000))} giây` : (cRun ? 'Đang chạy' : 'Đã lưu'));

    const mapScenario = {
      'c-context': () => ({
        state: cj || ex ? 'done' : 'idle',
        meta: scenDur,
        input: `Survey ${String(cj?.survey?.survey_run_id || ex?.survey_snapshot?.survey_run_id || '—').slice(0, 8)}`,
        output: cj?.input_source === 'survey_v2' ? 'Snapshot survey_v2 đã ghim' : 'Hồ sơ mục tiêu'
      }),
      'c-rag': () => ({
        state: cRun && ['retrieve', 'ground_behaviors'].includes(cPhase) ? 'active' : (cDone || ex?.scenario_id ? 'done' : (cWait ? 'warning' : 'idle')),
        meta: cj?.fixed_case ? 'Mẫu đã ghim' : 'E5 + FAISS + BM25',
        input: 'Yêu cầu kiểm thử và catalog ability',
        output: cj?.fixed_case ? `Nhóm cố định ${cj.fixed_case.case_id}` : `${cj?.result?.analyzed_behaviors?.length ?? '—'} hành vi đã đối chiếu`
      }),
      'c-planner': () => ({
        state: cRun && ['parse', 'validate_request', 'build_plan'].includes(cPhase) ? 'active' : (cDone || ex?.scenario_id ? 'done' : (cFailed ? 'warning' : 'idle')),
        meta: scenDur,
        input: 'Hành vi đã đối chiếu hồ sơ',
        output: cj?.result?.steps ? `${cj.result.steps} bước kịch bản` : (cj?.error || 'Soạn kịch bản YAML')
      }),
      'c-validator': () => ({
        state: cRun && ['validate_plan', 'finalize'].includes(cPhase) ? 'active' : (cDone || ex?.scenario_id ? 'done' : (cFailed ? 'error' : 'idle')),
        meta: scenDur,
        input: 'Kế hoạch YAML ứng viên',
        output: cDone ? 'Đạt kiểm tra cấu trúc và an toàn' : (cj?.result?.validation_errors?.[0] || 'Đang chờ')
      }),
      'c-repair': () => ({
        state: repairCount > 0 ? 'done' : 'idle',
        meta: repairCount > 0 ? `${repairCount} sự kiện` : 'Không phát sinh',
        input: 'Lỗi từ bộ kiểm tra kế hoạch',
        output: repairCount > 0 ? `Đã ghi ${repairCount} lượt sửa` : 'Không cần sửa lại'
      }),
      'c-plan': () => ({
        state: cDone || ex?.plan_sha256 ? 'done' : (cFailed ? 'error' : 'idle'),
        meta: 'Chưa thực thi',
        input: 'Kế hoạch đã vượt qua kiểm tra',
        output: (ex?.plan_sha256 || cj?.yaml) ? 'scenario_plan.yml sẵn sàng xem xét' : 'Chưa có kế hoạch hoàn chỉnh'
      }),
      'c-gate': () => ({
        state: ex?.operation_id ? 'done' : (cDone ? 'waiting' : 'idle'),
        meta: ex?.operation_id ? 'Đã xác nhận' : 'Chờ xác nhận',
        input: 'Ranh giới tách biệt trước CALDERA',
        output: ex?.operation_id ? 'Người dùng đã xác nhận thực thi' : 'Chờ kiểm tra và nhập lại IP mục tiêu'
      }),
      'c-caldera': () => ({
        state: ['running', 'confirmed', 'registering', 'creating_operation'].includes(execState) ? 'active'
          : (['completed', 'stopped'].includes(execState) ? 'done'
            : (['failed', 'blocked'].includes(execState) ? 'error' : 'idle')),
        meta: Number.isFinite(ex?.operations?.execution_seconds) ? `${ex.operations.execution_seconds.toFixed(1)} giây` : (execState || 'Chưa chạy'),
        input: ex?.execution_id ? `Execution ${ex.execution_id.slice(0, 8)}` : 'Chưa tạo execution',
        output: ex?.operation_id ? `Đã chạy operation ${ex.operation_id.slice(0, 8)}` : 'Chưa thực thi trên CALDERA'
      }),
      'c-report': () => ({
        state: ex?.collection?.status === 'complete' ? 'done'
          : (['collecting', 'waiting_ingest', 'watching_execution', 'queued'].includes(ex?.collection?.status) ? 'active'
            : (ex?.collection?.status === 'degraded' ? 'warning' : 'idle')),
        meta: ex?.collection?.status === 'complete' ? 'Đã thu thập' : 'Chờ thu thập',
        input: 'Bằng chứng thực thi và log Wazuh',
        output: ex?.behavior_tracking?.evaluation?.summary || 'Mở báo cáo để xem chi tiết'
      })
    };
    const info = mapScenario[id]();
    return {
      ...info,
      events: (['c-caldera', 'c-report'].includes(id) ? [] : cEvents).slice(-10)
    };
  }

  function refreshDiagram() {
    for (const def of ALL_NODES) {
      const rt = computeNodeRuntime(def.id);
      const btn = nodeButtons.get(def.id);
      const pill = nodeStateBadges.get(def.id);
      const meta = nodeMetaLines.get(def.id);
      if (!btn || !pill || !meta) continue;
      btn.dataset.state = rt.state;
      btn.setAttribute('aria-pressed', String(def.id === selectedNodeId));
      pill.textContent = stateLabels[rt.state] || rt.state;
      meta.textContent = rt.meta || '';
    }

    const def = nodeLookup.get(selectedNodeId) || SURVEY_NODES[0];
    const rt = computeNodeRuntime(def.id);
    inspTitle.textContent = def.title;
    inspBadge.textContent = stateLabels[rt.state] || rt.state;
    inspBadge.dataset.state = rt.state;
    inspRole.textContent = def.role;

    inspGrid.replaceChildren();
    for (const [k, v] of [
      ['Thành phần', def.id.startsWith('s-') ? 'Survey Agent' : 'Scenario Agent'],
      ['Trạng thái / Thời gian', rt.meta || '—'],
      ['Đầu vào', rt.input],
      ['Đầu ra', rt.output]
    ]) {
      inspGrid.append(n('dt', k), n('dd', String(v || '—')));
    }

    inspExpandBody.replaceChildren();
    if (rt.events.length) {
      const ul = n('ul', undefined, 'agent-event-list');
      for (const ev of rt.events) {
        const ts = ev.time ? String(ev.time).slice(0, 19) : '';
        const st = (ev.phase || ev.stage) ? `[${ev.phase || ev.stage}] ` : '';
        ul.append(n('li', `${ts ? ts + ' · ' : ''}${st}${ev.text || ev.message || ''}`));
      }
      inspExpandBody.append(ul);
    } else {
      inspExpandBody.append(n('p', currentMode === 'demo'
        ? 'Đang ở chế độ minh họa cục bộ. Chuyển sang "Theo dõi phiên thực tế" để xem nhật ký từng bước đã lưu.'
        : 'Chưa có sự kiện nào được ghi nhận cho khối này ở phiên đang chọn.'));
    }
    if (typeof requestAnimationFrame === 'function') requestAnimationFrame(drawAllEdges);
  }

  function selectNode(id, announce) {
    if (!nodeLookup.has(id)) return;
    selectedNodeId = id;
    refreshDiagram();
    if (announce && currentMode === 'demo' && demoStepIdx >= 0) {
      demoStatus.textContent = `Đang xem: ${nodeLookup.get(id).title}`;
    }
  }

  function stopDemo() {
    clearTimeout(demoTimer);
    demoTimer = null;
  }

  function updateDemoStatus(prefix) {
    const cur = DEMO_SEQUENCE[demoStepIdx];
    demoStatus.textContent = cur
      ? `${prefix} · Bước ${demoStepIdx + 1}/${DEMO_SEQUENCE.length}: ${cur.label}`
      : `${prefix} · Minh họa cục bộ, không gọi AI hay tác động máy mục tiêu.`;
    playBtn.textContent = demoTimer !== null ? 'Tạm dừng' : (demoStepIdx >= DEMO_SEQUENCE.length - 1 ? 'Phát lại' : (demoStepIdx < 0 ? 'Phát minh họa' : 'Tiếp tục'));
  }

  function stepDemo(autoNext) {
    demoStepIdx++;
    if (demoStepIdx >= DEMO_SEQUENCE.length) {
      demoStepIdx = DEMO_SEQUENCE.length - 1;
      stopDemo();
      selectedNodeId = DEMO_SEQUENCE[demoStepIdx].id;
      refreshDiagram();
      updateDemoStatus('Đã hoàn tất minh họa');
      return;
    }
    selectedNodeId = DEMO_SEQUENCE[demoStepIdx].id;
    refreshDiagram();
    if (autoNext && demoStepIdx < DEMO_SEQUENCE.length - 1) {
      demoTimer = unref(setTimeout(() => stepDemo(true), 1500));
      updateDemoStatus('Đang minh họa');
    } else {
      stopDemo();
      updateDemoStatus(demoStepIdx === DEMO_SEQUENCE.length - 1 ? 'Đã hoàn tất minh họa' : 'Đã bước tới');
    }
  }

  playBtn.onclick = () => {
    if (demoTimer !== null) {
      stopDemo();
      updateDemoStatus('Đã tạm dừng');
      return;
    }
    if (demoStepIdx >= DEMO_SEQUENCE.length - 1) demoStepIdx = -1;
    stepDemo(true);
  };
  stepBtn.onclick = () => {
    stopDemo();
    if (demoStepIdx >= DEMO_SEQUENCE.length - 1) demoStepIdx = -1;
    stepDemo(false);
  };
  resetBtn.onclick = () => {
    stopDemo();
    demoStepIdx = -1;
    selectedNodeId = 's-input';
    refreshDiagram();
    updateDemoStatus('Đã đặt lại');
  };

  async function loadRealData() {
    realStatus.textContent = 'Đang đọc dữ liệu phiên thực tế…';
    try {
      const [jobsRes, scenRes] = await Promise.all([
        fetch('/api/jobs').then(r => r.ok ? r.json() : []).catch(() => []),
        fetch('/api/scenarios').then(r => r.ok ? r.json() : []).catch(() => [])
      ]);
      const jobs = Array.isArray(jobsRes) ? jobsRes : [];
      const scenarios = Array.isArray(scenRes) ? scenRes : (Array.isArray(scenRes?.items) ? scenRes.items : []);

      const prevSurvey = surveySel.value || (typeof localStorage !== 'undefined' ? localStorage.getItem('soc-last-survey-id') || '' : '');
      surveySel.replaceChildren(n('option', 'Khảo sát: tự chọn gần nhất'));
      surveySel.firstChild.value = '';
      for (const j of jobs.slice(0, 20)) {
        if (!j?.id) continue;
        const opt = n('option', `Khảo sát ${String(j.id).slice(0, 8)} · ${j.request?.target_ip || 'Mục tiêu'} · ${labels[j.status] || j.status || 'Đã lưu'}`);
        opt.value = j.id;
        surveySel.append(opt);
      }
      if (prevSurvey && jobs.some(j => j?.id === prevSurvey)) surveySel.value = prevSurvey;

      const prevScen = scenarioSel.value || (typeof localStorage !== 'undefined' ? localStorage.getItem('soc-last-scenario-id') || '' : '');
      scenarioSel.replaceChildren(n('option', 'Sinh kịch bản: tự chọn gần nhất'));
      scenarioSel.firstChild.value = '';
      for (const c of scenarios.slice(0, 20)) {
        if (!c?.id) continue;
        const opt = n('option', `${c.plan_name ? c.plan_name.slice(0, 42) : 'Kịch bản ' + String(c.id).slice(0, 8)} · ${labels[c.status] || c.status || 'Đã lưu'}`);
        opt.value = c.id;
        scenarioSel.append(opt);
      }
      if (prevScen && scenarios.some(c => c?.id === prevScen)) scenarioSel.value = prevScen;

      const targetSurveyId = surveySel.value || jobs[0]?.id || '';
      const targetScenarioId = scenarioSel.value || scenarios[0]?.id || '';

      const [sj, cj] = await Promise.all([
        targetSurveyId ? fetch('/api/jobs/' + encodeURIComponent(targetSurveyId)).then(r => r.ok ? r.json() : null).catch(() => null) : null,
        targetScenarioId ? fetch('/api/scenarios/' + encodeURIComponent(targetScenarioId)).then(r => r.ok ? r.json() : null).catch(() => null) : null
      ]);
      realState.surveyJob = sj;
      realState.scenarioJob = cj;
      realState.executionRecord = current;
      realStatus.textContent = `Đã nạp: Khảo sát ${sj?.id ? String(sj.id).slice(0, 8) : 'chưa có'} · Kịch bản ${cj?.id ? String(cj.id).slice(0, 8) : 'chưa có'}${current ? ' · Thực thi ' + String(current.execution_id || '').slice(0, 8) : ''}.`;
      refreshDiagram();
    } catch (error) {
      realStatus.textContent = error.message || 'Không đọc được dữ liệu thực.';
    }
  }

  surveySel.onchange = loadRealData;
  scenarioSel.onchange = loadRealData;
  syncRealBtn.onclick = loadRealData;

  function setMode(next) {
    currentMode = next;
    if (next === 'demo') {
      stopDemo();
      demoBtn.setAttribute('aria-pressed', 'true');
      realBtn.setAttribute('aria-pressed', 'false');
      demoControls.hidden = false;
      realControls.hidden = true;
      modeNotice.textContent = 'Minh họa cục bộ · Không gọi AI hay tác động mục tiêu';
      updateDemoStatus('Sẵn sàng');
      refreshDiagram();
    } else {
      stopDemo();
      demoBtn.setAttribute('aria-pressed', 'false');
      realBtn.setAttribute('aria-pressed', 'true');
      demoControls.hidden = true;
      realControls.hidden = false;
      modeNotice.textContent = 'Theo dõi phiên thực tế · Chỉ đọc dữ liệu đã lưu';
      loadRealData();
    }
  }

  demoBtn.onclick = () => setMode('demo');
  realBtn.onclick = () => setMode('real');

  const recorded = n('div', undefined, 'flow-recorded');
  const recordedStatus = n('p'), recordedList = n('ul');
  recordedStatus.setAttribute('role', 'status');
  recorded.append(
    n('h3', 'Mốc thời gian đã ghi trong báo cáo phiên'),
    n('p', 'Chỉ đọc khi chọn hoặc làm mới phiên ở trên.'),
    recordedStatus,
    recordedList
  );
  architecture.append(architectureTitle, architectureLead, modeBar, demoControls, realControls, diagramsWrap, inspector, recorded);
  panel.after(architecture);
  recordedStatus.textContent = 'Chọn một phiên để xem mốc đã lưu.';
  setMode('demo');

  function showRecorded(r) {
    recordedList.replaceChildren();
    const surveyFinished = r.operations?.survey_finished_at;
    const date = typeof surveyFinished === 'string' ? new Date(surveyFinished) : null;
    if (date && Number.isFinite(date.valueOf())) {
      const time = n('time', date.toLocaleString('vi-VN'));
      time.dateTime = date.toISOString();
      const row = n('li', 'Khảo sát hoàn tất lúc ');
      row.append(time);
      recordedList.append(row);
    }
    if (Number.isFinite(r.operations?.scenario_seconds) && r.operations.scenario_seconds >= 0) {
      recordedList.append(n('li', `Sinh kịch bản mất ${r.operations.scenario_seconds.toFixed(1)} giây.`));
    } else if (r.scenario_id) {
      recordedList.append(n('li', 'Sinh kịch bản: có kế hoạch tham chiếu.'));
    }
    recordedStatus.textContent = recordedList.childElementCount
      ? 'Mốc ghi nhận từ dữ liệu của phiên đã chọn.'
      : 'Báo cáo không có mốc Survey hoặc Scenario để hiển thị.';
  }

  let generation = 0, stream = null, current = null, active = 'telemetry';
  const labels = {
    completed: 'Hoàn tất', completed_with_unknowns: 'Hoàn tất, còn dữ liệu thiếu', partial: 'Kết quả một phần',
    blocked: 'Chưa đủ điều kiện', failed: 'Lỗi', running: 'Đang chạy', complete: 'Đã thu thập',
    not_collected: 'Chưa thu thập', waiting_ingest: 'Chờ đồng bộ log', watching_execution: 'Đang theo dõi',
    degraded: 'Thu thập chưa đầy đủ', stopped: 'Đã dừng', unknown: 'Chưa xác minh',
    needs_information: 'Cần bổ sung', insufficient_coverage: 'Chưa đủ bao phủ', invalid_plan: 'Kế hoạch lỗi'
  };

  function render(r) {
    current = r;
    realState.executionRecord = r;
    if (currentMode === 'real') refreshDiagram();
    grid.replaceChildren();
    const snap = r.survey_snapshot || {}, op = r.operations || {}, comp = r.expected_reality || {};
    const stages = [
      { key: 'survey', title: '1. Khảo sát', state: op.survey_finished_at ? 'Có hồ sơ khảo sát' : 'Chưa xác minh', data: { snapshot: snap, finished_at: op.survey_finished_at, seconds: op.survey_seconds } },
      { key: 'planner', title: '2. Sinh kịch bản', state: r.scenario_id ? 'Có kế hoạch đã lưu' : 'Chưa xác minh', data: { scenario_id: r.scenario_id, plan_sha256: r.plan_sha256, seconds: op.scenario_seconds, tokens: op.ai_actual_tokens } },
      { key: 'caldera', title: '3. Thực thi', state: labels[r.execution_state] || r.execution_state || 'Chưa xác minh', data: { execution_id: r.execution_id, operation_id: r.operation_id, completion: comp.execution_completion, started_at: op.execution_started_at, updated_at: op.execution_updated_at } },
      { key: 'telemetry', title: '4. Báo cáo SOC', state: labels[r.collection?.status] || 'Chưa xác minh', data: { counts: r.counts_v2, window: r.collection?.window, evaluation: r.behavior_tracking?.evaluation?.summary, updated_at: r.generated_at } }
    ];
    for (const stage of stages) {
      const button = n('button', undefined, 'flow-live-card');
      button.type = 'button';
      button.dataset.stageKey = stage.key;
      button.setAttribute('aria-pressed', String(stage.key === active));
      button.append(n('strong', stage.title), n('span', stage.state), n('small', 'Xem chi tiết'));
      button.onclick = () => { active = stage.key; render(current); grid.querySelector(`[data-stage-key="${stage.key}"]`)?.focus(); };
      grid.append(button);
    }
    const stage = stages.find(s => s.key === active) || stages[3];
    const code = n('details', undefined, 'flow-source'), body = n('div');
    code.append(n('summary', 'Mã xử lý của bước này'), body);
    code.addEventListener('toggle', () => { if (code.open) source(stage.key, body); });
    const safeId = /^[a-f0-9]{32}$/.test(String(r.execution_id || '')) ? r.execution_id : '';
    const link = n('a', 'Mở báo cáo đầy đủ →', 'button secondary');
    if (safeId) link.href = '/report.html?execution=' + encodeURIComponent(safeId);
    const technical = n('details');
    technical.append(n('summary', 'Dữ liệu kỹ thuật'), n('pre', JSON.stringify(stage.data, null, 2)));
    const explanations = {
      survey: 'Hồ sơ và bằng chứng khảo sát được ghim vào lần lập kế hoạch; các trường thiếu bằng chứng giữ chưa xác minh.',
      planner: 'Kế hoạch có mã băm SHA-256 để đối chiếu trước khi người dùng xác nhận thực thi.',
      caldera: `${comp.execution_completion?.numerator ?? '?'} / ${comp.execution_completion?.denominator ?? '?'} lệnh hoàn tất. Lệnh hoàn tất chưa tự chứng minh hành vi đã xảy ra.`,
      telemetry: `${r.counts_v2?.candidate_alert_documents ?? '?'} cảnh báo cùng máy và thời điểm · ${r.counts_v2?.correlated_alert_documents ?? '?'} cảnh báo gắn với phiên. ${r.behavior_tracking?.evaluation?.summary || 'Mở báo cáo đầy đủ để xem từng thao tác.'}`
    };
    detail.replaceChildren(n('h3', stage.title), n('p', explanations[stage.key], 'insight-note'), link, technical, code);
    const stamp = r.generated_at && Number.isFinite(Date.parse(r.generated_at)) ? new Date(r.generated_at).toLocaleString('vi-VN', { timeZone: 'Asia/Ho_Chi_Minh' }) : 'Chưa xác minh';
    status.textContent = `Phiên ${(safeId || 'chưa rõ').slice(0, 8)} · Cập nhật ${stamp} · Dữ liệu thực đã lưu.`;
  }

  async function load() {
    const version = ++generation;
    if (stream) stream.close();
    stream = null;
    grid.replaceChildren();
    detail.replaceChildren();
    recordedList.replaceChildren();
    if (!/^[a-f0-9]{32}$/.test(select.value)) {
      status.textContent = 'Chọn một phiên để xem.';
      recordedStatus.textContent = 'Chọn một phiên để xem mốc đã lưu.';
      return;
    }
    status.textContent = 'Đang đọc dữ liệu phiên…';
    recordedStatus.textContent = 'Đang đọc mốc đã lưu…';
    try {
      const response = await fetch('/api/executions/' + select.value + '/telemetry');
      if (!response.ok) throw Error('Không đọc được báo cáo phiên.');
      const r = await response.json();
      if (version !== generation) return;
      render(r);
      showRecorded(r);
      const isLive = x => ['running', 'confirmed', 'registering', 'creating_operation'].includes(x.execution_state) || ['collecting', 'waiting_ingest', 'watching_execution', 'queued'].includes(x.collection?.status);
      if (isLive(r)) {
        stream = new EventSource('/api/executions/' + select.value + '/telemetry/stream');
        stream.onopen = () => { if (version === generation && status.textContent.startsWith('Kết nối cập nhật gián đoạn')) status.textContent = 'Đang theo dõi cập nhật…'; };
        stream.addEventListener('report', event => {
          if (version !== generation) return;
          try {
            const next = JSON.parse(event.data);
            render(next);
            showRecorded(next);
            if (!isLive(next) && stream) { stream.close(); stream = null; }
          } catch (_) {
            status.textContent = 'Không đọc được bản cập nhật phiên.';
          }
        });
        stream.onerror = () => { if (version === generation) status.textContent = 'Kết nối cập nhật gián đoạn; dữ liệu đã đọc vẫn được giữ.'; };
      }
    } catch (error) {
      if (version === generation) {
        status.textContent = error.message;
        recordedStatus.textContent = 'Không đọc được mốc đã lưu.';
      }
    }
  }

  async function list() {
    try {
      const response = await fetch('/api/executions');
      if (!response.ok) throw Error('Không đọc được danh sách phiên.');
      const data = await response.json(), old = select.value;
      select.replaceChildren(n('option', 'Chọn phiên…'));
      select.firstChild.value = '';
      for (const row of data.items || []) {
        if (!row?.id) continue;
        const name = row.scenario_name ? row.scenario_name.slice(0, 48) : String(row.id).slice(0, 8);
        const option = n('option', `${name} · ${row.target?.ip || 'Mục tiêu'} · ${labels[row.state] || row.state}`);
        option.value = row.id;
        select.append(option);
      }
      select.value = old;
      await load();
    } catch (error) {
      status.textContent = error.message;
    }
  }

  select.onchange = load;
  reload.onclick = list;
  list();
  const cleanup = () => {
    stopDemo();
    observer.disconnect();
    flowViewObs.disconnect();
    if (ro) { ro.disconnect(); ro = null; }
    window.removeEventListener('resize', drawAllEdges);
    if (stream) { stream.close(); stream = null; }
  };
  window.addEventListener('pagehide', cleanup);
  window.addEventListener('beforeunload', cleanup);
})();
