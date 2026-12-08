(function () {
  'use strict';
  const $ = id => document.getElementById(id);
  const n = (tag, text, cls) => {
    const e = document.createElement(tag);
    if (text !== undefined) e.textContent = text;
    if (cls) e.className = cls;
    return e;
  };
  const validId = value => typeof value === 'string' && /^[a-f0-9]{32}$/.test(value);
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
  const architectureTitle = n('h2', 'Luồng khảo sát, lập kế hoạch và đánh giá SOC');
  architectureTitle.id = 'flow-architecture-title';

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
      id: 's-precheck', kind: 'validator', kindLabel: 'Kiểm tra',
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
      id: 's-scope', kind: 'gate', kindLabel: 'Kiểm soát',
      title: 'Kiểm tra quyền và phạm vi',
      subtitle: 'Công cụ, tham số và mục tiêu được phép',
      role: 'Bộ kiểm tra độc lập xét yêu cầu dùng công cụ theo phạm vi của phiên trước khi thu thập.',
      demoIn: 'Đề xuất công cụ và phạm vi khảo sát',
      demoOut: 'Cho phép thu thập hoặc ghi lý do từ chối'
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
      id: 's-feedback', kind: 'loop', kindLabel: 'Lặp có giới hạn',
      title: 'Khảo sát bổ sung',
      subtitle: 'Quay lại chọn công cụ nếu còn dữ kiện cần xác minh',
      role: 'Đối chiếu dữ kiện đã thu được. Mọi lượt bổ sung vẫn đi qua kiểm tra phạm vi và giới hạn của phiên.',
      demoIn: 'Kết quả thu thập hiện tại',
      demoOut: 'Chọn thêm công cụ hoặc chuyển sang chuẩn hóa'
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
      subtitle: 'Sửa trong giới hạn và kiểm tra lại',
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
      id: 'c-preflight', kind: 'validator', kindLabel: 'Kiểm tra',
      title: 'Kiểm tra trước khi chạy',
      subtitle: 'Đối chiếu mục tiêu, điều kiện và bản xem trước',
      role: 'Bản xem trước dùng hồ sơ đã ghim để kiểm tra các điều kiện thực thi. Nếu bị chặn, người vận hành xem nguyên nhân trong màn hình kịch bản.',
      demoIn: 'Kế hoạch đã kiểm tra và hồ sơ khảo sát',
      demoOut: 'Bản xem trước sẵn sàng xác nhận hoặc danh sách điều kiện cần xử lý'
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
    { id: 's-scope', label: 'Kiểm tra quyền, tham số và phạm vi của công cụ' },
    { id: 's-tools', label: 'Thu thập dữ liệu máy chủ và HTTP chỉ đọc' },
    { id: 's-feedback', label: 'Đối chiếu dữ kiện trước khi chuẩn hóa hồ sơ' },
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
    { id: 'c-preflight', label: 'Kiểm tra bản xem trước trước khi yêu cầu xác nhận' },
    { id: 'c-gate', label: 'Dừng chờ người dùng xem trước và xác nhận IP' },
    { id: 'c-caldera', label: 'Thực thi qua CALDERA sau khi có xác nhận' },
    { id: 'c-report', label: 'Thu thập Wazuh và xuất báo cáo đánh giá SOC' }
  ];

  const stateLabels = {
    idle: 'Chờ',
    active: 'Đang xử lý',
    done: 'Hoàn tất',
    retrying: 'Đang thử lại',
    waiting: 'Chờ xác nhận',
    warning: 'Cần chú ý',
    skipped: 'Bỏ qua',
    error: 'Lỗi / Dừng'
  };

  let currentMode = 'demo';
  let selectedNodeId = 's-llm';
  let demoStepIdx = -1;
  let demoTimer = null;
  let realState = {
    surveyJob: null,
    scenarioJob: null,
    executionRecord: null,
    executionReport: null
  };

  const nodeButtons = new Map();
  const nodeStateBadges = new Map();
  const nodeMetaLines = new Map();

  function makeNodeBtn(def, list) {
    const btn = n('button', undefined, 'flow-live-card agent-node');
    btn.type = 'button';
    btn.dataset.nodeId = def.id;
    btn.dataset.kind = def.kind;
    btn.dataset.state = 'idle';
    btn.setAttribute('aria-controls', 'agent-node-inspector');
    btn.setAttribute('aria-pressed', String(def.id === selectedNodeId));

    const top = n('div', undefined, 'agent-node-top');
    const stPill = n('span', stateLabels.idle, 'agent-node-state');
    top.append(n('span', def.kindLabel, 'agent-node-kind'), stPill);

    const ttl = n('strong', def.title, 'agent-node-title');
    const sub = n('small', def.subtitle, 'agent-node-sub');
    const meta = n('span', '', 'agent-node-meta');

    btn.append(ttl, sub, top, meta);
    btn.onclick = () => {
      selectNode(def.id, true);
      if (window.matchMedia?.('(max-width: 1429px)').matches) inspector.focus();
    };
    btn.onkeydown = (ev) => handleNodeKey(ev, list, def.id);
    nodeButtons.set(def.id, btn);
    nodeStateBadges.set(def.id, stPill);
    nodeMetaLines.set(def.id, meta);
    return btn;
  }

  function buildAgentCard(title, nodes, phases) {
    const card = n('article', undefined, 'agent-diagram-card');
    card.append(n('h3', title, 'agent-diagram-title'));
    for (const [name, ids, routes] of phases) {
      const phase = n('section', undefined, 'agent-phase');
      phase.append(n('h4', name));
      const main = n('ol', undefined, 'agent-phase-main');
      for (const id of ids) {
        const item = n('li');
        item.append(makeNodeBtn(nodes.find(node => node.id === id), nodes));
        main.append(item);
      }
      phase.append(main);
      if (routes.length) {
        const branches = n('ul', undefined, 'agent-routes');
        for (const [condition, route, kind, nodeId] of routes) {
          const branch = n('li', undefined, 'agent-route');
          branch.dataset.route = kind;
          branch.append(n('strong', condition), n('span', route));
          if (nodeId) branch.append(makeNodeBtn(nodes.find(node => node.id === nodeId), nodes));
          branches.append(branch);
        }
        phase.append(branches);
      }
      card.append(phase);
    }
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
  const surveyCard = buildAgentCard('Survey Agent', SURVEY_NODES, [
    ['Đầu vào và kiểm tra', ['s-input', 's-precheck'], [
      ['Đạt', 'Kiểm tra kết nối → Chọn công cụ', 'main'],
      ['Bị chặn', 'Kiểm tra kết nối → Dừng khảo sát', 'stop']
    ]],
    ['Lựa chọn và thu thập', ['s-llm', 's-scope', 's-tools'], [
      ['Trong phạm vi', 'Kiểm tra quyền → Thu thập', 'main'],
      ['Ngoài phạm vi', 'Từ chối lượt gọi công cụ', 'stop'],
      ['Còn dữ kiện', 'Khảo sát bổ sung → Chọn công cụ → Kiểm tra quyền', 'retry', 's-feedback'],
      ['Kết thúc thu thập', 'Chuyển dữ liệu sang chuẩn hóa', 'main']
    ]],
    ['Chuẩn hóa dữ liệu', ['s-validate', 's-snapshot'], []]
  ]);
  const scenarioCard = buildAgentCard('Scenario Agent', SCENARIO_NODES, [
    ['Lập kế hoạch', ['c-context', 'c-rag', 'c-planner', 'c-validator'], [
      ['Hợp lệ', 'Kiểm tra kế hoạch → Lưu để xem xét', 'main'],
      ['Cần sửa', 'Điều chỉnh kế hoạch → Kiểm tra lại', 'retry', 'c-repair'],
      ['Hết lượt sửa', 'Dừng và trả lý do', 'stop']
    ]],
    ['Xem xét, xác nhận và theo dõi kết quả', ['c-plan', 'c-preflight', 'c-gate', 'c-caldera', 'c-report'], [
      ['Đủ điều kiện', 'Bản xem trước → Chờ người dùng xác nhận', 'main'],
      ['Đã xác nhận', 'Thực thi theo kế hoạch đã duyệt', 'main'],
      ['Bị chặn hoặc từ chối', 'Dừng trước khi gửi lệnh', 'stop']
    ]]
  ]);
  const surveyHandoff = n('p', 'Hồ sơ mục tiêu + snapshot khảo sát → đầu vào lập kế hoạch', 'agent-handoff');
  diagramsWrap.append(surveyCard, surveyHandoff, scenarioCard);

  const flowViewObs = new MutationObserver(() => {
    if (!$('flow-view').hidden) {
      if (currentMode === 'real') loadRealData();
    }
  });
  flowViewObs.observe($('flow-view'), { attributes: true, attributeFilter: ['hidden'] });

  const inspector = n('section', undefined, 'agent-inspector');
  inspector.id = 'agent-node-inspector';
  inspector.tabIndex = -1;
  inspector.setAttribute('aria-label', 'Chi tiết khối đang chọn');
  const inspHeader = n('div', undefined, 'agent-inspector-head');
  const inspTitle = n('h3', '');
  const inspBadge = n('span', '', 'agent-node-state');
  const inspBack = n('button','Về bước đã chọn','button secondary agent-inspector-back');
  inspBack.type = 'button';
  inspBack.onclick = () => nodeButtons.get(selectedNodeId)?.focus();
  inspHeader.append(inspTitle, inspBadge, inspBack);
  const inspRole = n('p', '', 'agent-inspector-role');
  const inspGrid = n('dl', undefined, 'agent-inspector-dl');
  const inspExpand = n('details', undefined, 'agent-inspector-details');
  const inspExpandSummary = n('summary', 'Nhật ký bước của phiên');
  const inspExpandBody = n('div', '', 'agent-inspector-events');
  inspExpand.append(inspExpandSummary, inspExpandBody);
  inspector.append(inspHeader, inspRole, inspGrid, inspExpand);

  const ALL_NODES = [...SURVEY_NODES, ...SCENARIO_NODES];
  const nodeLookup = new Map(ALL_NODES.map(x => [x.id, x]));
  const surveyStages = {
    's-input':['queued'], 's-precheck':['preflight'], 's-llm':['model','tool_selected','llm_error'],
    's-scope':['tool_selected','tool_running','tool_result'],
    's-tools':['tool_running','tool_result','telemetry'],
    's-feedback':['model','stopped'], 's-validate':['profile'], 's-snapshot':['stopped']
  };
  const scenarioStages = {
    'c-context':['parse','validate_request'], 'c-rag':['retrieve','ground_behaviors','retrieving','grounding'],
    'c-planner':['build_plan','planning'], 'c-validator':['validate_plan','validating'],
    'c-repair':['repair','repairing','retry'], 'c-plan':['finalize','saving','completed','done']
  };
  const eventKey = event => event.node || event.phase || event.stage;
  const formatTime = value => Number.isFinite(Date.parse(value)) ? new Date(value).toLocaleString('vi-VN') : '';
  const duration = value => Number.isFinite(value) && value >= 0 ? value.toFixed(1) + ' giây' : '';

  function computeNodeRuntime(id) {
    if (currentMode === 'demo') {
      const curStep = DEMO_SEQUENCE[demoStepIdx];
      const visited = new Set(DEMO_SEQUENCE.slice(0, Math.max(0, demoStepIdx)).map(s => s.id));
      let st = 'idle';
      if (curStep && curStep.id === id) {
        st = id === 'c-gate' ? 'waiting' : ['c-repair','s-feedback'].includes(id) ? 'retrying' : 'active';
      } else if (visited.has(id)) {
        st = 'done';
      }
      const def = nodeLookup.get(id);
      if (demoStepIdx === DEMO_SEQUENCE.length - 1) st = 'done';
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
    const report = realState.executionReport;
    const sEvents = Array.isArray(sj?.events) ? sj.events : [];
    const cEvents = Array.isArray(cj?.events) ? cj.events : [];

    const sState = sj?.status;
    const sStage = sj?.stage || '';
    const cState = cj?.status;
    const cPhase = cj?.phase || cj?.result?.resume_phase || cj?.result?.phase || '';

    if (id.startsWith('s-')) {
      if (!sj) return { state: 'idle', meta: 'Chưa chọn phiên', input: 'Chưa chọn lượt khảo sát', output: '—', events: [] };
      const done = Boolean(sj.profile) && ['completed', 'completed_with_unknowns', 'partial'].includes(sState);
      const failed = ['failed', 'cancelled', 'interrupted'].includes(sState);
      const running = sState === 'running';
      const events = sEvents.filter(e => surveyStages[id].includes(eventKey(e)));
      const selectedTool = sEvents.findLast(e => eventKey(e) === 'tool_selected');
      const scoped = sj.mode === 'ai' && sEvents.some(e => eventKey(e) === 'tool_running');
      const rejected = sEvents.filter(e => eventKey(e) === 'tool_result' && /: rejected\s*$/i.test(e.text || ''));
      const extraTurns = Math.max(0, sEvents.filter(e => eventKey(e) === 'model').length - 1);
      const mapStage = {
        's-input': () => ({ state: 'done', input: `${sj.request?.target_ip || 'Mục tiêu'} · ${(sj.request?.survey_scope || []).join(', ') || 'mặc định'}`, output: `Phiên ${(sj.id || '').slice(0, 8)}` }),
        's-precheck': () => ({
          state: running && sStage === 'preflight' ? 'active' : done || sEvents.some(e => ['tool_running','tool_selected'].includes(eventKey(e))) ? 'done' : failed ? 'error' : 'idle',
          input: 'IP mục tiêu và khóa endpoint',
          output: failed ? 'Xem nhật ký kiểm tra kết nối của phiên.' : done ? 'Đã có hồ sơ khảo sát' : 'Đối chiếu kết nối trước khi thu thập'
        }),
        's-llm': () => ({
          state: sj.mode !== 'ai' ? 'skipped' : running && ['model','tool_selected'].includes(sStage) ? 'active' : done && selectedTool ? 'done' : sStage === 'llm_error' ? 'warning' : 'idle',
          input: sj.mode === 'ai' ? (sj.model || 'Chế độ AI') : 'Chế độ script',
          output: selectedTool?.text || 'Phiên không ghi đề xuất công cụ AI.',
          rationale: 'Công cụ được chọn từ danh sách cho phép dựa trên dữ kiện còn cần thu thập.'
        }),
        's-scope': () => ({
          state: rejected.length ? 'warning' : scoped ? 'done' : running && sStage === 'tool_selected' ? 'active' : 'idle',
          input: (sj.request?.survey_scope || []).join(', '),
          output: rejected.length ? `${rejected.length} lượt gọi bị từ chối` : scoped ? 'Phiên có lượt gọi đã được thực hiện' : 'Phiên không lưu kết quả kiểm tra quyền riêng.',
          events: rejected.length ? rejected : events
        }),
        's-tools': () => ({
          state: running && ['tool_running', 'tool_result', 'telemetry'].includes(sStage) ? 'active' : (done || sEvents.some(e => String(e.stage || '').startsWith('tool')) ? 'done' : 'idle'),
          input: 'Sandcat PowerShell và HTTP chỉ đọc',
          output: Array.isArray(sj.profile?.services) ? `${sj.profile.services.length} mục dịch vụ trong hồ sơ` : 'Xem sự kiện thu thập đã lưu'
        }),
        's-feedback': () => ({
          state: extraTurns ? (running && sStage === 'model' ? 'retrying' : 'done') : 'idle',
          output: extraTurns ? `${extraTurns} lượt điều phối AI sau lượt đầu` : 'Phiên không ghi lượt điều phối bổ sung.',
          events: events.filter(e => eventKey(e) === 'stopped' || sEvents.indexOf(e) > sEvents.findIndex(x => eventKey(x) === 'model'))
        }),
        's-validate': () => ({
          state: running && sStage === 'profile' ? 'active' : (done ? 'done' : (failed ? 'error' : 'idle')),
          input: 'Dữ liệu thu thập từ công cụ',
          output: done ? 'Hồ sơ đã chuẩn hóa' : 'Chờ dữ liệu để chuẩn hóa'
        }),
        's-snapshot': () => ({
          state: done ? (sState === 'partial' ? 'warning' : 'done') : 'idle',
          input: 'Hồ sơ đã xác thực',
          output: done ? (sState === 'partial' ? 'Hồ sơ khảo sát một phần' : 'Hồ sơ đã lưu') : 'Chưa lưu hồ sơ',
          evidence: done && validId(sj.id) ? ['target_profile.json', '/api/jobs/' + sj.id + '/files/target_profile.json'] : null,
          times: formatTime(sj.finished_at)
        })
      };
      return { events: events.slice(-8), ...mapStage[id]() };
    }

    if (!cj) return { state: 'idle', input: 'Chưa chọn lượt sinh kịch bản', events: [] };
    const cDone = cState === 'completed';
    const cFailed = ['error', 'invalid_plan', 'invalid_request', 'cancelled', 'interrupted', 'budget_exceeded'].includes(cState);
    const cWait = ['needs_information', 'insufficient_coverage', 'waiting_quota', 'waiting_budget', 'waiting_service'].includes(cState);
    const cRun = ['running', 'cancelling'].includes(cState);
    const repairs = cEvents.filter(e => scenarioStages['c-repair'].includes(eventKey(e))
      || (eventKey(e) === 'validate_plan' && e.next === 'build_plan'));
    const execState = ex?.state || report?.execution_state;
    const preflightExpired = execState === 'ready' && Number.isFinite(ex?.preflight?.policy?.preview_ttl_seconds)
      && Date.now() >= Date.parse(ex.created_at) + ex.preflight.policy.preview_ttl_seconds * 1000;
    const previewReady = execState === 'ready' && !preflightExpired;
    const approvedAt = ex?.confirmed_at || report?.operations?.execution_started_at;
    const approved = Boolean(formatTime(approvedAt));
    const operation = ex?.operation_id || report?.operation_id;
    const planHash = ex?.plan_sha256 || report?.plan_sha256;
    const executionRegistered = Boolean(operation || approved);

    const mapScenario = {
      'c-context': () => ({
        state: cj || ex ? 'done' : 'idle',
        input: `Survey ${String(cj?.survey?.survey_run_id || report?.survey_snapshot?.survey_run_id || '—')}`,
        output: cj?.input_source === 'survey_v2' ? 'Snapshot survey_v2 đã ghim' : 'Hồ sơ mục tiêu'
      }),
      'c-rag': () => ({
        state: cj.fixed_case ? 'skipped' : cRun && scenarioStages['c-rag'].includes(cPhase) ? 'active' : cDone ? 'done' : cWait && scenarioStages['c-rag'].includes(cPhase) ? 'warning' : 'idle',
        input: 'Yêu cầu kiểm thử và catalog ability',
        output: cj?.fixed_case ? `Nhóm cố định ${cj.fixed_case.case_id}` : `${cj?.result?.analyzed_behaviors?.length ?? '—'} hành vi đã đối chiếu`
      }),
      'c-planner': () => ({
        state: cj.fixed_case ? 'skipped' : cRun && scenarioStages['c-planner'].includes(cPhase) ? 'active' : cDone ? 'done' : cFailed && scenarioStages['c-planner'].includes(cPhase) ? 'error' : 'idle',
        input: 'Hành vi đã đối chiếu hồ sơ',
        output: cj.fixed_case ? 'Dùng mẫu có sẵn' : cj?.result?.steps ? `${cj.result.steps} bước kịch bản` : 'Soạn kế hoạch có cấu trúc'
      }),
      'c-validator': () => ({
        state: cRun && ['validate_plan','validating'].includes(cPhase) ? 'active' : cDone ? 'done' : cFailed && (cPhase === 'validate_plan' || cState === 'invalid_plan') ? 'error' : 'idle',
        input: 'Kế hoạch YAML ứng viên',
        output: cDone ? 'Đạt kiểm tra cấu trúc và an toàn' : (cj?.result?.validation_errors?.[0] || 'Đang chờ')
      }),
      'c-repair': () => ({
        state: repairs.length ? (cRun ? 'retrying' : cFailed ? 'warning' : 'done') : 'idle',
        input: 'Lỗi từ bộ kiểm tra kế hoạch',
        output: repairs.length ? `${repairs.length} sự kiện sửa hoặc kiểm tra lại` : 'Phiên không lưu sự kiện sửa kế hoạch.',
        events: repairs
      }),
      'c-plan': () => ({
        state: cDone || planHash ? 'done' : 'idle',
        meta: duration(report?.operations?.scenario_seconds),
        input: 'Kế hoạch đã vượt qua kiểm tra',
        output: planHash ? 'SHA-256 của phiên: ' + planHash : cj?.yaml ? 'Kế hoạch đã lưu để xem xét' : 'Chờ kế hoạch hoàn chỉnh',
        evidence: validId(cj.id) && (cj.files || []).includes('scenario_plan.yml')
          ? ['scenario_plan.yml', '/api/scenarios/' + cj.id + '/files/scenario_plan.yml'] : null,
        times: formatTime(cj.finished_at)
      }),
      'c-preflight': () => ({
        state: execState === 'blocked' ? 'error' : preflightExpired ? 'warning' : previewReady || executionRegistered ? 'done' : 'idle',
        input: planHash ? 'Kế hoạch đã ghim và hồ sơ khảo sát' : 'Chờ bản xem trước',
        output: execState === 'blocked'
          ? (window.ScenarioCore?.summarizeBlockers(ex?.preflight?.blockers || [])[0]?.text || 'Phiên bị chặn trước khi thực thi.')
          : preflightExpired ? 'Bản xem trước đã hết hạn.' : previewReady ? 'Bản xem trước sẵn sàng xác nhận' : 'Xem điều kiện trong chi tiết kịch bản',
        times: formatTime(ex?.preflight?.checked_at || report?.operations?.validation_checked_at)
      }),
      'c-gate': () => ({
        state: approved ? 'done' : previewReady ? 'waiting' : 'idle',
        input: approved || previewReady ? 'Bản xem trước của mục tiêu đã ghim' : 'Chờ bản xem trước hợp lệ',
        output: approved ? 'Đã ghi thời điểm xác nhận' : 'Người vận hành xác nhận trong màn hình kịch bản.',
        times: formatTime(approvedAt)
      }),
      'c-caldera': () => ({
        state: ['running', 'confirmed', 'registering', 'creating_operation'].includes(execState) ? 'active'
          : execState === 'completed' && executionRegistered ? 'done'
            : ['stopped','stop_requested','recovery_required'].includes(execState) ? 'warning'
              : execState === 'failed' && executionRegistered ? 'error' : 'idle',
        meta: duration(report?.operations?.execution_seconds),
        input: ex?.id || report?.execution_id,
        output: operation ? 'Operation ' + operation : 'Chờ lịch sử thực thi',
        times: [formatTime(approvedAt), formatTime(report?.operations?.execution_updated_at || ex?.updated_at)].filter(Boolean).join(' → ')
      }),
      'c-report': () => ({
        state: report?.collection?.status === 'complete' ? 'done'
          : (['collecting', 'waiting_ingest', 'watching_execution', 'queued'].includes(report?.collection?.status) ? 'active'
            : (report?.collection?.status === 'degraded' ? 'warning' : 'idle')),
        meta: duration(report?.operations?.collection_seconds),
        input: 'Bằng chứng thực thi và log Wazuh',
        output: report?.behavior_tracking?.evaluation?.summary || (report ? 'Báo cáo thu thập của phiên' : 'Chờ báo cáo khớp với kịch bản'),
        evidence: validId(report?.execution_id || ex?.id) && (report || operation)
          ? ['Báo cáo SOC và bằng chứng cảnh báo','/report.html?execution='+(report?.execution_id || ex.id)] : null,
        times: formatTime(report?.generated_at)
      })
    };
    const info = mapScenario[id]();
    return { events: cEvents.filter(e => scenarioStages[id]?.includes(eventKey(e))).slice(-10), ...info };
  }

  function refreshDiagram() {
    const pinned = realState.scenarioJob?.survey?.survey_run_id;
    if (currentMode === 'demo') surveyHandoff.textContent = 'Hồ sơ mục tiêu + snapshot khảo sát → đầu vào lập kế hoạch';
    else surveyHandoff.textContent = pinned && pinned === realState.surveyJob?.id
      ? 'Hồ sơ đã ghim cho kịch bản · Survey ' + pinned.slice(0, 8)
      : pinned ? 'Kịch bản tham chiếu Survey ' + pinned.slice(0, 8) + ' · chọn hồ sơ tương ứng để đối chiếu'
        : 'Mở kịch bản có mã Survey đã ghim để đối chiếu liên kết hồ sơ.';
    for (const def of ALL_NODES) {
      const rt = computeNodeRuntime(def.id);
      const btn = nodeButtons.get(def.id);
      const pill = nodeStateBadges.get(def.id);
      const meta = nodeMetaLines.get(def.id);
      if (!btn || !pill || !meta) continue;
      btn.dataset.state = rt.state;
      btn.setAttribute('aria-pressed', String(def.id === selectedNodeId));
      pill.textContent = stateLabels[rt.state] || rt.state;
      meta.textContent = currentMode === 'demo' ? '' : (rt.meta || '');
    }

    const def = nodeLookup.get(selectedNodeId) || SURVEY_NODES[0];
    const rt = computeNodeRuntime(def.id);
    inspTitle.textContent = def.title;
    inspBadge.textContent = stateLabels[rt.state] || rt.state;
    inspBadge.dataset.state = rt.state;
    inspRole.textContent = rt.rationale || def.role;

    const eventTimes = rt.events.map(event => formatTime(event.time || event.timestamp)).filter(Boolean);
    const savedTimes = rt.times || [...new Set([eventTimes[0],eventTimes.at(-1)].filter(Boolean))].join(' → ');
    inspGrid.replaceChildren();
    for (const [k, v] of [
      ['Thành phần', def.id === 'c-report' ? 'Đánh giá SOC' : def.id.startsWith('s-') ? 'Survey Agent' : 'Scenario Agent'],
      ['Mã khối', def.id],
      ['Mốc đã lưu', savedTimes],
      ['Thời lượng ghi nhận', currentMode === 'real' ? rt.meta : ''],
      ['Đầu vào', rt.input],
      ['Đầu ra', rt.output]
    ]) {
      if (v) inspGrid.append(n('dt', k), n('dd', String(v)));
    }
    if (rt.evidence) {
      const link = n('a', rt.evidence[0]), value = n('dd');
      link.href = rt.evidence[1];
      value.append(link);
      inspGrid.append(n('dt', 'Bằng chứng / tệp'), value);
    }

    inspExpandBody.replaceChildren();
    if (rt.events.length) {
      const ul = n('ul', undefined, 'agent-event-list');
      for (const ev of rt.events.slice(-10)) {
        const entry = window.ScenarioCore?.scenarioEvent(ev);
        const parts = currentMode === 'demo' ? [ev.time, ev.text]
          : [formatTime(ev.time || ev.timestamp), entry?.stage, entry?.message || ev.text];
        const next = eventKey(ev) === 'validate_plan' && ev.next === 'build_plan' ? 'Quay lại lập kế hoạch' : '';
        const line = [...parts, next].filter(Boolean).join(' · ');
        if (line) ul.append(n('li', line));
      }
      if (ul.children.length) inspExpandBody.append(ul);
      else inspExpandBody.append(n('p','Phiên này không lưu nội dung đọc được cho bước đã chọn.'));
    } else {
      inspExpandBody.append(n('p', currentMode === 'demo'
        ? 'Đang ở chế độ minh họa cục bộ. Chuyển sang "Theo dõi phiên thực tế" để xem nhật ký từng bước đã lưu.'
        : 'Chưa có sự kiện nào được ghi nhận cho khối này ở phiên đang chọn.'));
    }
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
    stepBtn.textContent = cur?.id === 'c-gate' ? 'Xem tiếp nhánh đã xác nhận' : 'Bước tiếp';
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
    if (selectedNodeId === 'c-gate') {
      stopDemo();
      updateDemoStatus('Dừng ở điểm xác nhận minh họa');
    } else if (autoNext && demoStepIdx < DEMO_SEQUENCE.length - 1) {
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

  let realGeneration = 0;
  async function loadRealData() {
    const version = ++realGeneration;
    realStatus.textContent = 'Đang đọc dữ liệu phiên thực tế…';
    try {
      const [jobsRes, scenRes] = await Promise.all([
        fetch('/api/jobs').then(r => r.ok ? r.json() : []).catch(() => []),
        fetch('/api/scenarios').then(r => r.ok ? r.json() : []).catch(() => [])
      ]);
      if (version !== realGeneration) return;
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
      if (version !== realGeneration) return;
      const savedExecution = validId(cj?.execution_id) ? await fetch('/api/executions/' + cj.execution_id)
        .then(r => r.ok ? r.json() : null).catch(() => null) : null;
      if (version !== realGeneration) return;
      realState.surveyJob = sj;
      realState.scenarioJob = cj;
      realState.executionRecord = cj && savedExecution?.scenario_job_id === cj.id ? savedExecution : null;
      syncArchitectureReport(current);
      const loaded = [sj?.id && 'Khảo sát ' + sj.id.slice(0, 8), cj?.id && 'Kịch bản ' + cj.id.slice(0, 8)].filter(Boolean);
      realStatus.textContent = loaded.join(' · ') || 'Chọn một phiên khảo sát hoặc kịch bản đã lưu.';
      refreshDiagram();
    } catch (error) {
      if (version === realGeneration) realStatus.textContent = error.message || 'Không đọc được dữ liệu thực.';
    }
  }

  function syncArchitectureReport(report) {
    const selectedJob = realState.scenarioJob;
    const execution = realState.executionRecord;
    realState.executionReport = (report && selectedJob && report.scenario_id === selectedJob.id
      && (!execution || report.execution_id === execution.id)) ? report : null;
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
  const workspace = n('div', undefined, 'agent-workspace');
  workspace.append(diagramsWrap, inspector);
  architecture.append(architectureTitle, modeBar, demoControls, realControls, workspace, recorded);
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
    syncArchitectureReport(r);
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
    current = null;
    syncArchitectureReport(null);
    if (currentMode === 'real') refreshDiagram();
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
    ++realGeneration;
    observer.disconnect();
    flowViewObs.disconnect();
    if (stream) { stream.close(); stream = null; }
  };
  window.addEventListener('pagehide', cleanup);
  window.addEventListener('beforeunload', cleanup);
})();
