/* Pure browser/Node helpers. No generation, uploads, execution or model calls. */
(function (root) {
  'use strict';
  const MAX_PROFILE_BYTES = 1024 * 1024;
  function validate(value, schema, path = 'profile') {
    if (schema.not && Object.keys(schema.not).length === 0) throw Error(`${path}: trường này đã bị loại khỏi cấu trúc chuẩn.`);
    const type = value === null ? 'null' : Array.isArray(value) ? 'array' : typeof value;
    const actual = type === 'object' ? 'object' : type;
    const expected = Array.isArray(schema.type) ? schema.type : [schema.type];
    if (schema.type && !expected.includes(actual)) throw Error(`${path}: kiểu dữ liệu phải là ${expected.join(' / ')}.`);
    if (schema.enum && !schema.enum.includes(value)) throw Error(`${path}: giá trị không được phép.`);
    if (actual === 'object') {
      for (const key of schema.required || []) if (!Object.prototype.hasOwnProperty.call(value, key)) throw Error(`${path}: thiếu trường ${key}.`);
      for (const [key, entry] of Object.entries(value)) {
        if (Object.prototype.hasOwnProperty.call(schema.properties || {}, key)) validate(entry, schema.properties[key], `${path}.${key}`);
        else if (schema.additionalProperties === false) throw Error(`${path}: trường ${key} nằm ngoài cấu trúc chuẩn.`);
      }
    }
    if (Array.isArray(value)) {
      if (value.length < (schema.minItems || 0)) throw Error(`${path}: chưa đủ phần tử.`);
      value.forEach((entry, i) => validate(entry, schema.items || {}, `${path}[${i}]`));
    }
    if (typeof value === 'string' && value.trim().length < (schema.minLength || 0)) throw Error(`${path}: không được để trống.`);
  }
  function validateProfile(value, schema) {
    const copy = JSON.parse(JSON.stringify(value));
    if (copy && Array.isArray(copy.services)) {
      const legacy = copy.services.filter(s => s.kind !== 'web' && s.url && Number.isInteger(s.http_status));
      const groups = new Map();
      for (const row of legacy) {
        let url; try { url = new URL(row.url); } catch (_) { continue; }
        if (!['http:', 'https:'].includes(url.protocol) || row.http_status < 200 || row.http_status > 599 || row.http_status === 400 || row.error) continue;
        const base = url.origin + '/';
        if (!groups.has(base)) groups.set(base, {kind:'web',name:url.protocol.slice(0,-1).toUpperCase(),url:base,status:'observed',evidence_ref:'#/services',applications:[]});
        const name = row.http_status < 300 ? (row.application_hint === 'DVWA' || /\bdvwa\b|damn vulnerable web application/i.test(row.title || '') ? 'DVWA' : row.application_hint === 'XAMPP' || /welcome to xampp/i.test(row.title || '') ? 'XAMPP' : null) : null;
        if (!name) continue;
        const match = url.pathname.match(/\/(dvwa|dashboard)(?:\/|$)/i);
        const path = match ? url.pathname.slice(0,match.index + match[0].length).replace(/\/$/,'') + '/' : url.pathname.slice(0,url.pathname.lastIndexOf('/') + 1);
        const appBase = url.origin + path;
        const group = groups.get(base);
        if (!group.applications.some(a => a.name === name && a.base_url === appBase)) group.applications.push({name,base_url:appBase,application_identified:true,session_ready:null,current_security_level:null,version:null,evidence_ref:'#/services'});
      }
      copy.services = copy.services.filter(s => !legacy.includes(s)).concat([...groups.values()]);
    }
    validate(copy, schema);
    return copy;
  }
  async function readProfile(file, schema) {
    if (!file || !/\.json$/i.test(file.name)) throw Error('Chọn file Target Profile có đuôi .json.');
    if (file.size > MAX_PROFILE_BYTES) throw Error('File lớn hơn 1 MB. Vui lòng chọn hồ sơ nhỏ hơn.');
    let value;
    try { value = JSON.parse(await file.text()); }
    catch (_) { throw Error('Không đọc được JSON. Kiểm tra nội dung file Target Profile.'); }
    return validateProfile(value, schema);
  }
  function searchable(text) {
    return String(text).normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/đ/g, 'd').replace(/Đ/g, 'D').toLowerCase();
  }
  function filterScenarios(items, query = '', family = 'all', scope = 'all') {
    const needle = searchable(query.trim());
    return items.filter(item => (family === 'all' || item.family === family) &&
      (scope === 'all' || item.scope.includes(scope)) &&
      (!needle || searchable([item.name, item.description, item.id, item.file, ...item.abilities].join(' ')).includes(needle)));
  }
  function executionMetadata(item, abilities) {
    const matches = item.abilities.map(id => abilities.filter(a => a.ability_id === id || a.record_id === id));
    return {complete: matches.length > 0 && matches.every(rows => rows.length > 0 && rows.every(a => a.executors?.length)),
      records: matches.flat(), executors: matches.flat().flatMap(a => a.executors || [])};
  }
  function filterExecution(items, abilities, platform = 'all', executor = 'all') {
    return items.filter(item => (platform === 'all' && executor === 'all') ||
      executionMetadata(item, abilities).executors.some(e => (platform === 'all' || e.platform === platform) && (executor === 'all' || e.name === executor)));
  }
  function preview(source) {
    // Return the exact existing YAML; request/profile are not used to fake AI output.
    const base = source.file.split('/').pop().replace(/\.(ya?ml)$/i, '').replace(/[^a-zA-Z0-9_-]/g, '_');
    return { yaml: source.yaml, filename: base + '.sample.yml', steps: source.abilities.length };
  }
  const phaseLabels = {
    starting:'Khởi tạo', queued:'Xếp hàng', parse:'Đọc yêu cầu', analyzing:'Đọc yêu cầu',
    validate_request:'Kiểm tra yêu cầu', retrieve:'Tìm hành vi phù hợp', retrieving:'Tìm hành vi phù hợp',
    ground_behaviors:'Đối chiếu bằng chứng', grounding:'Đối chiếu bằng chứng',
    build_plan:'Lập kế hoạch kịch bản', planning:'Lập kế hoạch kịch bản', validate_plan:'Kiểm tra kế hoạch',
    validating:'Kiểm tra kế hoạch', repairing:'Điều chỉnh kế hoạch', finalize:'Lưu kế hoạch',
    saving:'Lưu kế hoạch', completed:'Hoàn tất', done:'Hoàn tất'
  };
  function scenarioEvent(event) {
    const stageKey = [event?.phase, event?.node, event?.stage].find(key => Object.hasOwn(phaseLabels, key));
    const stage = phaseLabels[stageKey];
    const message = [event?.text, event?.message].find(v => typeof v === 'string' && v.trim())?.trim();
    const states = {completed:'Đã hoàn tất', error:'Gặp lỗi', failed:'Gặp lỗi',
      needs_information:'Cần bổ sung thông tin', insufficient_coverage:'Cần rà phạm vi',
      waiting_service:'Chờ dịch vụ', waiting_quota:'Chờ hạn mức', waiting_budget:'Chờ ngân sách',
      invalid_plan:'Kế hoạch cần sửa', cancelled:'Đã hủy'};
    if (!stage && !message) return null;
    const epoch = Date.parse(event.time || event.timestamp || '');
    return {stage:stage || '', message:message || (Object.hasOwn(states, event.status) ? states[event.status] : ''),
      time:Number.isFinite(epoch) ? new Date(epoch).toLocaleTimeString('vi-VN') : ''};
  }

  function summarizeBlockers(messages) {
    const grouped = new Map();
    for (const raw of messages) {
      if (typeof raw !== 'string' || !raw.trim()) continue;
      const match = raw.trim().match(/^(?:Plan blocker:\s*)?(?:Bước\s+(\d+):\s*)?(.+)$/s);
      if (!match) continue;
      const [, index, cause] = match;
      let text = cause.trim(), action = '';
      if (/web origin\/port|origin.*(?:not|chưa).*survey/i.test(text)) {
        text = 'Hồ sơ khảo sát chưa xác nhận địa chỉ và cổng web.';
        action = 'Kiểm tra địa chỉ, cổng và hồ sơ khảo sát đang dùng.';
      } else if (/prerequisite\/nguồn|readiness của plan/i.test(text)) {
        text = 'Kế hoạch thiếu bằng chứng về điều kiện chạy hoặc nguồn hành vi.';
        action = 'Mở chi tiết các bước liên quan để xem phần cần bổ sung.';
      } else if (/has no observed form contract/i.test(text)) {
        const path = text.match(/Required module\s+(\S+)/i)?.[1];
        text = path ? 'Hồ sơ khảo sát thiếu thông tin biểu mẫu tại '+path+'.' : 'Hồ sơ khảo sát thiếu thông tin biểu mẫu.';
        action = 'Đối chiếu thông tin biểu mẫu trong hồ sơ khảo sát.';
      } else if (/survey quá cũ|snapshot.*(?:hết hạn|stale)/i.test(text)) {
        text = 'Hồ sơ khảo sát đã quá thời hạn sử dụng.';
        action = 'Cập nhật hồ sơ khảo sát rồi kiểm tra lại.';
      } else if (/runner identity|agent stale|(?:sandcat|agent).*(?:offline|không hoạt động)/i.test(text)) {
        text = 'Hệ thống chưa xác minh được máy hoặc công cụ sẽ thực thi.';
        action = 'Kiểm tra trạng thái kết nối của máy mục tiêu.';
      } else if (/^(?:Configure and verify runner environment|Resolve required parameter|Survey session is historical|Manual review source effects|Required privilege is unspecified|No application-attributed web telemetry)/i.test(text)) {
        const phrases = [
          [/runner environment|required parameter/i,'Thiếu tham số cho môi trường thực thi.','Mở chi tiết để xem tham số cần bổ sung.'],
          [/historical/i,'Phiên khảo sát chỉ cung cấp dữ kiện lịch sử.','Kiểm tra thông tin phiên thực thi trong phần chi tiết.'],
          [/source effects/i,'Cần rà lại tác động và cách dọn dẹp của bước.','Đối chiếu mô tả bước và nguồn hành vi.'],
          [/privilege/i,'Danh mục chưa ghi rõ quyền cần thiết.','Kiểm tra yêu cầu quyền của bước.'],
          [/web telemetry/i,'Hồ sơ thiếu dữ liệu giám sát gắn với ứng dụng web.','Kiểm tra nguồn dữ liệu nếu cần đánh giá SOC.']
        ];
        for (const [pattern, label, hint] of phrases) {
          if (pattern.test(text)) { text = label; action = hint; break; }
        }
      }
      const item = grouped.get(text) || {text, action, steps:new Set()};
      if (index) item.steps.add(Number(index));
      grouped.set(text, item);
    }
    return [...grouped.values()].map(item => ({...item, steps:[...item.steps].sort((a,b) => a-b)}));
  }

  const exported = { MAX_PROFILE_BYTES, validateProfile, readProfile, filterScenarios, executionMetadata, filterExecution,
    preview, phaseLabels, scenarioEvent, summarizeBlockers };
  if (typeof module !== 'undefined' && module.exports) module.exports = exported;
  else root.ScenarioCore = exported;
})(typeof globalThis !== 'undefined' ? globalThis : this);
