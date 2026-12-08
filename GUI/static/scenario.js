(function () {
  'use strict';
  const el = id => document.getElementById(id);
  const core = window.ScenarioCore;
  const families = { scenario: 'Bộ kịch bản tổng hợp', caldera: 'Thư viện CALDERA', dvwa: 'Kiểm thử ứng dụng web', nckh: 'Kịch bản nghiên cứu', generated: 'Kịch bản đã sinh' };
  let data = null, targetProfile = null, sample = null, currentPreview = null;
  let selectedItem = null, family = 'all', page = 1, detailTab = 'overview';
  const pageSize = 10;
  let scenarioJob = null, scenarioTimer = null, surveyRunId = null, scenarioRetryTimer = null;
  let scenarioActionBusy = false, currentScenario = null, baseItems = [], scenarioVersion = 0, profileVersion = 0;
  let previewSubmitting = false, resumeSubmitting = false;
  const lastScenarioStatus = new Map();
  const phaseLabels = core.phaseLabels;
  const statusLabels = {
    cancelled: 'Đã hủy sinh kịch bản',
    cancelling: 'Đang hủy sinh kịch bản',
    running: 'Đang lập kế hoạch',
    completed: 'Đã tạo kịch bản',
    needs_information: 'Cần bổ sung thông tin',
    waiting_quota: 'Tạm chờ giới hạn lượt AI',
    waiting_budget: 'Đang chờ ngân sách AI',
    budget_exceeded: 'Vượt ngân sách lượt sinh',
    waiting_service: 'Dịch vụ AI tạm quá tải',
    insufficient_coverage: 'Chưa tìm được hành vi bao phủ đủ yêu cầu',
    invalid_plan: 'Kế hoạch chưa vượt qua kiểm tra',
    invalid_request: 'Yêu cầu chưa hợp lệ',
    error: 'Lượt lập kế hoạch gặp lỗi',
    interrupted: 'Lượt chạy bị gián đoạn'
  };
  const historyStatusLabels = {
    cancelled: 'Đã hủy',
    cancelling: 'Đang hủy',
    running: 'Đang chạy',
    completed: 'Hoàn tất',
    needs_information: 'Cần bổ sung',
    waiting_quota: 'Chờ giới hạn AI',
    waiting_budget: 'Chờ ngân sách AI',
    budget_exceeded: 'Vượt ngân sách',
    waiting_service: 'Chờ dịch vụ AI',
    insufficient_coverage: 'Chưa đủ bao phủ',
    invalid_plan: 'Kế hoạch lỗi',
    invalid_request: 'Yêu cầu chưa hợp lệ',
    error: 'Có lỗi',
    interrupted: 'Bị gián đoạn'
  };
  function toast(msg, kind = 'info') { if (window.SOCToast) window.SOCToast(msg, kind); }
  function saveScenarioId(id) {
    try { if (typeof localStorage !== 'undefined' && id) localStorage.setItem('soc-last-scenario-id', id); } catch (_) {}
  }
  function loadSavedScenarioId() {
    try { return typeof localStorage !== 'undefined' ? localStorage.getItem('soc-last-scenario-id') : null; } catch (_) { return null; }
  }
  function clearSavedScenarioId(id) {
    try { if (typeof localStorage !== 'undefined' && (!id || localStorage.getItem('soc-last-scenario-id') === id)) localStorage.removeItem('soc-last-scenario-id'); } catch (_) {}
  }
  function unref(tid) { if (tid && typeof tid.unref === 'function') tid.unref(); return tid; }

  async function scenarioApi(path, body) {
    const options = {};
    if (body !== undefined) {
      const meta = await (await fetch('/api/meta')).json();
      options.method = 'POST';
      options.headers = {'Content-Type': 'application/json', 'X-Survey-Token': meta.token};
      options.body = JSON.stringify(body);
    }
    const response = await fetch(path, options);
    const value = await response.json();
    if (!response.ok) throw Error(value.error || 'Không đọc được Scenario Agent.');
    return value;
  }
  function tokenSummary(metrics) {
    return 'Thống kê AI: ' + metrics.requests + ' lượt gọi · Token thực tế: ' + (metrics.actual_total_tokens ?? 'chưa có') + ' · Chưa có usage: ' + metrics.unknown_usage_requests + ' · Phân bổ nội bộ: ' + metrics.charged_tokens + ' token (gồm ước lượng).';
  }
  async function showScenario(id, restoreInput = false, isFallback = false) {
    const version = ++scenarioVersion, selectionVersion = profileVersion;
    clearTimeout(scenarioTimer);clearTimeout(scenarioRetryTimer);
    try {
      const job = await scenarioApi('/api/scenarios/' + id);
      if (version !== scenarioVersion) return;
      if (restoreInput && scenarioJob !== id && data) {
        try {
          const [profile, request] = await Promise.all([
            scenarioApi('/api/scenarios/' + id + '/files/target_profile.json').catch(() => null),
            scenarioApi('/api/scenarios/' + id + '/files/request.json').catch(() => null),
          ]);
          if (version !== scenarioVersion || selectionVersion !== profileVersion) return;
          if (profile) setProfile(profile, 'Phiên ' + id.slice(0, 8), job.input_source === 'survey_v2' ? job.survey?.survey_run_id : null);
          if (request) {
            const text = String(request.text || '');
            el('scenario-request').value = text;
            el('request-count').textContent = text.length + ' / 4000';
            if (request.max_steps) el('request-max-steps').value = request.max_steps;
            if (Array.isArray(request.scope)) {
              for (const scope of ['endpoint', 'web']) el('request-' + scope).checked = request.scope.includes(scope);
            }
          }
        } catch (_) {
          message('scenario-notice', 'Đã mở trạng thái phiên; một phần dữ liệu đầu vào không còn lưu.');
        }
      }
      if (scenarioJob !== id) el('scenario-clarification').value = '';
      scenarioJob = id; currentScenario = job; saveScenarioId(id);
      if (window.ScenarioExecutionUI) window.ScenarioExecutionUI.select(job);
      const running = ['running','cancelling'].includes(job.status);
      renderScenarioActions();
      for (const name of ['scenario-request','request-max-steps','request-endpoint','request-web','profile-upload','existing-profile','remove-profile']) el(name).disabled = running;
      el('preview-sample').disabled = running || previewSubmitting;
      const labels = statusLabels;
      const result = job.result || {};
      const activePhase = job.phase || result.resume_phase || result.phase || '';
      const phaseText = phaseLabels[activePhase] || '';
      const events = (Array.isArray(job.events) ? job.events : []).map(core.scenarioEvent).filter(Boolean);
      const baseTitle = labels[job.status] || job.status;
      el('scenario-run-status').textContent = job.status === 'completed'
        ? baseTitle
        : baseTitle + (phaseText && phaseText !== baseTitle ? ' · ' + phaseText : '');
      el('scenario-key-message').textContent = ['needs_information','insufficient_coverage'].includes(job.status)
        ? 'Xem mục cần xử lý bên dưới để tiếp tục.'
        : (job.error || result.error) ? 'Lượt lập kế hoạch gặp lỗi. Xem mục cần xử lý.' : '';
      el('scenario-progress-line').hidden = false;
      if (running) {
        el('scenario-progress-fill').className = 'activity-indicator running';
        el('scenario-progress-fill').style.width = '';
        const parts = [];
        if (job.status === 'cancelling') parts.push('Đang hủy');
        else if (phaseText) parts.push(phaseText);
        else parts.push('Đang chạy');
        el('scenario-progress-number').textContent = parts.join(' · ');
      } else if (job.status === 'completed') {
        el('scenario-progress-fill').className = 'activity-indicator determinate';
        el('scenario-progress-fill').style.width = '100%';
        el('scenario-progress-number').textContent = 'Đã lập kế hoạch';
      } else {
        el('scenario-progress-fill').className = 'activity-indicator';
        el('scenario-progress-fill').style.width = '';
        el('scenario-progress-number').textContent = labels[job.status] || 'Đã dừng';
      }
      const visibleEvents = events.slice(-20);
      el('scenario-events-panel').hidden = !visibleEvents.length;
      el('scenario-event-count').textContent = visibleEvents.length + ' sự kiện';
      el('scenario-events').replaceChildren();
      for (const ev of visibleEvents) {
        const li = node('li');
        if (ev.time) li.append(node('time', ev.time));
        li.append(node('span', [ev.stage, ev.message].filter(Boolean).join(' · ')));
        el('scenario-events').append(li);
      }
      const prevStatus = lastScenarioStatus.get(id);
      if (prevStatus && ['running','cancelling'].includes(prevStatus) && !running) {
        toast('Sinh kịch bản: ' + (labels[job.status] || job.status), job.status === 'completed' ? 'good' : ['needs_information','insufficient_coverage','waiting_quota','waiting_budget','waiting_service'].includes(job.status) ? 'warn' : 'bad');
      }
      lastScenarioStatus.set(id, job.status);
      el('scenario-diagnostics').open = ['needs_information','insufficient_coverage','error','invalid_plan','waiting_service','waiting_quota'].includes(job.status);
      el('scenario-run-details').textContent = JSON.stringify({id:job.id, status:job.status,
        source: job.input_source || 'legacy_profile', planning_source: job.fixed_case ? {kind:'reviewed_template',case_id:job.fixed_case.case_id,llm_called:false} : {kind:job.planning_engine || 'historical_unknown'}, survey: job.survey, evidence: result.evidence_quality,
        readiness: result.readiness, execution_readiness: result.execution_readiness, detection_readiness: result.detection_readiness, error: job.error,
        result, provenance: 'Xem input_manifest, context_selection, compatibility_report và step_evidence để đối chiếu Survey'}, null, 2);
      const feedback = core.summarizeBlockers([job.error, result.error,
        ...(result.grounding_diagnostics?.status === 'invalid_grounding' ? ['Cần kiểm tra lại bằng chứng của các bước đề xuất.'] : []),
        ...(result.budget_reason === 'phase_input_limit'
          ? ['Ngữ cảnh vượt giới hạn đầu vào của bước này. Hãy giảm phạm vi hoặc điều chỉnh ngân sách trước khi tiếp tục.']
          : result.budget_reason ? ['Đã chạm giới hạn ngân sách AI.' + (job.status === 'waiting_budget' ? ' Hãy tiếp tục khi ngân sách được cấp lại.' : '')] : []),
        ...((job.token_metrics || result.token_metrics) ? [tokenSummary(job.token_metrics || result.token_metrics)] : []),
        ...(result.questions || []),
        ...(result.validation_errors || []), ...(result.uncovered_behaviors || []), ...(result.blockers || [])]);
      el('scenario-feedback').textContent = feedback.slice(0, 4)
        .map(({text, action}) => [text, action].filter(Boolean).join(' ')).join('\n');
      if (feedback.length > 4) el('scenario-feedback').textContent += '\nXem dữ liệu kỹ thuật để đối chiếu các mục còn lại.';
      el('scenario-diagnostics').hidden = !feedback.length;
      el('scenario-resume').hidden = !['needs_information','waiting_service','waiting_quota','error','invalid_plan','insufficient_coverage','waiting_budget','budget_exceeded'].includes(job.status) || !result.run_id;
      const needsAnswer=['needs_information','insufficient_coverage'].includes(job.status);
      el('scenario-clarification').hidden=!needsAnswer;el('scenario-clarification-label').hidden=!needsAnswer;
      const retryEpoch = Date.parse(result.retry_not_before || '');
      const countdownEl = el('scenario-retry-countdown');
      if (Number.isFinite(retryEpoch) && retryEpoch > Date.now()) {
        el('scenario-resume-button').disabled = true;
        countdownEl.hidden = false;
        const tickRetry = () => {
          if (scenarioJob !== id) return;
          const left = Math.max(0, Math.ceil((retryEpoch - Date.now()) / 1000));
          if (left > 0) {
            countdownEl.textContent = 'Đang chờ giới hạn AI: có thể tiếp tục sau ' + left + ' giây (từ ' + new Date(retryEpoch).toLocaleTimeString('vi-VN') + ').';
            scenarioRetryTimer = unref(setTimeout(tickRetry, 1000));
          } else {
            countdownEl.textContent = 'Đã hết thời gian chờ; có thể bấm Tiếp tục ngay.';
            el('scenario-resume-button').disabled = resumeSubmitting;
          }
        };
        tickRetry();
      } else {
        countdownEl.hidden = true;
        countdownEl.textContent = '';
        el('scenario-resume-button').disabled = resumeSubmitting;
      }
      el('scenario-files').replaceChildren();
      for (const file of job.files || []) {
        const link = node('a', file, 'text-button');
        link.href = '/api/scenarios/' + id + '/files/' + file;
        link.download = file;
        el('scenario-files').append(link, document.createTextNode(' · '));
      }
      if (job.status === 'completed' && job.yaml) {
        currentPreview = {yaml:job.yaml, filename:'scenario_plan_' + id + '.yml', steps:result.steps};
        el('yaml-filename').textContent = currentPreview.filename;
        el('yaml-preview').textContent = job.yaml;
        el('yaml-step-count').textContent = result.steps + ' bước · cần kiểm tra điều kiện trước thực thi';
        el('yaml-empty').hidden = true; el('yaml-result').hidden = false;
      } else { clearPreview(); }
      if (running) scenarioTimer = unref(setTimeout(() => showScenario(id), 2000));
      else refreshScenarioHistory();
    } catch (error) {
      if (version !== scenarioVersion) return;
      clearSavedScenarioId(id);
      if (!isFallback) {
        try {
          const jobs = await scenarioApi('/api/scenarios');
          const sorted = Array.isArray(jobs) ? jobs.slice().sort((a, b) => (b.created_at || '').localeCompare(a.created_at || '')) : [];
          const next = sorted.find(j => j.id && j.id !== id);
          if (next) {
            message('scenario-notice', 'Phiên trước không còn khả dụng; đã khôi phục phiên gần nhất.');
            await showScenario(next.id, true, true);
            return;
          }
        } catch (_) {}
      }
      message('scenario-notice', error.message);
      el('preview-sample').disabled = false;
    }
  }
  function renderScenarioActions() {
    const job = currentScenario;
    el('scenario-actions').hidden = !job;
    el('scenario-action-hint').hidden = !job;
    if (!job) return;
    const active = ['running','cancelling'].includes(job.status);
    const complete = job.status === 'completed' && !!job.yaml;
    el('scenario-add-library').disabled = scenarioActionBusy || !complete || !!job.saved_to_library;
    el('scenario-add-library').textContent = job.saved_to_library ? 'Đã thêm vào kho' : 'Thêm vào kho kịch bản';
    el('scenario-regenerate').disabled = scenarioActionBusy || active;
    el('scenario-delete').hidden = active;
    el('scenario-delete').disabled = scenarioActionBusy || active;
    el('scenario-cancel').hidden = !active;
    el('scenario-cancel').disabled = scenarioActionBusy || job.status === 'cancelling';
    el('scenario-execute').disabled = scenarioActionBusy || !complete;
    el('scenario-action-hint').textContent = active ? 'Hủy sẽ dừng lượt đang sinh.' : 'Tạo lại dùng cùng input và phần bổ sung đã lưu. Xóa chỉ ẩn lượt khỏi lịch sử; bản trong kho vẫn được giữ.';
  }
  async function scenarioAction(name) {
    if (!scenarioJob || scenarioActionBusy) return;
    const id = scenarioJob;
    if (name === 'execute') { if (window.ScenarioExecutionUI) await window.ScenarioExecutionUI.open(id, false); return; }
    scenarioActionBusy = true; renderScenarioActions();
    try {
      const result = await scenarioApi('/api/scenarios/' + id + '/' + name, {});
      if (name === 'library') {
        if (scenarioJob === id && currentScenario) currentScenario.saved_to_library = true;
        await reloadLibrary();
        message('scenario-notice', 'Đã thêm kịch bản vào kho.');
        toast('Đã thêm kịch bản vào kho.', 'good');
      } else if (name === 'regenerate') {
        message('scenario-notice', 'Đã mở lượt sinh mới với cùng input đã lưu.');
        toast('Đã mở lượt sinh kịch bản mới.', 'info');
        await showScenario(result.id);
      } else if (name === 'delete') {
        clearSavedScenarioId(id);
        if (scenarioJob === id) {
          ++scenarioVersion; clearTimeout(scenarioTimer); clearTimeout(scenarioRetryTimer);
          scenarioJob = null; currentScenario = null; clearPreview();
          el('scenario-run-status').textContent = 'Đã xóa khỏi lịch sử';
          el('scenario-progress-line').hidden = true;
          el('scenario-events-panel').hidden = true;
          el('scenario-diagnostics').hidden = true;
          el('scenario-retry-countdown').hidden = true;
          el('scenario-feedback').textContent = '';
          el('scenario-files').replaceChildren();
          el('scenario-run-details').textContent = '';
          el('scenario-resume').hidden = true;
        }
        await refreshScenarioHistory();
        message('scenario-notice', 'Đã ẩn lượt khỏi lịch sử. Bằng chứng và bản đã thêm vào kho được giữ lại.');
        toast('Đã ẩn lượt khỏi lịch sử.', 'info');
      } else if (name === 'cancel') {
        message('scenario-notice', 'Đã yêu cầu hủy. Đang chờ tiến trình sinh kịch bản dừng.');
        toast('Đã gửi yêu cầu dừng sinh kịch bản.', 'warn');
        await showScenario(id);
      }
    } catch (error) { message('scenario-notice', error.message); toast(error.message, 'bad'); }
    finally { scenarioActionBusy = false; renderScenarioActions(); }
  }
  async function reloadLibrary() {
    const saved = await scenarioApi('/api/scenario-library');
    if (!saved || !Array.isArray(saved.items)) throw Error('Không đọc được kho kịch bản đã lưu.');
    const byId = new Map();
    for (const item of baseItems) byId.set(item.id, item);
    for (const item of saved.items) byId.set(item.id, item);
    data.items = [...byId.values()];
    renderLibrarySummary(); renderLibrary();
  }
  let historyPage = 1;
  const historyPageSize = 10;
  async function refreshScenarioHistory() {
    try {
      const jobs = await scenarioApi('/api/scenarios');
      const list = Array.isArray(jobs) ? jobs : [];
      const sorted = list.slice().sort((a,b) => (b.created_at || '').localeCompare(a.created_at || ''));
      const statusText = historyStatusLabels;
      const pages = Math.max(1, Math.ceil(sorted.length / historyPageSize));
      historyPage = Math.min(Math.max(1, historyPage), pages);
      const start = (historyPage - 1) * historyPageSize;
      el('scenario-history').replaceChildren();
      for (const job of sorted.slice(start, start + historyPageSize)) {
        const label = (job.plan_name ? job.plan_name + ' · ' : '') + new Date(job.created_at).toLocaleString('vi-VN') + ' · ' + job.target_ip + ' · ' + (statusText[job.status] || job.status);
        const button = node('button', label, 'text-button history-entry');
        button.type = 'button'; button.onclick = () => showScenario(job.id, true);
        el('scenario-history').append(button, node('br'));
      }
      const controls = node('div', undefined, 'history-controls');
      const prev = node('button', '← Trước', 'text-button');
      prev.type = 'button'; prev.disabled = historyPage <= 1;
      prev.onclick = () => { historyPage--; refreshScenarioHistory(); };
      const next = node('button', 'Sau →', 'text-button');
      next.type = 'button'; next.disabled = historyPage >= pages;
      next.onclick = () => { historyPage++; refreshScenarioHistory(); };
      controls.append(prev, node('span', ' Trang ' + historyPage + '/' + pages + ' · ' + sorted.length + ' lượt '), next);
      el('scenario-history').append(controls);
      if (!scenarioJob && sorted.length) {
        const active = sorted.find(job => ['running','cancelling'].includes(job.status));
        const savedId = loadSavedScenarioId();
        const savedMatch = savedId ? sorted.find(j => j.id === savedId) : null;
        if (savedId && !savedMatch) {
          clearSavedScenarioId(savedId);
          if (!active) message('scenario-notice', 'Phiên lưu trước đó không còn trong lịch sử; đã mở phiên gần nhất.');
        }
        // Completed remembered IDs become stale after a new session starts. Keep active work first;
        // otherwise open newest history entry, so a prior DVWA request cannot reclaim the screen.
        const activeStatuses = ['running','cancelling','waiting_quota','waiting_budget','waiting_service'];
        const activeIsRecent = job => {
          const created = Date.parse(job?.created_at || '');
          return Number.isFinite(created) && Date.now() - created < 15 * 60 * 1000;
        };
        const recentActive = active && activeIsRecent(active) ? active : null;
        const savedActive = savedMatch && activeStatuses.includes(savedMatch.status) && activeIsRecent(savedMatch) ? savedMatch : null;
        if (savedMatch && !savedActive && !activeStatuses.includes(savedMatch.status)) clearSavedScenarioId(savedId);
        if (active && !recentActive) message('scenario-notice', 'Có phiên cũ chưa kết thúc; không tự mở lại. Chọn phiên trong lịch sử nếu cần đối soát.');
        // Do not pick sorted[0]: it reopens unrelated completed requests on every page load.
        // Restore only recent active work; history remains explicitly user-selectable.
        const chosen = recentActive || savedActive;
        if (chosen) showScenario(chosen.id, !targetProfile);
      }
    } catch (error) { message('scenario-notice', error.message); }
  }

  function node(tag, text, className) {
    const item = document.createElement(tag);
    if (text !== undefined) item.textContent = text;
    if (className) item.className = className;
    return item;
  }
  function message(id, text) {
    el(id).textContent = text;
    el(id).hidden = !text;
  }
  function navigate(view, updateHash = true) {
    if (!['survey', 'scenario', 'library', 'abilities', 'flow'].includes(view)) view = 'survey';
    for (const name of ['survey', 'scenario', 'library', 'abilities', 'flow']) {
      el(name + '-view').hidden = name !== view;
      const nav = el('nav-' + name);
      nav.classList.toggle('selected', name === view);
      if (name === view) nav.setAttribute('aria-current', 'page');
      else nav.removeAttribute('aria-current');
    }
    el('nav-history').classList.remove('selected');
    document.body.classList.toggle('flow-mode', view === 'flow');
    el('workspace-flow').setAttribute('aria-pressed', String(view === 'flow'));
    el('workspace-flow').setAttribute('title', view === 'flow' ? 'Trở về chế độ ứng dụng' : 'Xem luồng hệ thống');
    if (view !== 'flow') document.body.classList.remove('flow-expanded');
    if (window.FlowUI) window.FlowUI.onViewChange(view);
    const title = { survey: 'Khảo sát mục tiêu', scenario: 'Sinh kế hoạch kịch bản', library: 'Kho kịch bản', abilities: 'Kho ability', flow: 'Luồng hệ thống' }[view];
    el('view-title').textContent = title;
    document.title = title + ' · SOC Lab';
    if (updateHash && location.hash !== '#' + view) location.hash = view;
    window.scrollTo({ top: 0, behavior: 'auto' });
  }
  function clearPreview() {
    currentPreview = null;
    el('yaml-result').hidden = true;
    el('yaml-empty').hidden = false;
  }
  function setProfile(value, source, runId = null) {
    const checked = core.validateProfile(value, data.profileSchema);
    ++profileVersion; surveyRunId = runId;
    targetProfile = checked;
    clearPreview();
    el('scenario-profile-state').textContent = 'Đã chọn hồ sơ';
    el('scenario-profile-state').className = 'badge good';
    el('selected-profile').hidden = false;
    el('scenario-profile-name').textContent = checked.os.hostname || checked.id;
    el('scenario-profile-source').textContent = source + (runId ? ' · xác minh bộ dữ liệu v2 khi sinh kế hoạch' : ' · Chỉ hồ sơ, chưa có bằng chứng đi kèm');
    el('scenario-profile-json').textContent = JSON.stringify(checked, null, 2);
    el('scenario-profile-summary').replaceChildren();
    for (const [label, value] of [['Địa chỉ', checked.address], ['Hệ điều hành', checked.os.name],
      ['Dịch vụ', String(checked.services.length)], ['Quyền admin', checked.capabilities.admin_ready === true ? 'Có' : checked.capabilities.admin_ready === false ? 'Không' : null]]) {
      const item = node('div', undefined, 'meta-item');
      item.append(node('small', label), node('strong', value === null || value === undefined ? 'Chưa xác minh' : value));
      el('scenario-profile-summary').append(item);
    }
    message('scenario-notice', '');
  }
  async function useProfile(value, source, runId = null) {
    await ready;
    if (!data) throw Error('Chưa đọc được dữ liệu giao diện. Tải lại trang để thử lại.');
    el('existing-profile').value = '';
    el('profile-upload').value = '';
    setProfile(value, source, runId);
  }
  async function upload(file) {
    try {
      await ready;
      if (!data) throw Error('Chưa tải được cấu trúc Target Profile. Tải lại trang để thử lại.');
      const profile = await core.readProfile(file, data.profileSchema);
      el('existing-profile').value = '';
      setProfile(profile, 'File tải lên: ' + file.name);
    } catch (error) {
      message('scenario-notice', error.message + (targetProfile ? ' Hồ sơ đã chọn trước đó được giữ lại.' : ''));
    } finally {
      el('profile-upload').value = '';
    }
  }
  function chooseSample(item) {
    sample = item;
    clearPreview();
    el('sample-selection-name').textContent = item ? item.name : 'Mẫu chuẩn trong final_template';
    el('sample-selection-source').textContent = item ? item.file : 'scenario_adversary_template.yaml';
    el('reset-sample').hidden = !item;
  }
  function download(text, filename) {
    const url = URL.createObjectURL(new Blob([text], { type: 'application/yaml;charset=utf-8' }));
    const anchor = node('a'); anchor.href = url; anchor.download = filename;
    document.body.append(anchor); anchor.click(); anchor.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  function selectTab(name) {
    detailTab = name;
    for (const tab of ['overview', 'yaml']) {
      const selected = name === tab;
      el('detail-' + tab + '-tab').setAttribute('aria-selected', String(selected));
      el('detail-' + tab + '-tab').tabIndex = selected ? 0 : -1;
    }
    el('detail-overview').hidden = name !== 'overview';
    el('detail-yaml-panel').hidden = name !== 'yaml';
  }
  function renderDetail(item) {
    selectedItem = item;
    el('library-detail-empty').hidden = !!item;
    el('library-detail').hidden = !item;
    if (!item) return;
    el('detail-family').textContent = families[item.family];
    el('detail-steps').textContent = item.abilities.length + ' bước';
    el('detail-name').textContent = item.name;
    el('detail-description').textContent = item.description;
    el('detail-id').textContent = item.id;
    el('detail-file').textContent = item.file;
    el('detail-scope').textContent = item.scope.map(s => s === 'web' ? 'Web / DVWA' : 'Endpoint').join(' + ');
    el('detail-abilities').replaceChildren(...item.abilities.map(id => {
      const matches = catalogAbilities.filter(a => a.ability_id === id || a.record_id === id);
      const text = matches.length ? [...new Set(matches.map(a => a.name))].join(' / ') + ' · ' + [...new Set(matches.flatMap(a => (a.executors || []).map(e => e.platform + ' / ' + e.name)))].join(', ') : 'Chưa tìm thấy metadata trong Catalog';
      const li = node('li'); li.append(node('strong', text), node('small', id)); return li;
    }));
    el('detail-yaml').textContent = item.yaml;
    el('reuse-library-plan').hidden = !/^[a-f0-9]{32}$/.test(item.job_id || '');
    selectTab(detailTab);
  }
  let catalogAbilities = [];
  const libraryTabs = {all:'Tất cả',generated:'Kịch bản đã sinh'};
  function renderCalderaInventory() {
    const snapshot = data?.caldera_inventory;
    const list = el('caldera-inventory-list');
    list.replaceChildren();
    if (!Array.isArray(snapshot?.items)) {
      el('caldera-inventory-status').textContent = 'Chờ bản danh mục CALDERA từ máy chủ.';
      return;
    }
    const guiIds = new Set(data.items.map(item => item.id));
    const matches = snapshot.items.filter(item => guiIds.has(item.id)).length;
    const stamp = new Date(snapshot.captured_at);
    el('caldera-inventory-title').textContent = `Danh mục CALDERA · ${snapshot.items.length} hồ sơ chỉ đọc`;
    el('caldera-inventory-status').textContent = `${matches} ID cũng có trong kho GUI · Nguồn: tệp hồ sơ CALDERA`
      + (Number.isFinite(stamp.getTime()) ? ' · Cập nhật ' + stamp.toLocaleString('vi-VN') : '');
    const query = el('caldera-inventory-search').value.trim().toLowerCase();
    const unmatched = el('caldera-inventory-unmatched').checked;
    const rows = snapshot.items.filter(item => (!unmatched || !guiIds.has(item.id))
      && [item.name, item.id, ...item.sources].join(' ').toLowerCase().includes(query));
    el('caldera-inventory-results').textContent = rows.length + ' hồ sơ';
    for (const row of rows) {
      const item = node('li');
      item.append(node('strong', row.name), node('code', row.id),
        node('small', row.sources.join(', ') + ' · ' + (guiIds.has(row.id) ? 'Có cùng ID trong GUI' : 'Chỉ có trong danh mục CALDERA')));
      list.append(item);
    }
  }
  function renderLibrary() {
    if (!data) return;
    const matches = core.filterExecution(core.filterScenarios(data.items, el('library-search').value, 'all', el('library-scope').value), catalogAbilities, el('library-platform').value, el('library-executor').value);
    const generated = matches.filter(item => item.family === 'generated');
    const filtered = family === 'generated' ? generated : matches;
    const pages = Math.max(1, Math.ceil(filtered.length / pageSize));
    page = Math.min(page, pages);
    el('library-count').textContent = filtered.length + ' kịch bản';
    el('library-empty').hidden = filtered.length > 0;
    el('library-prev').disabled = page <= 1;
    el('library-next').disabled = page >= pages;
    el('library-page').textContent = filtered.length ? `Trang ${page} / ${pages}` : '0 kết quả';
    el('library-list').replaceChildren();
    if (selectedItem && !filtered.some(item => item.id === selectedItem.id)) renderDetail(null);
    for (const item of filtered.slice((page - 1) * pageSize, page * pageSize)) {
      const button = node('button', undefined, 'scenario-row');
      button.type = 'button';
      button.classList.toggle('chosen', !!selectedItem && item.id === selectedItem.id);
      button.setAttribute('aria-pressed', String(!!selectedItem && item.id === selectedItem.id));
      const top = node('div', undefined, 'scenario-row-top');
      top.append(node('span', families[item.family], 'badge ' + (item.family === 'dvwa' ? 'good' : 'purple')),
        node('span', item.abilities.length + ' bước', 'muted-note'));
      button.append(top, node('strong', item.name), node('span', item.description, 'scenario-row-description'),
        node('small', item.scope.map(x => x === 'web' ? 'Web' : 'Endpoint').join(' + ') + '  ·  Xem chi tiết →'));
      button.onclick = () => { renderDetail(item); renderLibrary(); if (window.matchMedia('(max-width:680px)').matches) el('library-detail').scrollIntoView({ behavior: 'smooth', block: 'start' }); };
      el('library-list').append(button);
    }
    for (const button of el('library-filters').children) {
      const key = button.dataset.family;
      const selected = key === family;
      button.textContent = libraryTabs[key] + ' · ' + (key === 'generated' ? generated.length : matches.length);
      button.classList.toggle('active', selected);
      button.setAttribute('aria-pressed', String(selected));
    }
  }
  function renderLibrarySummary() {
    renderCalderaInventory();
    el('library-stats').replaceChildren();
    el('library-filters').replaceChildren();
    el('dataset-groups').replaceChildren();
    const withEndpoint = data.items.filter(item => item.scope.includes('endpoint')).length;
    const withWeb = data.items.filter(item => item.scope.includes('web')).length;
    const both = data.items.filter(item => item.scope.includes('endpoint') && item.scope.includes('web')).length;
    for (const [label,count,note] of [
      ['Tổng kịch bản',data.items.length,'Toàn bộ kho'],
      ['Chỉ Endpoint',withEndpoint-both],
      ['Chỉ Web',withWeb-both],
      ['Endpoint + Web',both]
    ]) {
      const stat = node('div', undefined, 'stat-card');
      stat.append(node('span',label),node('strong',String(count)));
      if (note) stat.append(node('small',note));
      el('library-stats').append(stat);
    }
    if (!Object.hasOwn(libraryTabs,family)) family = 'all';
    for (const [key, label] of Object.entries(libraryTabs)) {
      const button = node('button', label);
      button.type = 'button'; button.dataset.family = key;
      button.onclick = () => { family = key; page = 1; renderLibrary(); };
      el('library-filters').append(button);
    }
    for (const [key, label] of Object.entries(families)) {
      const count = data.items.filter(item => item.family === key).length;
      const choice = node('label', undefined, 'dataset-choice');
      const checkbox = node('input'); checkbox.type = 'checkbox'; checkbox.checked = true; checkbox.value = key;
      const text = node('span'); text.append(node('strong', label), node('small', count + ' kịch bản'));
      checkbox.onchange = clearPreview; choice.append(checkbox, text); el('dataset-groups').append(choice);
    }
  }
  async function initData() {
    try { const res = await fetch('/api/abilities'); if (!res.ok) throw Error('Catalog unavailable'); catalogAbilities = (await res.json()).items || [];
      for (const [id, key] of [['library-platform','platform'],['library-executor','name']]) {
        const select = el(id), known = new Set([...select.options].map(o => o.value));
        for (const value of [...new Set(catalogAbilities.flatMap(a => (a.executors || []).map(e => e[key])))].filter(Boolean).sort()) if (!known.has(value)) { const option = node('option',value); option.value = value; select.append(option); }
      }
    } catch (_) { /* Catalog filters remain default */ }
    data.profiles = [];
    try {
      const jobs = await (await fetch('/api/jobs')).json();
      for (const job of jobs.filter(j => ['completed','completed_with_unknowns','partial'].includes(j.status)).slice(0,20)) {
        const full = await (await fetch('/api/jobs/' + job.id)).json();
        if (full.profile) data.profiles.push({name:full.profile.address + ' · ' + job.created_at,
          profile:full.profile, runId:job.id, file:'Survey ' + job.id});
      }
    } catch (_) { /* Upload and Survey transfer remain available. */ }
    el('existing-profile').replaceChildren(node('option', 'Chọn hồ sơ sẵn có…'));
    el('existing-profile').firstChild.value = '';
    data.profiles.forEach((entry, i) => {
      const option = node('option', entry.name); option.value = String(i); el('existing-profile').append(option);
    });
    renderLibrarySummary();
    el('preview-sample').disabled = false;
    el('dataset-groups').hidden = true;
    el('sample-selection').hidden = true;
    refreshScenarioHistory();
    renderLibrary();
  }

  el('preview-sample').disabled = true;
  const ready = (async () => {
    try {
      const response = await fetch('/scenario-data.json');
      if (!response.ok) throw Error('HTTP ' + response.status);
      data = JSON.parse(JSON.stringify(await response.json()));
      if (data.mode !== 'ui_preview' || !Array.isArray(data.items) || !data.template || !data.profileSchema) throw Error('Dữ liệu mẫu không đúng cấu trúc.');
      baseItems = data.items.slice();
      await initData();
      try { await reloadLibrary(); } catch (error) { message('library-notice', 'Kho kịch bản đã lưu chưa tải được. ' + error.message); }
    } catch (error) {
      data = null;
      const text = 'Chưa đọc được dữ liệu giao diện. Tải lại trang để thử lại. ' + error.message;
      message('scenario-notice', text); message('library-notice', text);
      el('existing-profile').replaceChildren(node('option', 'Chưa đọc được hồ sơ'));
    }
  })();
  window.ScenarioUI = { useProfile, navigate, getFlowContext: () => ({
    profile: targetProfile, request: el('scenario-request').value,
    sample: sample || (data ? data.template : null), datasetCount: data ? data.items.length : null,
    scope: ['endpoint', 'web'].filter(name => el('request-' + name).checked),
    maxSteps: Number(el('request-max-steps').value) || 4
  }) };

  for (const view of ['survey', 'scenario', 'library', 'abilities', 'flow']) el('nav-' + view).onclick = () => navigate(view);
  el('workspace-flow').onclick = () => navigate(el('flow-view').hidden ? 'flow' : 'survey');
  el('nav-history').onclick = () => { navigate('survey'); el('nav-survey').classList.remove('selected'); el('nav-history').classList.add('selected'); el('history-section').scrollIntoView({ behavior: 'smooth' }); };
  el('browse-dataset').onclick = () => navigate('library');
  el('back-to-scenario').onclick = () => navigate('scenario');
  window.addEventListener('hashchange', () => navigate(location.hash.slice(1), false));
  navigate(location.hash.slice(1), false);
  el('profile-upload').onchange = event => { if (event.target.files[0]) upload(event.target.files[0]); };
  for (const event of ['dragover', 'dragenter']) el('profile-drop').addEventListener(event, e => { e.preventDefault(); el('profile-drop').classList.add('drag-over'); });
  for (const event of ['dragleave', 'drop']) el('profile-drop').addEventListener(event, e => { e.preventDefault(); el('profile-drop').classList.remove('drag-over'); });
  el('profile-drop').addEventListener('drop', e => { if (e.dataTransfer.files[0]) upload(e.dataTransfer.files[0]); });
  el('existing-profile').onchange = event => {
    if (event.target.value === '' || !data) return;
    try { const entry = data.profiles[Number(event.target.value)]; setProfile(entry.profile, entry.file + ' · kèm bằng chứng khảo sát', entry.runId); }
    catch (error) { message('scenario-notice', error.message); }
  };
  el('remove-profile').onclick = () => {
    targetProfile = null; surveyRunId = null; clearPreview(); el('existing-profile').value = ''; el('profile-upload').value = '';
    el('selected-profile').hidden = true; el('scenario-profile-state').textContent = 'Chưa chọn'; el('scenario-profile-state').className = 'badge';
  };
  el('scenario-request').oninput = () => { el('request-count').textContent = el('scenario-request').value.length + ' / 4000'; clearPreview(); };
  for (const id of ['request-endpoint', 'request-web', 'request-max-steps']) el(id).addEventListener('input', clearPreview);
  el('reset-sample').onclick = () => chooseSample(null);
  el('preview-sample').onclick = async () => {
    if (previewSubmitting) return;
    message('scenario-notice', '');
    if (!targetProfile) { message('scenario-notice', 'Thêm Target Profile trước khi xem luồng mẫu.'); el('profile-upload').focus(); return; }
    if (!el('scenario-request').value.trim()) { message('scenario-notice', 'Nhập yêu cầu kiểm thử để hoàn thiện bản thiết kế.'); el('scenario-request').focus(); return; }
    if (!el('request-endpoint').checked && !el('request-web').checked) { message('scenario-notice', 'Chọn ít nhất một phạm vi kiểm thử.'); el('request-endpoint').focus(); return; }
    if (!el('request-max-steps').reportValidity() || !Number.isInteger(Number(el('request-max-steps').value))) return;
    const btn = el('preview-sample'), prevText = btn.textContent;
    previewSubmitting = true; btn.disabled = true; btn.textContent = 'Đang khởi tạo…';
    el('scenario-run-status').textContent = 'Đang tạo phiên sinh kịch bản…';
    el('scenario-progress-line').hidden = false;
    el('scenario-progress-fill').className = 'activity-indicator running';
    el('scenario-progress-fill').style.width = '';
    el('scenario-progress-number').textContent = 'Đang gửi…';
    clearPreview();
    try {
      const text = el('scenario-request').value.trim();
      const job = await scenarioApi('/api/scenarios', {...(surveyRunId ? {survey_run_id:surveyRunId,input_kind:'survey_v2'} : {profile:targetProfile,input_kind:'profile_only'}), text,
        planning_mode:'auto',
        scope:['endpoint','web'].filter(name => el('request-' + name).checked),
        max_steps:Number(el('request-max-steps').value)});
      toast('Đã bắt đầu sinh kịch bản.', 'info');
      lastScenarioStatus.set(job.id, 'running');
      showScenario(job.id);
    } catch (error) { message('scenario-notice', error.message); toast(error.message, 'bad'); el('scenario-progress-fill').className = 'activity-indicator'; el('scenario-progress-number').textContent = 'Chưa chạy'; }
    finally { previewSubmitting = false; btn.textContent = prevText || 'Sinh kế hoạch kịch bản'; if (!currentScenario || !['running','cancelling'].includes(currentScenario.status)) btn.disabled = false; }
  };
  for (const [id, action] of [['scenario-add-library','library'],['scenario-regenerate','regenerate'],['scenario-cancel','cancel'],['scenario-delete','delete'],['scenario-execute','execute']]) {
    el(id).onclick = () => scenarioAction(action);
  }
  el('scenario-resume-button').onclick = async () => {
    if (!scenarioJob || resumeSubmitting) return;
    const btn = el('scenario-resume-button'), prevText = btn.textContent;
    resumeSubmitting = true; btn.disabled = true; btn.textContent = 'Đang gửi tiếp tục…';
    try {
      await scenarioApi('/api/scenarios/' + scenarioJob + '/resume', {clarification:el('scenario-clarification').value});
      el('scenario-resume').hidden = true;
      el('scenario-retry-countdown').hidden = true;
      toast('Đã tiếp tục phiên sinh kịch bản.', 'info');
      lastScenarioStatus.set(scenarioJob, 'running');
      showScenario(scenarioJob);
    } catch (error) { message('scenario-notice', error.message); toast(error.message, 'bad'); btn.disabled = false; }
    finally { resumeSubmitting = false; btn.textContent = prevText || 'Tiếp tục'; }
  };
  window.addEventListener('pagehide', () => { clearTimeout(scenarioTimer); scenarioTimer = null; clearTimeout(scenarioRetryTimer); scenarioRetryTimer = null; });
  el('copy-yaml').onclick = async () => {
    if (!currentPreview) return;
    try { await navigator.clipboard.writeText(currentPreview.yaml); message('scenario-notice', 'Đã sao chép kế hoạch YAML.'); }
    catch (_) { message('scenario-notice', 'Không truy cập được clipboard. Bạn có thể tải YAML mẫu.'); }
  };
  el('download-yaml').onclick = () => { if (currentPreview) download(currentPreview.yaml, currentPreview.filename); };
  for (const id of ['library-platform','library-executor']) el(id).onchange = () => { page = 1; renderLibrary(); };
  el('library-search').oninput = el('library-scope').onchange = () => { page = 1; renderLibrary(); };
  el('caldera-inventory-search').oninput = el('caldera-inventory-unmatched').onchange = renderCalderaInventory;
  el('library-prev').onclick = () => { page--; renderLibrary(); };
  el('library-next').onclick = () => { page++; renderLibrary(); };
  el('reset-library-filters').onclick = () => { family = 'all'; page = 1; el('library-search').value = ''; el('library-scope').value = 'all'; el('library-platform').value = 'all'; el('library-executor').value = 'all'; renderLibrary(); };
  for (const tab of ['overview', 'yaml']) {
    const button = el('detail-' + tab + '-tab'); button.onclick = () => selectTab(tab);
    button.onkeydown = event => {
      if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return;
      event.preventDefault(); const next = event.key === 'Home' ? 'overview' : event.key === 'End' ? 'yaml' : tab === 'overview' ? 'yaml' : 'overview';
      selectTab(next); el('detail-' + next + '-tab').focus();
    };
  }
  el('use-library-sample').onclick = () => {
    if (selectedItem) {
      if (selectedItem.family === 'generated') {
        if (selectedItem.profile) setProfile(selectedItem.profile, 'Kho kịch bản đã sinh', selectedItem.survey_run_id);
        el('scenario-request').value = selectedItem.request.text;
        el('request-max-steps').value = selectedItem.request.max_steps;
        for (const scope of ['endpoint','web']) el('request-' + scope).checked = selectedItem.scope.includes(scope);
        message('scenario-notice', 'Đã đưa yêu cầu gốc vào biểu mẫu. Dùng Tạo lại từ lịch sử để giữ đầy đủ phần bổ sung và input đã ghim.');
        clearPreview(); navigate('scenario'); return;
      }
      el('scenario-request').value = 'Lập kế hoạch dựa trên adversary ' + selectedItem.id + ' (' + selectedItem.name + '). ';
      message('scenario-notice', 'Đã đưa tham chiếu vào yêu cầu. Scenario Agent sẽ kiểm tra ID trong catalog hiện hành.');
      clearPreview(); navigate('scenario');
    }
  };
  el('reuse-library-plan').onclick = async () => {
    const item = selectedItem;
    const id = item?.job_id;
    if (!/^[a-f0-9]{32}$/.test(id || '')) return;
    navigate('scenario');
    try {
      await scenarioApi('/api/scenarios/' + id);
      message('scenario-notice', 'Đã mở kế hoạch đã lưu; kiểm tra điều kiện trước khi thực thi.');
      await showScenario(id, true);
    } catch (_) {
      clearTimeout(scenarioTimer); clearTimeout(scenarioRetryTimer);
      scenarioJob = id;
      currentScenario = { id, status: 'completed', yaml: item.yaml, saved_to_library: true, files: [], result: { steps: item.abilities.length } };
      if (item.profile && data?.profileSchema) setProfile(item.profile, 'Kho kịch bản đã lưu', item.survey_run_id);
      if (item.request) {
        const text = String(item.request.text || '');
        el('scenario-request').value = text;
        el('request-count').textContent = text.length + ' / 4000';
        if (item.request.max_steps) el('request-max-steps').value = item.request.max_steps;
        if (Array.isArray(item.scope)) for (const scope of ['endpoint', 'web']) el('request-' + scope).checked = item.scope.includes(scope);
      }
      renderScenarioActions();
      el('scenario-run-status').textContent = 'Đã mở kịch bản từ kho';
      el('scenario-key-message').textContent = 'Lượt sinh gốc đã ẩn khỏi lịch sử; bản lưu trong kho sẵn sàng kiểm tra thực thi.';
      el('scenario-progress-line').hidden = true;
      el('scenario-events-panel').hidden = true;
      el('scenario-resume').hidden = true;
      currentPreview = { yaml: item.yaml, filename: 'scenario_plan_' + id + '.yml', steps: item.abilities.length };
      el('yaml-filename').textContent = currentPreview.filename;
      el('yaml-preview').textContent = item.yaml;
      el('yaml-step-count').textContent = item.abilities.length + ' bước · cần kiểm tra điều kiện trước thực thi';
      el('yaml-empty').hidden = true; el('yaml-result').hidden = false;
      if (window.ScenarioExecutionUI) window.ScenarioExecutionUI.select(currentScenario);
      message('scenario-notice', 'Đã mở kịch bản từ kho; bấm Kiểm tra thực thi để chuẩn bị chạy.');
    }
  };
  el('download-library-yaml').onclick = () => { if (selectedItem) { const value = core.preview(selectedItem); download(value.yaml, value.filename); } };
})();
