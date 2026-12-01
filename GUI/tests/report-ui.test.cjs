// Run: node tests/report-ui.test.cjs "path/to/chrome-or-edge"
const assert = require('node:assert/strict');
const { createServer } = require('node:http');
const { readFileSync, mkdtempSync, rmSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { spawn } = require('node:child_process');

const browser = process.argv[2];
assert(browser, 'Pass a path to a Chromium executable');
const fixture = `(() => {
  const id = 'a'.repeat(32), legacyId = 'b'.repeat(32);
  const report = {execution_id:id, scenario_name:'Kịch bản mẫu', target:{ip:'192.0.2.1'},
    collection:{status:'complete'}, behavior_tracking:{rows:[{role:'test', index:1, name:'Hành vi mẫu',
      command_success:true, detection_status:'detected', detection_reason:'fixture_rule_matched', link_id:'fixture-source'},
      {role:'test',index:2,name:'Bước thất bại',command_success:false,command_status:'failed',detection_status:'not_evaluable'},
      {role:'test',index:3,name:'Bước chưa chạy',command_success:false,command_status:'not_run',detection_status:'not_evaluable'}],
      evaluation:{summary:'Tóm tắt mẫu',eligible:4,evaluated:3,excluded_failed:5,excluded_unrun:6,
        distribution:{detected:2,no_detection_observed:1,not_evaluable:1},
        improvements:[{title:'Đối chiếu mẫu',impact:'Tác động mẫu',action:'Hành động mẫu',verify:'Kiểm chứng mẫu'}]}}};
  const legacy = {execution_id:legacyId};
  const originalFetch = window.fetch;
  let stream, refreshRequests=0;
  window.EventSource = class {
    constructor(path) { this.path=path; stream=this; }
    addEventListener(name, receive) { this.receive=receive; }
    close() { this.closed=true; }
  };
  window.fetch = async (url, options) => {
    if (url==='/api/executions/'+id+'/telemetry/refresh' && options?.method==='POST' && options.headers['X-Survey-Token']==='fixture-token') {
      refreshRequests++; return new Response('{}');
    }
    const routes = {'/api/executions':{items:[{id,scenario_name:report.scenario_name},{id:legacyId}]},
      '/api/meta':{token:'fixture-token'}, '/api/telemetry/diagnostic':{}, ['/api/executions/'+id+'/telemetry']:report,
      ['/api/executions/'+legacyId+'/telemetry']:legacy};
    if (!Object.hasOwn(routes,url)) throw Error('Unexpected request: '+url);
    if (options?.method) throw Error('Unexpected non-passive request');
    return new Response(JSON.stringify(routes[url]));
  };
  window.addEventListener('load', () => setTimeout(async () => {
    const $=id=>document.getElementById(id), check=(ok,msg)=>{if(!ok)throw Error(msg);};
    const text=id=>$(id).textContent;
    try {
      check(text('scenario-name')===report.scenario_name, 'Scenario title');
      check($('execution').options[0].textContent.includes(report.scenario_name), 'Dropdown title');
      check($('json').getAttribute('href')==='/api/executions/'+id+'/telemetry/report.json', 'JSON attachment');
      check($('markdown').getAttribute('href')==='/api/executions/'+id+'/telemetry/report.md', 'Markdown attachment');
      check(text('verdict').includes('5 thao tác thực thi thất bại và 6 thao tác chưa chạy'), 'Exclusions');
      check([...$('evaluation-distribution').querySelectorAll('tbody td')].map(td=>td.firstChild.textContent).join(',')==='2,1,1','Exact distribution values');
      check($('evaluation-distribution').querySelector('.detection-bar').style.width==='50%', 'Common chart scale');
      check([...$('behavior-tracking').querySelectorAll('thead th')].map(th=>th.textContent).join('|')==='Mục tiêu/hành vi|Thực thi được xác minh|Kết quả SOC|Thiếu gì / việc tiếp theo','Required columns');
      check(text('behavior-tracking').includes('Loại trừ: thực thi thất bại') && text('behavior-tracking').includes('Loại trừ: chưa chạy'), 'Excluded row outcomes');
      check(text('evaluation-improvements').includes('Kiểm chứng mẫu'), 'Improvement verification');
      const details=$('behavior-tracking').querySelector('details');
      check(!details.open && details.textContent.includes('fixture-source'), 'Source details collapsed');
      const mark=$('evaluation-distribution').querySelector('.detection-bar');
      check(mark.getBoundingClientRect().width>0 && mark.getBoundingClientRect().width<mark.parentElement.getBoundingClientRect().width, 'Rendered bar geometry');
      details.open=true;
      check(stream.path==='/api/executions/'+id+'/telemetry/stream' && refreshRequests===0, 'Passive SSE route');
      await $('refresh').onclick();
      check(refreshRequests===1 && text('message').includes('Đã gửi yêu cầu'), 'Explicit telemetry-only refresh');
      stream.receive({data:JSON.stringify({...report, collection:{status:'collecting'}})});
      check(text('status-strip').includes('Đang thu thập') && $('refresh').disabled, 'Actual SSE collection progress');
      check($('behavior-tracking').querySelector('details').open,'SSE preserves open source drawer');
      const previous=stream;
      $('execution').value=legacyId; $('execution').onchange();
      await new Promise(resolve=>setTimeout(resolve, 30));
      check(previous.closed, 'Closes previous stream');
      check(text('scenario-name')==='Kịch bản chưa có tên', 'Legacy title');
      check(text('verdict').includes('chưa có kết quả') && !text('evaluation-distribution'), 'Legacy is unknown, not zero');
      document.body.dataset.test='pass';
    } catch (e) { document.body.dataset.test=e.message; }
    finally { window.fetch=originalFetch; }
  }, 30));
})();`;

const profile = mkdtempSync(join(process.env.CLAUDE_JOB_DIR ? join(process.env.CLAUDE_JOB_DIR, 'tmp') : tmpdir(), 'soc-report-ui-'));
const staticDir = join(__dirname, '..', 'static');
const assets = new Set(['report.html','report.js','report-insights.js','report.css','shell.js','shell.css','refinement.css']);
const server = createServer((req, res) => {
  const name = new URL(req.url, 'http://localhost').pathname.slice(1);
  const type = name.endsWith('.js') ? 'application/javascript' : name.endsWith('.css') ? 'text/css' : 'text/html';
  res.setHeader('Content-Type', `${type}; charset=utf-8`);
  res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'");
  if (name === 'fixture.js') return res.end(fixture);
  if (!assets.has(name)) { res.statusCode=404; return res.end(); }
  const body = readFileSync(join(staticDir, name), 'utf8');
  res.end(name === 'report.html' ? body.replace('<script defer src="/report.js">', '<script src="/fixture.js"></script><script defer src="/report.js">') : body);
});
server.listen(0, '127.0.0.1', () => {
  const child=spawn(browser, ['--headless','--disable-gpu','--disable-background-networking','--no-first-run',`--user-data-dir=${profile}`,
    '--dump-dom','--virtual-time-budget=3000',`http://127.0.0.1:${server.address().port}/report.html`]);
  let dom='';
  const timer=setTimeout(()=>child.kill(),20000);
  child.stdout.on('data', bytes=>{dom+=bytes;});
  child.stderr.resume();
  child.on('close', code=>{
    clearTimeout(timer); server.close();
    try { rmSync(profile,{recursive:true,force:true,maxRetries:3,retryDelay:100}); } catch {}
    assert.equal(code, 0);
    const result=dom.match(/<body[^>]*\bdata-test="([^"]*)"/)?.[1];
    assert.equal(result,'pass','Report UI checks');
    console.log('Report UI fixture checks passed');
  });
});
