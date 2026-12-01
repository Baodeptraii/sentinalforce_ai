/* Preferences and deep links only. Never starts a Survey or execution. */
(() => {
  const report=document.body.classList.contains('report-page');
  if(report){
    const button=document.getElementById('theme-toggle');
    const apply=value=>{document.documentElement.dataset.theme=value;button.textContent=value==='dark'?'☀ Giao diện sáng':'☾ Giao diện tối';button.setAttribute('aria-pressed',String(value==='dark'));};
    let theme='light';try{theme=localStorage.getItem('soc-theme')==='dark'?'dark':'light';}catch(_){}apply(theme);
    button.onclick=()=>{const next=document.documentElement.dataset.theme==='dark'?'light':'dark';apply(next);try{localStorage.setItem('soc-theme',next);}catch(_){}};
  }else{
    const openLinkedView=()=>{const key=location.hash.slice(1);if(['history','config'].includes(key)){
      // Avoid a second hashchange resetting the history scroll position.
      if(key==='history')history.replaceState(null,'','#survey');
      document.getElementById('nav-'+key)?.click();
    }};
    openLinkedView();window.addEventListener('hashchange',openLinkedView);
  }
})();
