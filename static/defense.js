/* Presentation helpers: no changes to architecture rules or project data. */
(() => {
 const stages=['projects','input','editor','proposal','checks','card'];
 const instructions=[['Откройте проект','Выберите готовый пример или создайте проект. Для экспериментов с сохранённым проектом используйте копию.'],['Уточните требования','Покажите изменение способа администрирования и ответ «Не знаю». Объясните, почему появились новые вопросы.'],['Соберите черновик','Выберите draft. Добавьте узел, переместите его между зонами и соедините с другим узлом. Покажите замечание.'],['Сравните архитектуры','Сформируйте proposed, раскройте основание правила и причину исключения средства. Примите изменения.'],['Проверьте пути','Выберите нужную версию, сравните законный и запрещённый доступ, исследуйте последствия захвата компонента.'],['Покажите результат','Откройте карточку, объясните ограничения и экспортируйте JSON, SVG и автономный HTML.']];
 let defense=false, zoom=1, qfilter='all', dfilter='all', ffilter='all', analysis=null;
 const by=id=>document.getElementById(id);
 const current=()=>stages.indexOf(document.querySelector('#tabs .active')?.dataset.tab);
 const metric=(label,value)=>`<div class="metric"><span>${esc(label)}</span><strong>${esc(value)}</strong></div>`;
 window.filterDefense=()=>{
  const term=by('qsearch').value.toLowerCase();
  document.querySelectorAll('#questions .q').forEach(el=>{const state=el.dataset.state;el.hidden=!(qfilter==='all'||(qfilter==='pending'?!['answered','unknown'].includes(state):state===qfilter))||!el.textContent.toLowerCase().includes(term);});
  document.querySelectorAll('#changes .diffrow').forEach(el=>el.hidden=dfilter!=='all'&&(dfilter==='pending'?!['accepted','rejected'].includes(el.dataset.review):el.dataset.review!==dfilter));
  if(analysis) by('findings').innerHTML=findingsTable(analysis.findings.filter(f=>ffilter==='all'||f.level===ffilter));
 };
 for(const [attr,apply] of [['qfilter',v=>qfilter=v],['dfilter',v=>dfilter=v],['ffilter',v=>ffilter=v]]) document.querySelectorAll(`[data-${attr}]`).forEach(btn=>btn.onclick=()=>{apply(btn.dataset[attr]);document.querySelectorAll(`[data-${attr}]`).forEach(b=>b.classList.toggle('active',b===btn));window.filterDefense();});
 by('qsearch').oninput=window.filterDefense;
 window.updateChecks=an=>{analysis=an;by('checkSummary').innerHTML=metric('Нарушения',an.findings.filter(f=>f.level==='error').length)+metric('Неизвестные',an.findings.filter(f=>f.level==='unknown').length)+metric('Предупреждения',an.findings.filter(f=>f.level==='warning').length)+metric('Доступные пути',an.paths.filter(p=>p.status==='reachable').length);window.filterDefense();};
 window.updateDefense=()=>{
  const i=Math.max(0,current());by('guide').classList.toggle('hidden',!defense);by('guideTitle').textContent=`${i+1} / 6 · ${instructions[i][0]}`;by('guideText').textContent=instructions[i][1];by('prevStep').disabled=i===0;by('nextStep').disabled=i===5||!VIEW;by('nextStep').textContent=i===5?'Последний этап':'Далее →';
  document.querySelectorAll('#tabs button').forEach(b=>{b.setAttribute('aria-current',b.classList.contains('active')?'step':'false');});
  by('overview').classList.toggle('hidden',!VIEW||i===0||i===2);
  if(VIEW){const p=VIEW.project, qs=VIEW.questionnaire.questions.filter(q=>!['hidden','inactive'].includes(q.state)), done=qs.filter(q=>['answered','unknown'].includes(q.state)).length;by('questionBar').max=Math.max(qs.length,1);by('questionBar').value=done;by('overview').innerHTML=metric('Ответы',`${done} / ${qs.length}`)+metric('Задачи уточнения',VIEW.questionnaire.tasks.length)+metric('Активы',p.assets.length)+metric('Версия проекта',p.version);}
  window.filterDefense();
 };
 by('defenseToggle').onclick=()=>{defense=!defense;document.body.classList.toggle('defense-mode',defense);by('defenseToggle').setAttribute('aria-pressed',String(defense));window.updateDefense();};
 by('prevStep').onclick=()=>showTab(stages[current()-1]);by('nextStep').onclick=()=>showTab(stages[current()+1]);
 window.applyZoom=()=>{const svg=by('canvas');svg.style.width=`${zoom*100}%`;svg.style.minWidth=`${Math.round(1100*zoom)}px`;by('zoomReset').textContent=`${Math.round(zoom*100)}%`;};
 by('zoomIn').onclick=()=>{zoom=Math.min(2,zoom+.25);window.applyZoom();};by('zoomOut').onclick=()=>{zoom=Math.max(.5,zoom-.25);window.applyZoom();};by('zoomReset').onclick=()=>{zoom=1;window.applyZoom();};
 const expand=()=>{const on=by('canvas').closest('.canvaswrap').classList.toggle('expanded');by('expandCanvas').textContent=on?'Свернуть':'Развернуть';};by('expandCanvas').onclick=expand;document.addEventListener('keydown',e=>{if(e.key==='Escape'&&document.querySelector('.canvaswrap.expanded'))expand();});
 window.updateDefense();
})();
