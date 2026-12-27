export default function({parentElement, data:d, setTriggerValue}) {
  const root = parentElement.querySelector("#console");
  const el = s => root.querySelector(s);
  const all = s => Array.from(root.querySelectorAll(s));
  const fmt = x => Number(x).toLocaleString('en-US');
  const safe = v => String(v).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'})[c]);
  const icons = {
    launch:'M13 4h7v7 M20 4L10 14 M10 5H5a1 1 0 0 0-1 1v13a1 1 0 0 0 1 1h13a1 1 0 0 0 1-1v-5',
    search:'M20 20l-5-5 M17 10a7 7 0 1 1-14 0 7 7 0 0 1 14 0',
    arrow:'M5 12h14m-6-6 6 6-6 6', down:'M6 9l6 6 6-6',
    file:'M4 6q0-4 8-4t8 4q0 4-8 4T4 6v12q0 4 8 4t8-4V6 M4 12q0 4 8 4t8-4',
    download:'M12 3v12m-5-5 5 5 5-5 M4 15v5h16v-5',
    prompt:'M4 5l7 7-7 7m9 0h7', help:'M22 12A10 10 0 1 1 2 12a10 10 0 1 1 20 0M9 9a3 3 0 1 1 5 2.3c-1.2.8-2 1.2-2 2.8M12 17h.01',
    reset:'M5 8a8 8 0 1 1 0 8 M5 3v5h5', clear:'M6 6l12 12M6 18 18 6',
    pulse:'M2 12h5l3-9 4 18 3-9h5',
    warning:'M10.4 4a1.8 1.8 0 0 1 3.2 0l8 14a1.7 1.7 0 0 1-1.5 2.5H3.9A1.7 1.7 0 0 1 2.4 18Z M12 9v4.5m0 3.3h.01',
    shield:'M12 2 3.5 5.5v5.2c0 5.3 4 9 8.5 11.3 4.5-2.3 8.5-6 8.5-11.3V5.5Z M8.5 12l2.5 2.5 4.5-5',
    alert:'M22 12A10 10 0 1 1 2 12a10 10 0 1 1 20 0M12 7v6m0 3.7h.01',
    line:'M3 3v17h18M6 15l5-6 4 3 6-8', bars:'M5 20v-8M12 20V4M19 20V9',
    right:'M9 5l7 7-7 7'
  };
  const icon = (name,size=16)=>`<svg width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${icons[name]}"/></svg>`;
  const dot = c=>`<i class="dot" style="--color:${c}"></i>`;
  const command = obj=>setTriggerValue('command',obj);
  const go=(page,event)=>command({page,event});
  const navLabels=['Dashboard','Alert Review','Incident Cases','Import Alerts','Splunk Search','Evaluation'];
  const smallLabels=['Dashboard','Review','Cases','Import','Splunk','Evaluate'];
  root.innerHTML=`<div class="bar">
    <div class="brand"><span class="wordmark">splunk<b>&gt;</b></span><span>SOC Alert Triage</span></div>
    <nav aria-label="SOC navigation">${d.pages.map((name,i)=>`<button data-route="${i}" aria-label="${navLabels[i]}" class="${name===d.page?'active':''}" ${name===d.page?'aria-current="page"':''}><span class="long">${navLabels[i]}</span><span class="short">${smallLabels[i]}</span></button>`).join('')}</nav>
    <a class="web" target="_blank" rel="noreferrer" href="http://localhost:8000/en-US/app/search/search">Splunk Web ${icon('launch',14)}</a>
  </div>`;
  all('[data-route]').forEach(b=>b.onclick=()=>go(d.pages[+b.dataset.route]));
  if(d.page!=='Dashboard')return;
  const active=!!(d.query||d.capture);
  root.insertAdjacentHTML('beforeend',`<div class="body">
    <div class="titlebar"><h1>Security overview</h1>
      <div class="tools">
        ${active?'<button class="quiet" id="reset">'+icon('reset')+'Reset</button>':''}
        <label class="select">${icon('file')}<select aria-label="Capture file"><option value="">All captures</option>
          ${d.codes.map((v,i)=>`<option value="${v}" ${d.capture===v?'selected':''}>${d.captures[i]}</option>`).join('')}</select>${icon('down',14)}</label>
        <button class="btn" id="export">${icon('download')} Export CSV</button>
      </div>
    </div>
    <form class="search" aria-label="Local network search">
      <div class="input"><span class="index">${icon('prompt',17)}index=network</span>
        <input aria-label="Filter network events" maxlength="350" autocomplete="off" placeholder="Search by label, event ID, port=80 or severity=High" value="${safe(d.query)}">
        <button id="clear" class="quiet" type="button" title="Clear filter" aria-label="Clear filter" ${d.query?'':'hidden'}>${icon('clear')}</button>
        <button id="help" class="quiet" type="button" title="Search help" aria-label="Search help">${icon('help',17)}</button>
      </div>
      <button class="run" type="submit">${icon('search',18)}<span>Search</span></button>
    </form>
    <div class="help" hidden>Search the local Kaggle captures. Try <code>label=PortScan port=80</code>, <code>severity=Critical</code>, <code>classification="Needs Review"</code> or <code>FRI-PS-001464</code>. Use Splunk Search for indexed events.</div>
    <div id="reports"></div>
  </div>`);
  const input=el('input'),select=el('select');
  const search=(query=input.value,capture=select.value)=>command({op:'search',query:query.trim(),capture});
  const filter=(key,value)=>{const s=input.value.replace(new RegExp('(?:^|\\s)(?:'+key+')=(?:"[^"]*"|\\S+)','gi'),' ').trim();search((s+' '+value).trim())};
  el('form').onsubmit=e=>{e.preventDefault();search()};
  select.onchange=()=>search();
  input.oninput=()=>el('#clear').hidden=!input.value;
  el('#clear').onclick=()=>search('');
  if(el('#reset'))el('#reset').onclick=()=>search('','');
  el('#help').onclick=()=>el('.help').hidden=!el('.help').hidden;
  if(d.error){el('#reports').innerHTML='<div class="error">'+safe(d.error)+'</div>';el('#export').disabled=true;return;}
  const colors=['#74db7d','#ff816f','#4bc8e8','#ffbd62'];
  const accent=['#49c5ee','#8f89ff','#48d6a4','#f6bb5b','#f27b9c','#8096ad'];
  const metrics=['Total events','Attack events','Benign events','Critical severity'];
  const totals=d.series.map(v=>v.reduce((a,b)=>a+b,0));
  const compact=['Mon','Tue','Wed','Thu AM','Thu PM','Fri AM','Fri PS','Fri DDoS'];
  const severity={Critical:'#ff726c',High:'#ff9971',Medium:'#f6c463',Low:'#52d8ac'};
  const curve=points=>points.map(([x,y],i)=>{if(!i)return 'M'+x+','+y;const [px,py]=points[i-1],h=(x-px)*.38;return 'C'+(px+h)+','+py+' '+(x-h)+','+y+' '+x+','+y}).join(' ');
  const gradient=(id,c)=>`<defs><linearGradient id="${id}" x1="0" x2="0" y1="0" y2="1"><stop stop-color="${c}" stop-opacity=".29"/><stop offset="1" stop-color="${c}" stop-opacity=".015"/></linearGradient></defs>`;
  function spark(i){
    const v=d.series[i],max=Math.max(...v,1),path=curve(v.map((n,j)=>[j*14,33-n*29/max]));
    return `<svg class="spark" viewBox="0 0 98 36" preserveAspectRatio="none" aria-hidden="true">${gradient('s'+i,colors[i])}<path d="${path} L98,36 L0,36Z" fill="url(#s${i})"/><path d="${path}" fill="none" stroke="${colors[i]}" stroke-linecap="round" stroke-width="1.75" vector-effect="non-scaling-stroke"/></svg>`
  }
  const parts=d.labels.slice(0,5);
  if(d.labels.length>5)parts.push({name:'Other',count:d.labels.slice(5).reduce((a,b)=>a+b.count,0)});
  let offset=0;
  const arcs=parts.map((p,i)=>{
    const portion=p.count/totals[1]*100;
    const gap=parts.length===1?0:Math.min(.5,portion*.2);
    const circle=`<circle class="ring" data-part="${i}" cx="100" cy="100" r="83" pathLength="100" fill="none" stroke="${accent[i]}" stroke-width="23" stroke-dasharray="${portion-gap} ${100-portion+gap}" stroke-dashoffset="${-offset}"/>`;
    offset+=portion;return circle;
  }).join('');
  const noAttack='<div class="empty">No attack events in this selection</div>';
  el('#reports').innerHTML=`
  <div class="metrics">${metrics.map((label,i)=>`<button class="metric" style="--accent:${colors[i]}" data-metric="${i}" title="${i?'Filter by '+label.toLowerCase():'Show all events'}">
    <div class="kpihead">${icon(['pulse','warning','shield','alert'][i],18)}${label}</div>
    <div class="num">${fmt(totals[i])}</div>${spark(i)}</button>`).join('')}</div>
  <div class="pairgrid">
    <section class="panel"><div class="title"><h2>Traffic by capture</h2>
      <div class="pair"><div class="legend"><button data-series="2">${dot(colors[2])}Benign</button><button data-series="1">${dot(colors[1])}Attack</button></div>
      <div class="chartmode"><button id="line" class="active" aria-label="Area chart" title="Area chart">${icon('line')}</button><button id="bars" aria-label="Bar chart" title="Bar chart">${icon('bars')}</button></div></div>
    </div><div class="plot"></div></section>
    <section class="panel"><div class="title"><h2>Attack types</h2><span class="muted">${d.labels.length} ${d.labels.length===1?'label':'labels'}</span></div>
    ${totals[1]?`<div class="donut-layout">
      <div class="donut"><svg viewBox="0 0 200 200" role="img" aria-label="Attack types by event count">${arcs}</svg>
      <div class="center"><b>${fmt(totals[1])}</b><span>Attacks</span></div></div>
      <div class="breakdown">${parts.map((p,i)=>`<button data-part="${i}" title="${safe(p.name)} · ${(p.count/totals[1]*100).toFixed(2)}%">${dot(accent[i])}<span class="truncate">${safe(p.name)}</span><strong>${fmt(p.count)}</strong></button>`).join('')}</div>
    </div>`:noAttack}</section>
  </div>
  <div class="pairgrid bottom">
    <section class="panel"><div class="title"><h2>Top destination ports</h2><span class="muted">Attack events</span></div>
      ${d.ports.length?`<div class="ports">${d.ports.map(p=>`<button data-port="${p.port}" title="Filter by port ${p.port}"><span>${p.port}</span><span class="track"><span style="width:${100*p.count/d.ports[0].count}%"></span></span><b>${fmt(p.count)}</b></button>`).join('')}</div>`:noAttack}
    </section>
    <section class="panel"><div class="title"><h2>Event samples</h2><button class="link" id="review">Alert review ${icon('arrow',15)}</button></div>
      <div id="table"></div>
    </section>
  </div>
  <div class="foot"><span>Network Intrusion Dataset · ${d.capture?'1 capture':'8 captures'} · Local data</span><span>${fmt(d.imports)} imported alerts &nbsp; / &nbsp; ${fmt(d.cases)} open cases</span></div>`;
  el('#review').onclick=()=>go('Alert Review');
  all('[data-metric]').forEach((b,i)=>b.onclick=()=>search(['','traffic=attack','traffic=benign','severity=Critical'][i]));
  all('[data-port]').forEach(b=>b.onclick=()=>filter('port|destination_port|dest_port','port='+b.dataset.port));
  all('[data-part]').forEach(b=>{
    const i=+b.dataset.part,p=parts[i];
    const highlight=on=>{
      all('.ring').forEach(x=>x.style.opacity=!on||+x.dataset.part===i?'1':'.3');
      el('.center b').textContent=on?(p.count/totals[1]*100).toFixed(1)+'%':fmt(totals[1]);
      el('.center span').textContent=on?p.name:'Attacks';
      all('.breakdown button')[i].classList.toggle('on',on);
    };
    b.onmouseenter=()=>highlight(true);b.onmouseleave=()=>highlight(false);
    b.onclick=()=>search((p.name==='Other'?d.labels.slice(5):[p]).map(v=>'label="'+v.name+'"').join(' '));
  });
  let tablePage=0;
  const renderTable=()=>{
    const samples=d.samples.slice(5*tablePage,5*tablePage+5);
    el('#table').innerHTML=samples.length?`<div class="wrapper"><table><thead><tr><th>Event ID</th><th>Label</th><th>Severity</th><th>Port</th><th>Capture</th><th></th></tr></thead>
    <tbody>${samples.map(r=>`<tr data-id="${r.id}"><td><button>${r.id}</button></td><td>${safe(r.label)}</td><td><span class="badge" style="--color:${severity[r.severity]}">${dot(severity[r.severity])}${safe(r.severity)}</span></td><td>${r.port}</td><td>${r.capture}</td><td>${icon('right',13)}</td></tr>`).join('')}</tbody></table></div>
    <div class="row muted" style="margin-top:18px"><span>One event per matching label</span>
    ${d.samples.length>5?`<div class="pair"><button class="quiet" id="prev" ${tablePage?'':'disabled'}>Previous</button>${tablePage+1} / ${Math.ceil(d.samples.length/5)}<button class="quiet" id="next" ${(tablePage+1)*5>=d.samples.length?'disabled':''}>Next</button></div>`:''}</div>`:'<div class="empty">No events match this search</div>';
    all('[data-id]').forEach(b=>b.onclick=()=>go('Alert Review',b.dataset.id));
    if(el('#next')){el('#prev').onclick=()=>{tablePage--;renderTable()};el('#next').onclick=()=>{tablePage++;renderTable()}}
  };
  renderTable();
  el('#export').onclick=()=>{
    const csv=['capture,total,attack,benign,critical',...d.captures.map((name,j)=>[name,...d.series.map(a=>a[j])].join(','))].join('\r\n');
    const url=URL.createObjectURL(new Blob([csv],{type:'text/csv'}));
    const a=document.createElement('a');a.download='network-captures.csv';a.href=url;a.click();setTimeout(()=>URL.revokeObjectURL(url),2000);
  };

  let mode="line",show=[2,1];
  const plot=el('.plot');
  function draw(){
    const w=plot.clientWidth,h=plot.clientHeight;
    if(!w)return;
    const left=w<420?36:44,right=w<420?16:30,base=h-29,top=10,n=8;
    const span=w-left-right, step=span/(n-1);
    const max=Math.max(...show.flatMap(i=>d.series[i]),1);
    const unit=10**Math.floor(Math.log10(max/4)),t=Math.max(1,Math.ceil(max/(4*unit))*unit);
    const ticks=Math.ceil(max/t);
    const y=value=>base-value*(base-top)/(ticks*t);
    const x=i=>left+i*step;
    let html=`<svg width="${w}" height="${h}" viewBox="0 0 ${w} ${h}" role="img" aria-label="Benign and attack event counts by capture">`;
    for(let i=0;i<=ticks;i++){
      const v=t*i, py=y(v);
      html+=`<line x1="${left}" x2="${w-right}" y1="${py}" y2="${py}" stroke="#35404e" stroke-dasharray="${i?'3 4':'none'}"/><text class="axis" x="${left-10}" y="${py+4}" text-anchor="end">${v>=1000?v/1000+'k':fmt(v)}</text>`;
    }
    compact.forEach((tag,i)=>{
      html+=`<text x="${x(i)}" y="${h-5}" text-anchor="middle" class="axis">${w<480?['M','Tu','W','Th1','Th2','F1','F2','F3'][i]:tag}</text>`;
    });
    for(const i of show){
      const pts=d.series[i].map((v,j)=>[x(j),y(v)]),path=curve(pts);
      if(mode==='line'){
        html+=gradient('a'+i,colors[i])+`<path d="${path} L${x(n-1)},${base} L${x(0)},${base} Z" fill="url(#a${i})"/><path fill="none" stroke="${colors[i]}" stroke-width="2.5" d="${path}"/>`;
        pts.forEach(([cx,cy])=>html+=`<circle cx="${cx}" cy="${cy}" r="3.3" fill="#1b222c" stroke-width="2" stroke="${colors[i]}"/>`);
      }else{
        const bw=Math.min(17,step*.28);
        pts.forEach(([cx,cy])=>html+=`<rect x="${cx+(show.length===1?-bw/2:i===2?-bw-1:1)}" y="${cy}" width="${bw}" height="${base-cy}" fill="${colors[i]}" rx="2"/>`);
      }
    }
    html+='<line id="guide" y1="5" y2="'+base+'" stroke="#ccd7e4" stroke-dasharray="3 3" opacity="0"/></svg><div class="tooltip" hidden></div>';
    plot.innerHTML=html;
    const tip=el('.tooltip'),guide=el('#guide');
    const near=e=>Math.max(0,Math.min(7,Math.round((e.clientX-plot.getBoundingClientRect().left-left)/step)));
    plot.onpointermove=e=>{
      const j=near(e);tip.hidden=false;
      tip.innerHTML='<b>'+d.captures[j]+'</b>'+show.map(i=>'<div class="row"><span>'+dot(colors[i])+' '+(i===2?'Benign':'Attack')+'</span><b>'+fmt(d.series[i][j])+'</b></div>').join('');
      tip.style.left=Math.max(0,Math.min(w-tip.offsetWidth,x(j)+(j>3?-tip.offsetWidth-10:10)))+'px';tip.style.top='12px';
      guide.setAttribute('x1',x(j));guide.setAttribute('x2',x(j));guide.setAttribute('opacity','.65');
    };
    plot.onpointerleave=()=>{tip.hidden=true;guide.setAttribute('opacity','0')};
    plot.style.cursor='pointer';
    plot.onclick=e=>{const code=d.codes[near(e)];search(input.value,code===d.capture?'':code)};
  }
  all('[data-series]').forEach(b=>b.onclick=()=>{
    const i=+b.dataset.series;
    show=show.includes(i)?(show.length===1?[2,1]:show.filter(v=>v!==i)):[2,1];
    all('[data-series]').forEach(a=>a.classList.toggle('dim',!show.includes(+a.dataset.series)));
    draw();
  });
  all('.chartmode button').forEach(b=>b.onclick=()=>{mode=b.id;all('.chartmode button').forEach(m=>m.classList.toggle('active',m===b));draw()});
  const observer=new ResizeObserver(draw);observer.observe(plot);draw();
  return ()=>observer.disconnect();
}
