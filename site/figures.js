/* Draws the four whitepaper figures and renders equations. */
{
const T = {
  wallet:'Wallet', ledger:'Ledger', ladder:'Alarm ladder', seed:'seed s (32 B)', ml:'ML-DSA-44', mlsub:'(pk_ml, sk_ml)', hk:'SLH-DSA key', hksub:'public key ρ',
  addr:'address a = C(pk_ml, ρ)', val:'Tx validation V_φ', state:'State S', st1:'balances, nonces', st2:'used leaves U(a)', vault:'Vault P', phase:'Phase φ(S)',
  ecc:'Elliptic-curve rungs', sis:'Lattice rungs', ext:'Other chains, exchanges', signed:'signed tx', claims:'claims (commit → reveal)', broken:'broken rungs', alarm:'ecc_alarm',
  calib:'calibration', alert:'alert', rescue:'rescue', slhseed:'trunc128 SHA-256("canary/slh/…"‖s)', ht1:'hypertree: 7 layers', ht2:'of XMSS trees (h′ = 9)', fors:'FORS', forsd:'signs the message digest',
  normal:'Normal', setN:'accepts: ML', setA:'accepts: ML ∧ HS', setR:'accepts: HS', tA:'any alert or rescue rung broken', tR:'2 rescue rungs + T_min',
  finder:'Finder', copy:'Copycat', pool:'Mempool', chain:'Ledger',
  m1:'commit  c = H(r‖π‖a‖salt)', m2:'block k :  C[c] = k', m3:'reveal (r, π, a, salt)', m4:'observes π', m5:'reveal (r, π, a′, salt)', m6:'block k+1',
  n1:'H(r‖π‖a‖salt) = c,  k < k+1,  Verify_r(π) ✓', n2:'→ pay R_r to a;  a′ has no commit ✗'
};
T.alertW = 'Alert'; T.rescueW = 'Rescue';
const e = s => String(s).replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
/* like e(), but writes pk_ml, V_φ, T_min, R_r with a real subscript */
const mt = s => e(s).split(/_(ml|min|φ|r)(?![a-z])/).map((p,i) => i%2 ? `<tspan dy="3" font-size="10">${p}</tspan>` : (i && p ? `<tspan dy="-3">${p}</tspan>` : p)).join('');
const defs = '<defs><marker id="ah" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0L10,5L0,10z" fill="#111"/></marker></defs>';
const css = '<style>text{font:14px/1 "Latin Modern","Cambria Math","Times New Roman",serif;fill:#000}.s{font-size:12.5px}.t{font-size:14px;font-style:italic}</style>';
const box = (x,y,w,h,a,b,fill='#fff',dash='') => `<rect x="${x}" y="${y}" width="${w}" height="${h}" fill="${fill}" stroke="#111" stroke-width="1.2" ${dash?'stroke-dasharray="4 3"':''}/>`+
  (b ? `<text x="${x+w/2}" y="${y+h/2-3}" text-anchor="middle" class="b">${mt(a)}</text><text x="${x+w/2}" y="${y+h/2+13}" text-anchor="middle" class="s">${mt(b)}</text>`
     : `<text x="${x+w/2}" y="${y+h/2+4}" text-anchor="middle">${mt(a)}</text>`);
const frame = (x,y,w,h,t) => `<rect x="${x}" y="${y}" width="${w}" height="${h}" fill="none" stroke="#111" stroke-width="1"/><text x="${x+8}" y="${y-6}" class="t">${mt(t)}</text>`;
const ar = (pts, dash) => `<polyline points="${pts}" fill="none" stroke="#111" stroke-width="1.2" marker-end="url(#ah)" ${dash?'stroke-dasharray="5 4"':''}/>`;
const lab = (x,y,t,anchor='middle',cls='s') => `<text x="${x}" y="${y}" text-anchor="${anchor}" class="${cls}" paint-order="stroke" stroke="#fff" stroke-width="4">${mt(t)}</text>`;
const svg = (w,h,body,title) => `<svg viewBox="0 0 ${w} ${h}" role="img" aria-label="${e(title)}" xmlns="http://www.w3.org/2000/svg">${defs}${css}${body}</svg>`;

const figs = {
arch(){
  let s = frame(10,30,215,250,T.wallet) + frame(262,30,206,340,T.ledger) + frame(505,30,205,265,T.ladder);
  s += box(37,55,160,34,T.seed) + box(20,125,95,46,T.ml,T.mlsub) + box(122,125,95,46,T.hk,T.hksub) + box(30,215,175,40,T.addr);
  s += ar('117,89 72,125') + ar('117,89 165,125') + ar('67,171 105,215') + ar('170,171 135,215');
  s += box(280,55,170,40,T.val) + box(280,118,170,70,T.state,T.st1) + `<text x="365" y="178" text-anchor="middle" class="s">${mt(T.st2)}</text>` + box(280,210,170,40,T.vault,null,'#dcdcdc') + box(280,290,170,40,T.phase);
  s += ar('365,95 365,120') + ar('365,250 365,290') + lab(372,274,T.broken,'start');
  s += `<polyline points="280,310 270,310 270,75 278,75" fill="none" stroke="#111" stroke-width="1.2" stroke-dasharray="5 4" marker-end="url(#ah)"/>`;
  s += ar('205,235 242,235 242,75 280,75') + `<text transform="rotate(-90 234 155)" x="234" y="155" text-anchor="middle" class="s">${mt(T.signed)}</text>`;
  s += `<rect x="520" y="55" width="175" height="100" fill="#fff" stroke="#111" stroke-width="1.2"/><text x="530" y="73" class="b">${mt(T.ecc)}</text>`;
  ['ecc-256','ecc-224','ecc-192','ecc-160'].forEach((r,i)=>{ s += `<rect x="532" y="${82+i*17}" width="10" height="10" fill="#dcdcdc" stroke="#111" stroke-width=".8"/><text x="548" y="${91+i*17}" class="s">${r}${i<3?'  → '+T.alarm:''}</text>`; });
  s += `<rect x="520" y="168" width="175" height="100" fill="#fff" stroke="#111" stroke-width="1.2"/><text x="530" y="186" class="b">${mt(T.sis)}</text>`;
  [['sis-105 ×2, msis-106 ×2',T.rescue],['sis-89, 98, msis-98',T.alert],['sis-58, 74, msis-74',T.calib]].forEach(([r,f],i)=>{ s += `<rect x="532" y="${194+i*25}" width="10" height="10" fill="#dcdcdc" stroke="#111" stroke-width=".8"/><text x="548" y="${203+i*25}" class="s">${r}</text><text x="548" y="${214+i*25}" class="s">→ ${mt(f)}</text>`; });
  s += ar('505,250 452,232') + `<text x="607" y="286" text-anchor="middle" class="s">← ${mt(T.claims)}</text>`;
  s += box(520,330,175,40,T.ext,null,'#fff',1) + ar('607,295 607,330') + lab(614,316,T.alarm,'start');
  return svg(720,385,s,'architecture');
},
keys(){
  let s = box(14,110,100,40,'s');
  s += box(150,36,165,36,'SHA-256("ml|"‖s)') + box(340,36,150,36,'ML-DSA.KeyDerive') + box(515,36,95,36,'H(pk_ml)');
  s += ar('114,122 150,62') + ar('315,54 340,54') + ar('490,54 515,54');
  s += box(150,168,165,36,'SK.seed, SK.prf, PK.seed') + lab(232,222,T.slhseed,'middle','s') + ar('114,138 150,182') + ar('315,186 414,186');
  const cx = 455;
  for (let i=0;i<7;i++){ const y = 232 - i*19; s += `<polygon points="${cx},${y-15} ${cx-34},${y} ${cx+34},${y}" fill="#fff" stroke="#111" stroke-width="1"/>`; }
  s += `<line x1="${cx}" y1="103" x2="${cx}" y2="100" stroke="#111"/><circle cx="${cx}" cy="90" r="10" fill="#fff" stroke="#111" stroke-width="1.4"/><text x="${cx}" y="95" text-anchor="middle" class="b">ρ</text>`;
  s += `<rect x="${cx-50}" y="244" width="100" height="26" fill="#dcdcdc" stroke="#111"/><text x="${cx}" y="261" text-anchor="middle" class="s">${mt(T.fors)}</text>`;
  s += lab(498,170,T.ht1,'start') + lab(498,186,T.ht2,'start') + lab(514,261,T.forsd,'start');
  s += box(612,95,98,58,'a','cnry1‖…') + ar('467,92 612,118') + ar('562,72 640,95');
  return svg(720,285,s,'key derivation');
},
phases(){
  let s = '';
  const B = (x,t,set,fill) => `<rect x="${x}" y="50" width="180" height="64" rx="30" fill="${fill}" stroke="#111" stroke-width="1.4"/><text x="${x+90}" y="78" text-anchor="middle" class="b">${mt(t)}</text><text x="${x+90}" y="97" text-anchor="middle" class="s">${mt(set)}</text>`;
  s += B(20,T.normal,T.setN,'#fff') + B(270,T.alertW,T.setA,'#f0f0f0') + B(520,T.rescueW,T.setR,'#dcdcdc');
  s += ar('200,82 270,82') + lab(235,40,T.tA,'middle') + ar('450,82 520,82') + lab(485,40,T.tR,'middle');
  return svg(720,140,s,'phase state machine');
},
seq(){
  const X = {f:80,c:240,p:400,l:600};
  let s = '';
  [['f',T.finder],['c',T.copy],['p',T.pool],['l',T.chain]].forEach(([k,t])=>{ s += box(X[k]-60,12,120,30,t) + `<line x1="${X[k]}" y1="42" x2="${X[k]}" y2="350" stroke="#888" stroke-dasharray="4 4"/>`; });
  const msg = (a,b,y,t,dash) => ar(`${X[a]},${y} ${X[b]+(X[b]>X[a]?-2:2)},${y}`,dash) + lab((X[a]+X[b])/2, y-7, t, 'middle', 's');
  s += msg('f','p',80,T.m1) + msg('p','l',112,T.m2) + msg('f','p',152,T.m3) + msg('p','c',184,T.m4,1) + msg('c','p',216,T.m5) + msg('p','l',250,T.m6);
  s += `<rect x="415" y="268" width="295" height="62" fill="#f0f0f0" stroke="#111"/><text x="425" y="292" class="s">${mt(T.n1)}</text><text x="425" y="314" class="s">${mt(T.n2)}</text>`;
  return svg(720,355,s,'claim sequence');
}
};
document.querySelectorAll('[data-fig]').forEach(el => { const f = figs[el.dataset.fig]; if (f) el.innerHTML = f(); });

/* Equations: render with KaTeX when available, otherwise show the TeX source. */
document.querySelectorAll('.eq .m, .im').forEach(el => {
  const tex = el.textContent.trim();
  if (window.katex) { try { katex.render(tex, el, {displayMode: el.classList.contains('m'), throwOnError: false}); return; } catch (_) {} }
  el.classList.add('tex-raw');
});
}
