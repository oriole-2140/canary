/* "Break a key yourself": the visitor's browser runs a real Pollard-rho attack on a toy elliptic curve.
   Nothing is faked: a random secret k is chosen, only the public point Q = kG is handed to the attacker (a Web
   Worker), and the attack must find k again. The measured speed is then used to price the real ladder rungs. */
(function () {
  "use strict";
  const root = document.getElementById("break");
  if (!root) return;

  // y^2 = x^3 + a x + b over F_p, G of prime order n. Found with baby-step giant-step over the Hasse interval.
  const CURVES = {
    30: { p: "877670579", a: "655589555", G: ["596117012", "93156557"], n: "877700039" },
    34: { p: "15212503931", a: "3956964217", G: ["9510817491", "3716904530"], n: "15212299211" },
    38: { p: "246120767131", a: "29386844655", G: ["48089247298", "45631346379"], n: "246121265407" },
  };

  const WORKER = `
  let P, A, N, G;
  const mod = (a, m = P) => { const r = a % m; return r < 0n ? r + m : r; };
  function inv(a, m = P) { let r0 = m, r1 = mod(a, m), s0 = 0n, s1 = 1n;
    while (r1) { const q = r0 / r1; [r0, r1] = [r1, r0 - q * r1]; [s0, s1] = [s1, s0 - q * s1]; } return mod(s0, m); }
  function add(p, q) {
    if (!p) return q; if (!q) return p;
    const x1 = p[0], y1 = p[1], x2 = q[0], y2 = q[1]; let l;
    if (x1 === x2) { if (mod(y1 + y2) === 0n) return null; l = mod((3n * x1 * x1 + A) * inv(2n * y1)); }
    else l = mod((y2 - y1) * inv(x2 - x1));
    const x3 = mod(l * l - x1 - x2); return [x3, mod(l * (x1 - x3) - y1)];
  }
  function mul(k, p) { let r = null; while (k > 0n) { if (k & 1n) r = add(r, p); p = add(p, p); k >>= 1n; } return r; }
  onmessage = (e) => {
    const c = e.data; P = BigInt(c.p); A = BigInt(c.a); N = BigInt(c.n); G = [BigInt(c.G[0]), BigInt(c.G[1])];
    const secret = BigInt(c.secret);
    const Q = mul(secret, G);                       // the only thing the attack gets to see
    postMessage({ type: "public", x: Q[0].toString(), y: Q[1].toString() });
    const step = (R, a, b) => {                     // 3-way partition walk: R = a*G + b*Q
      const s = Number(R[0] % 3n);
      if (s === 0) return [add(R, G), mod(a + 1n, N), b];
      if (s === 1) return [add(R, Q), a, mod(b + 1n, N)];
      return [add(R, R), mod(2n * a, N), mod(2n * b, N)];
    };
    const t0 = performance.now(); let iters = 0, seed = 1n, restarts = 0;
    for (;;) {
      const a0 = (seed * 2654435761n) % N, b0 = (seed * 40503n + 11n) % N;
      let X = add(mul(a0, G), mul(b0, Q));
      if (!X) { seed++; continue; }
      let x = [X, a0, b0], y = [X, a0, b0], found = false;
      for (;;) {
        const pts = [];
        for (let i = 0; i < 400; i++) {
          x = step(x[0], x[1], x[2]); y = step(...step(y[0], y[1], y[2]));
          iters++;
          if (i % 16 === 0) pts.push(Number(x[0][0]) / c.pf, Number(x[0][1]) / c.pf);
          if (x[0][0] === y[0][0] && x[0][1] === y[0][1]) { found = true; break; }
        }
        postMessage({ type: "progress", iters, ms: performance.now() - t0, pts });
        if (found) break;
      }
      const db = mod(y[2] - x[2], N);
      if (db !== 0n) {
        const k = mod((x[1] - y[1]) * inv(db, N), N);
        postMessage({ type: "done", k: k.toString(), iters, ms: performance.now() - t0, restarts,
                      cx: Number(x[0][0]) / c.pf, cy: Number(x[0][1]) / c.pf });
        return;
      }
      restarts++; seed++;                            // an unlucky collision (b1 = b2): start another walk
    }
  };`;

  const $ = (s) => root.querySelector(s);
  const cv = $("#bk-canvas"), ctx = cv.getContext("2d");
  const btn = $("#bk-go"), cage = $("#bk-bird"), out = $("#bk-out"), sizes = [...root.querySelectorAll("[data-bits]")];
  const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
  let bits = 34, worker = null, running = false, sound = true, runs = [], ac = null;

  const fmt = (n) => Math.round(n).toLocaleString("en-US");
  const eng = (x) => { // 1.2 x 10^19
    if (x < 1e6) return fmt(x);
    const e = Math.floor(Math.log10(x)); return (x / 10 ** e).toFixed(1) + " × 10" + String(e).split("").map((d) => "⁰¹²³⁴⁵⁶⁷⁸⁹"[d]).join("");
  };
  function human(sec) {
    if (sec < 1) return (sec * 1000).toFixed(0) + " ms";
    if (sec < 90) return sec.toFixed(1) + " seconds";
    if (sec < 5400) return (sec / 60).toFixed(0) + " minutes";
    if (sec < 172800) return (sec / 3600).toFixed(0) + " hours";
    if (sec < 86400 * 365 * 2) return (sec / 86400).toFixed(0) + " days";
    return eng(sec / (86400 * 365.25)) + " years";
  }

  function clear() {
    ctx.fillStyle = "#17160f"; ctx.fillRect(0, 0, cv.width, cv.height);
    ctx.strokeStyle = "rgba(255,210,31,.08)"; ctx.lineWidth = 1;
    for (let i = 1; i < 8; i++) { const v = (i * cv.width) / 8; ctx.beginPath(); ctx.moveTo(v, 0); ctx.lineTo(v, cv.height); ctx.moveTo(0, v); ctx.lineTo(cv.width, v); ctx.stroke(); }
  }
  function dot(px, py, c, r) { ctx.fillStyle = c; ctx.fillRect(px * cv.width - r / 2, py * cv.height - r / 2, r, r); }

  function chirp() {
    if (!sound) return;
    try {
      ac = ac || new (window.AudioContext || window.webkitAudioContext)();
      const t = ac.currentTime;
      [[0, 1900, 2900], [0.16, 2300, 3400], [0.32, 1700, 3100]].forEach(([d, f0, f1]) => {
        const o = ac.createOscillator(), g = ac.createGain();
        o.type = "sine"; o.frequency.setValueAtTime(f0, t + d); o.frequency.exponentialRampToValueAtTime(f1, t + d + 0.11);
        g.gain.setValueAtTime(0.0001, t + d); g.gain.exponentialRampToValueAtTime(0.07, t + d + 0.02); g.gain.exponentialRampToValueAtTime(0.0001, t + d + 0.13);
        o.connect(g).connect(ac.destination); o.start(t + d); o.stop(t + d + 0.15);
      });
    } catch (e) { /* no audio: the page still works */ }
  }

  function setState(s) { root.dataset.state = s; }
  function stop() { if (worker) { worker.terminate(); worker = null; } running = false; btn.textContent = "Break it again"; sizes.forEach((b) => (b.disabled = false)); }

  function start() {
    if (running) { stop(); setState("idle"); btn.textContent = "Break it"; return; }
    const c = CURVES[bits], n = BigInt(c.n);
    const secret = (BigInt(Math.floor(Math.random() * 2 ** 30)) * 1000003n + BigInt(Math.floor(Math.random() * 2 ** 30))) % (n - 2n) + 1n;
    clear(); setState("run"); running = true; btn.textContent = "Stop"; sizes.forEach((b) => (b.disabled = true));
    $("#bk-secret").textContent = "•••••••••••"; $("#bk-pub").textContent = "…"; $("#bk-found").textContent = "searching…";
    $("#bk-iters").textContent = "0"; $("#bk-rate").textContent = "–"; $("#bk-time").textContent = "0.0 s"; out.hidden = true;
    worker = new Worker(URL.createObjectURL(new Blob([WORKER], { type: "text/javascript" })));
    const pf = Number(c.p);
    worker.onmessage = (e) => {
      const m = e.data;
      if (m.type === "public") { $("#bk-pub").textContent = "(" + fmt(+m.x) + ", " + fmt(+m.y) + ")"; }
      else if (m.type === "progress") {
        $("#bk-iters").textContent = fmt(m.iters * 3); $("#bk-time").textContent = (m.ms / 1000).toFixed(1) + " s";
        $("#bk-rate").textContent = fmt((m.iters * 3) / (m.ms / 1000)) + " /s";
        for (let i = 0; i < m.pts.length; i += 2) dot(m.pts[i], m.pts[i + 1], "rgba(255,210,31,.8)", 2.2);
      } else if (m.type === "done") {
        const ok = BigInt(m.k) === secret;
        const ops = m.iters * 3, sec = m.ms / 1000;
        dot(m.cx, m.cy, "#fff", 9); ctx.strokeStyle = "#ff6a4d"; ctx.lineWidth = 2; ctx.beginPath();
        ctx.arc(m.cx * cv.width, m.cy * cv.height, 16, 0, 7); ctx.stroke();
        $("#bk-secret").textContent = secret.toString(); $("#bk-found").textContent = ok ? m.k + "  ✓ the same number" : m.k + " (does not match, please retry)";
        $("#bk-iters").textContent = fmt(ops); $("#bk-time").textContent = sec.toFixed(2) + " s";
        $("#bk-rate").textContent = fmt(ops / sec) + " /s";
        runs.push({ bits, ops, sec }); stop(); setState(ok ? "fell" : "idle"); if (ok) { chirp(); report(); }
      }
    };
    worker.onerror = () => { stop(); setState("idle"); $("#bk-found").textContent = "this browser could not run the attack"; };
    worker.postMessage({ p: c.p, a: c.a, n: c.n, G: c.G, secret: secret.toString(), pf });
  }

  // price the real rungs with this machine's measured speed
  function report() {
    const last = runs[runs.length - 1];
    const opsPerSec = runs.reduce((s, r) => s + r.ops, 0) / runs.reduce((s, r) => s + r.sec, 0);
    const rows = [["ecc-160", 160], ["ecc-192", 192], ["ecc-224", 224], ["ecc-256", 256]].map(([id, nb]) => {
      const ops = Math.sqrt((Math.PI * 2 ** nb) / 4), sec = ops / opsPerSec;
      return `<tr><td>${id}</td><td class="r">${eng(ops)}</td><td class="r"><b>${human(sec)}</b></td></tr>`;
    }).join("");
    const age = 1.38e10, y192 = Math.sqrt((Math.PI * 2 ** 192) / 4) / opsPerSec / (86400 * 365.25), y160 = Math.sqrt((Math.PI * 2 ** 160) / 4) / opsPerSec / (86400 * 365.25);
    const scale = runs.length > 1 ? "<p class=\"bk-sc\">Your runs: " + runs.map((r) => `${r.bits}-bit took ${r.sec.toFixed(1)} s`).join(", ") + ". Each 4 extra bits should cost about 4 times the work.</p>" : "";
    out.innerHTML =
      `<h3>You just did what a rung measures</h3>
       <p>A ${last.bits}-bit key fell to your browser in <b>${last.sec.toFixed(1)} seconds</b>, using ${fmt(last.ops)} curve operations. The cost grows as the square root of the key space, so this is what the real rungs would take <em>on this machine, today</em>:</p>
       <table class="bk-t"><thead><tr><th>Rung</th><th class="r">Operations</th><th class="r">Time on your machine</th></tr></thead><tbody>${rows}</tbody></table>
       <p>On this machine the 160-bit rung would take ${eng(y160 / age)} times the age of the universe. Yet a million machines, each a million times faster, would crack it in ${human(y160 * 365.25 * 86400 / 1e12)}, and the 192-bit rung would still hold for ${eng(y192 / 1e12)} years. That is what a ladder is for: the cheap rungs fall first, and each one that falls tells the world how much stronger the attackers have become.</p>
       ${scale}
       <p class="bk-q">A large enough quantum computer does not pay this square-root price. It runs Shor's algorithm and the same keys fall in polynomial time. Canary keeps public vaults on these exact curves, so the day this table stops being true, the ledger hears it first, rings the alarm and changes the signature rules for everyone.</p>`;
    out.hidden = false;
  }

  sizes.forEach((b) => b.addEventListener("click", () => {
    if (running) return; bits = +b.dataset.bits; sizes.forEach((x) => x.setAttribute("aria-pressed", String(x === b)));
    $("#bk-need").textContent = "about " + fmt(Math.sqrt((Math.PI * 2 ** bits) / 4)) + " steps on average";
  }));
  btn.addEventListener("click", start);
  $("#bk-snd").addEventListener("click", (e) => { sound = !sound; e.currentTarget.setAttribute("aria-pressed", String(sound)); e.currentTarget.textContent = sound ? "Sound on" : "Sound off"; if (sound) chirp(); });
  $("#bk-need").textContent = "about " + fmt(Math.sqrt((Math.PI * 2 ** bits) / 4)) + " steps on average";
  clear();
})();
