/* Animated network-defense canvas for the hero, plus the radar counters. */
(function () {
  const canvas = document.getElementById("netCanvas");
  if (!canvas) return;
  const ctx = canvas.getContext("2d");
  const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const blockedEl = document.getElementById("simBlocked");
  const cleanEl = document.getElementById("simClean");
  let w, h, nodes = [], edges = [], packets = [], bursts = [], blocked = 0, clean = 0, raf;

  function resize() {
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    w = canvas.clientWidth; h = canvas.clientHeight;
    canvas.width = w * dpr; canvas.height = h * dpr;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    build();
  }

  function build() {
    const count = Math.max(18, Math.min(64, Math.round((w * h) / 15000)));
    nodes = Array.from({ length: count }, () => ({
      x: Math.random() * w, y: Math.random() * h,
      vx: (Math.random() - .5) * .22, vy: (Math.random() - .5) * .22,
      r: 1.6 + Math.random() * 2.2
    }));
    packets = []; bursts = [];
  }

  function link() {
    edges = [];
    for (let i = 0; i < nodes.length; i++)
      for (let j = i + 1; j < nodes.length; j++) {
        const d = Math.hypot(nodes[i].x - nodes[j].x, nodes[i].y - nodes[j].y);
        if (d < 200) edges.push([i, j, d]);
      }
  }

  function spawn() {
    if (!edges.length || packets.length > 26) return;
    const e = edges[(Math.random() * edges.length) | 0];
    const flip = Math.random() < .5;
    packets.push({ a: flip ? e[1] : e[0], b: flip ? e[0] : e[1], t: 0, speed: .008 + Math.random() * .012, attack: Math.random() < .28, stopAt: .35 + Math.random() * .4 });
  }

  function frame() {
    ctx.clearRect(0, 0, w, h);
    for (const n of nodes) {
      if (!reduce) { n.x += n.vx; n.y += n.vy; }
      if (n.x < 0 || n.x > w) n.vx *= -1;
      if (n.y < 0 || n.y > h) n.vy *= -1;
    }
    link();

    for (const [i, j, d] of edges) {
      ctx.strokeStyle = `rgba(110,160,230,${.16 * (1 - d / 200)})`;
      ctx.lineWidth = 1;
      ctx.beginPath(); ctx.moveTo(nodes[i].x, nodes[i].y); ctx.lineTo(nodes[j].x, nodes[j].y); ctx.stroke();
    }
    for (const n of nodes) {
      ctx.fillStyle = "rgba(120,190,255,.7)";
      ctx.beginPath(); ctx.arc(n.x, n.y, n.r, 0, 6.283); ctx.fill();
    }

    for (let k = packets.length - 1; k >= 0; k--) {
      const p = packets[k], A = nodes[p.a], B = nodes[p.b];
      p.t += p.speed;
      const x = A.x + (B.x - A.x) * p.t, y = A.y + (B.y - A.y) * p.t;
      const color = p.attack ? "251,75,106" : "52,211,153";
      const g = ctx.createRadialGradient(x, y, 0, x, y, 12);
      g.addColorStop(0, `rgba(${color},.9)`); g.addColorStop(1, `rgba(${color},0)`);
      ctx.fillStyle = g; ctx.beginPath(); ctx.arc(x, y, 12, 0, 6.283); ctx.fill();
      ctx.fillStyle = `rgb(${color})`; ctx.beginPath(); ctx.arc(x, y, 2.6, 0, 6.283); ctx.fill();

      if (p.attack && p.t >= p.stopAt) {
        bursts.push({ x, y, r: 4, life: 1 });
        blocked++; if (blockedEl) blockedEl.textContent = blocked.toLocaleString();
        packets.splice(k, 1);
      } else if (p.t >= 1) {
        clean++; if (cleanEl) cleanEl.textContent = clean.toLocaleString();
        packets.splice(k, 1);
      }
    }

    for (let k = bursts.length - 1; k >= 0; k--) {
      const b = bursts[k];
      b.r += 1.1; b.life -= .03;
      if (b.life <= 0) { bursts.splice(k, 1); continue; }
      ctx.strokeStyle = `rgba(34,211,238,${b.life})`; ctx.lineWidth = 1.6;
      ctx.beginPath(); ctx.arc(b.x, b.y, b.r, 0, 6.283); ctx.stroke();
      ctx.strokeStyle = `rgba(251,75,106,${b.life * .7})`;
      ctx.beginPath(); ctx.moveTo(b.x - 5, b.y - 5); ctx.lineTo(b.x + 5, b.y + 5); ctx.moveTo(b.x + 5, b.y - 5); ctx.lineTo(b.x - 5, b.y + 5); ctx.stroke();
    }

    if (!reduce) {
      if (Math.random() < .09) spawn();
      raf = requestAnimationFrame(frame);
    }
  }

  resize();
  if (reduce) { link(); frame(); } else { frame(); }
  window.addEventListener("resize", () => { cancelAnimationFrame(raf); resize(); if (!reduce) frame(); else frame(); });
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) cancelAnimationFrame(raf); else if (!reduce) { cancelAnimationFrame(raf); frame(); }
  });
})();
