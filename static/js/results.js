document.addEventListener("DOMContentLoaded", () => {
  const S = JSON.parse(document.getElementById("summaryData").textContent);
  const id = document.body.dataset.analysisId;
  const $ = x => document.getElementById(x);
  const css = n => getComputedStyle(document.documentElement).getPropertyValue(n).trim();
  const GOOD = css("--good"), BAD = css("--bad"), CYAN = css("--cyan"), DIM = "#8b9cba", GRID = "rgba(138,163,214,.12)";
  const n = v => Number(v).toLocaleString();

  // gauge
  const gf = $("gaugeFill");
  if (gf) requestAnimationFrame(() => setTimeout(() => {
    gf.style.strokeDashoffset = 100 - Math.max(S.attack_percentage > 0 ? 2 : 0, Math.min(100, S.attack_percentage));
  }, 150));
  document.querySelectorAll(".rate-track i").forEach(el => setTimeout(() => el.style.width = el.dataset.w + "%", 200));

  // charts
  if (window.Chart) {
    Chart.defaults.color = DIM; Chart.defaults.font.family = '"IBM Plex Sans", system-ui, sans-serif';
    const tip = { backgroundColor: "#0b1323", borderColor: "rgba(138,163,214,.3)", borderWidth: 1, padding: 11, titleColor: "#e9effd", bodyColor: "#c5d2ea" };
    const axes = { x: { grid: { display: false }, ticks: { color: DIM } }, y: { grid: { color: GRID }, ticks: { color: DIM, precision: 0 }, beginAtZero: true } };

    new Chart($("donutChart"), {
      type: "doughnut",
      data: { labels: ["Benign", "Attack"], datasets: [{ data: [S.benign_records, S.attack_records], backgroundColor: [GOOD, BAD], borderWidth: 0, hoverOffset: 6 }] },
      options: { cutout: "74%", maintainAspectRatio: false, plugins: { legend: { display: false }, tooltip: { ...tip, callbacks: { label: c => ` ${c.label}: ${n(c.parsed)}` } } } }
    });

    const segs = S.timeline.benign.length;
    new Chart($("timelineChart"), {
      type: "bar",
      data: { labels: S.timeline.benign.map((_, i) => `${i + 1}/${segs}`),
        datasets: [{ label: "Benign", data: S.timeline.benign, backgroundColor: "rgba(52,211,153,.75)", borderRadius: 3 },
                   { label: "Attack", data: S.timeline.attack, backgroundColor: "rgba(251,75,106,.9)", borderRadius: 3 }] },
      options: { maintainAspectRatio: false, interaction: { mode: "index", intersect: false },
        scales: { x: { ...axes.x, stacked: true, ticks: { display: false } }, y: { ...axes.y, stacked: true } },
        plugins: { legend: { position: "top", align: "end", labels: { boxWidth: 10, boxHeight: 10, usePointStyle: true } }, tooltip: { ...tip, callbacks: { title: i => `Segment ${i[0].label} of the file` } } } }
    });

    if ($("portsChart")) new Chart($("portsChart"), {
      type: "bar",
      data: { labels: S.top_ports.map(p => `${p.service} :${p.port}`), datasets: [{ data: S.top_ports.map(p => p.count), backgroundColor: "rgba(251,75,106,.85)", borderRadius: 6, barThickness: 18 }] },
      options: { indexAxis: "y", maintainAspectRatio: false, scales: { x: axes.y, y: { grid: { display: false }, ticks: { color: "#c5d2ea" } } },
        plugins: { legend: { display: false }, tooltip: { ...tip, callbacks: { label: c => ` ${n(c.parsed.x)} flagged flows` } } } }
    });

    new Chart($("confChart"), {
      type: "bar",
      data: { labels: S.conf_hist.labels.map(l => l + "%"), datasets: [
        { label: "Benign", data: S.conf_hist.benign, backgroundColor: "rgba(52,211,153,.8)", borderRadius: 4 },
        { label: "Attack", data: S.conf_hist.attack, backgroundColor: "rgba(251,75,106,.85)", borderRadius: 4 }] },
      options: { maintainAspectRatio: false, scales: axes, interaction: { mode: "index", intersect: false },
        plugins: { legend: { position: "top", align: "end", labels: { boxWidth: 10, boxHeight: 10, usePointStyle: true } }, tooltip: tip } }
    });
  }

  // records table
  const body = $("recBody"), pageInfo = $("pageInfo"), pageNum = $("pageNum"), prev = $("prev"), next = $("next");
  let filter = "ALL", page = 1, pages = 1, sort = "row", timer;
  const esc = v => String(v).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const ico = name => `<svg class="ic"><use href="#${name}"/></svg>`;
  const dur = us => us >= 1e6 ? (us / 1e6).toFixed(2) + " s" : us >= 1e3 ? (us / 1e3).toFixed(1) + " ms" : Math.round(us) + " µs";
  const confColor = (atk, c) => atk ? BAD : GOOD;

  async function load() {
    const q = new URLSearchParams({ filter, search: $("search").value.trim(), page, sort });
    try {
      const res = await fetch(`/api/predictions/${encodeURIComponent(id)}?${q}`);
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Could not load records.");
      pages = data.total_pages; page = data.current_page;
      if (!data.records.length) {
        body.innerHTML = `<tr><td colspan="8" class="empty-cell">No flows match this view. Try another filter or search term.</td></tr>`;
      } else {
        body.innerHTML = data.records.map(r => {
          const atk = r.prediction === "ATTACK";
          const truth = r.true_label === null ? "" :
            `<td class="truth ${r.correct ? "" : "wrong"}">${esc(r.true_label)}${r.correct ? "" : ico("i-alert")}</td>`;
          return `<tr data-row="${r.record_number}" tabindex="0">
            <td class="rid">#${n(r.record_number)}</td>
            <td><span class="verdict ${atk ? "atk" : "ben"}"><i></i>${r.prediction}</span></td>
            <td><div class="cbar"><span><i style="width:${r.confidence}%;background:${confColor(atk)}"></i></span><b>${r.confidence}%</b></div></td>
            <td class="svc">${esc(r.service)}<small>:${r.port}</small></td>
            <td class="num mono">${n(r.fwd_packets)} / ${n(r.bwd_packets)}</td>
            <td class="num mono">${dur(r.duration)}</td>${truth}
            <td class="chev">${ico("i-arrow")}</td></tr>`;
        }).join("");
      }
      const from = data.total_records ? (page - 1) * data.per_page + 1 : 0;
      pageInfo.textContent = `Showing ${n(from)}-${n(Math.min(page * data.per_page, data.total_records))} of ${n(data.total_records)} flows`;
      pageNum.textContent = `${page} / ${pages}`;
      prev.disabled = page <= 1; next.disabled = page >= pages;
      $("exportLink").href = `/api/predictions/${id}/export?filter=${filter === "MISMATCH" ? "MISMATCH" : filter}`;
    } catch (e) {
      body.innerHTML = `<tr><td colspan="8" class="empty-cell">${esc(e.message)} <a href="/" style="color:var(--cyan)">Start a new scan</a></td></tr>`;
      pageInfo.textContent = "Unable to load flows"; prev.disabled = next.disabled = true;
    }
  }

  document.querySelectorAll(".seg button").forEach(b => b.addEventListener("click", () => {
    document.querySelectorAll(".seg button").forEach(x => x.classList.remove("active"));
    b.classList.add("active"); filter = b.dataset.filter; page = 1; load();
  }));
  $("search").addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(() => { page = 1; load(); }, 250); });
  $("sort").addEventListener("change", e => { sort = e.target.value; page = 1; load(); });
  prev.addEventListener("click", () => { if (page > 1) { page--; load(); } });
  next.addEventListener("click", () => { if (page < pages) { page++; load(); } });

  // detail drawer
  const drawer = $("drawer"), scrim = $("scrim");
  function closeDrawer() { drawer.classList.remove("show"); scrim.classList.remove("show"); drawer.setAttribute("aria-hidden", "true"); }
  $("dClose").addEventListener("click", closeDrawer); scrim.addEventListener("click", closeDrawer);
  document.addEventListener("keydown", e => { if (e.key === "Escape") closeDrawer(); });

  async function openRecord(row) {
    const res = await fetch(`/api/predictions/${id}/record/${row}`);
    if (!res.ok) return;
    const r = await res.json(), d = r.details, atk = r.prediction === "ATTACK";
    $("dRow").textContent = `Flow #${n(r.record_number)}`;
    $("dTitle").textContent = `${r.service} on port ${r.port}`;
    const flags = [["SYN", d["SYN Flag Count"]], ["ACK", d["ACK Flag Count"]], ["RST", d["RST Flag Count"]], ["FIN", d["FIN Flag Count"]], ["PSH", d["PSH Flag Count"]]]
      .map(([k, v]) => `<span class="flag ${v > 0 ? "on" : ""}">${k} ${n(v)}</span>`).join("");
    const cell = (k, v) => `<div><span>${k}</span><b>${v}</b></div>`;
    const votes = Object.keys(r.votes || {}).length
      ? `<div class="d-section">Model votes</div><div class="votes">${["RF","KNN","SVM"].filter(k => r.votes[k]).map(k => [k, r.votes[k]]).map(([k, v]) => `<div><span>${k}</span><b class="${v === "ATTACK" ? "atk" : "ben"}">${v}</b></div>`).join("")}</div>` : "";
    const truth = r.true_label === null ? "" :
      `<div class="d-section">Ground truth</div><div class="d-grid">${cell("Label in file", esc(r.true_label))}${cell("Prediction was", r.correct ? "Correct" : "Wrong")}</div>`;
    $("dBody").innerHTML = `
      <div class="d-verdict ${atk ? "atk" : "ben"}">${ico(atk ? "i-shield-alert" : "i-shield-check")}
        <div><strong>${r.prediction}</strong><span>${r.confidence}% confidence</span></div></div>
      ${votes}${truth}
      <div class="d-section">Traffic profile</div>
      <div class="d-grid">
        ${cell("Duration", dur(d["Flow Duration"]))}${cell("Fwd packets", n(d["Total Fwd Packets"]))}
        ${cell("Bwd packets", n(d["Total Backward Packets"]))}${cell("Avg packet size", d["Average Packet Size"].toFixed(1) + " B")}
        ${cell("Bytes / sec", n(Math.round(d["Flow Bytes/s"])))}${cell("Packets / sec", n(Math.round(d["Flow Packets/s"])))}
        ${cell("Init window (fwd)", n(d["Init_Win_bytes_forward"]))}${cell("Init window (bwd)", n(d["Init_Win_bytes_backward"]))}
      </div>
      <div class="d-section">TCP flags seen</div><div class="flagbar">${flags}</div>`;
    drawer.classList.add("show"); scrim.classList.add("show"); drawer.setAttribute("aria-hidden", "false");
  }
  body.addEventListener("click", e => { const tr = e.target.closest("tr[data-row]"); if (tr) openRecord(tr.dataset.row); });
  body.addEventListener("keydown", e => { if (e.key === "Enter") { const tr = e.target.closest("tr[data-row]"); if (tr) openRecord(tr.dataset.row); } });

  load();
});
