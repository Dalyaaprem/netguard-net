document.addEventListener("DOMContentLoaded", () => {
  const $ = id => document.getElementById(id);
  const form = $("analysisForm"), fileInput = $("file"), dz = $("dropzone");
  const chip = $("fileChip"), toast = $("toast"), overlay = $("overlay"), term = $("term");
  let toastTimer;

  function showToast(msg) {
    $("toastMsg").textContent = msg;
    toast.classList.add("show");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => toast.classList.remove("show"), 9000);
  }
  $("toastClose").addEventListener("click", () => toast.classList.remove("show"));

  // server-side error passed through the template
  const err = document.body.dataset.error;
  if (err) {
    showToast(err);
    document.getElementById("analyze").scrollIntoView();
    history.replaceState(null, "", location.pathname + "#analyze");
  }

  function fmtSize(b) {
    return b > 1e9 ? (b / 1e9).toFixed(2) + " GB" : b > 1e6 ? (b / 1e6).toFixed(1) + " MB" : Math.max(1, Math.round(b / 1e3)) + " KB";
  }
  function setFile(file) {
    if (!file) return;
    if (!file.name.toLowerCase().endsWith(".csv")) {
      fileInput.value = ""; showToast("Only .csv files are supported. Choose a CICIDS2017 flow file.");
      return;
    }
    $("fileName").textContent = file.name;
    $("fileSize").textContent = fmtSize(file.size);
    $("dropTitle").textContent = "File ready";
    $("dropHint").textContent = "Choose a model below and run the scan.";
    chip.hidden = false; dz.classList.add("has-file");
  }
  function clearFile() {
    fileInput.value = ""; chip.hidden = true; dz.classList.remove("has-file");
    $("dropTitle").textContent = "Drop a CSV file here";
    $("dropHint").innerHTML = "or <u>browse your computer</u>. Files up to 300&nbsp;MB are fine, large files are sampled automatically.";
  }
  fileInput.addEventListener("change", () => setFile(fileInput.files[0]));
  $("removeFile").addEventListener("click", e => { e.preventDefault(); e.stopPropagation(); clearFile(); });
  fileInput.addEventListener("click", e => e.stopPropagation());
  ["dragenter", "dragover"].forEach(ev => dz.addEventListener(ev, e => { e.preventDefault(); dz.classList.add("drag"); }));
  ["dragleave", "drop"].forEach(ev => dz.addEventListener(ev, e => { e.preventDefault(); dz.classList.remove("drag"); }));
  dz.addEventListener("drop", e => {
    const f = e.dataTransfer.files[0];
    if (!f) return;
    const dt = new DataTransfer(); dt.items.add(f); fileInput.files = dt.files; setFile(f);
  });
  dz.addEventListener("keydown", e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); fileInput.click(); } });

  // overlay with a progress log while the server works
  const steps = [
    "Reading CSV in chunks", "Sampling large files", "Aligning 78 CICIDS2017 features",
    "Removing missing and infinite values", "Scaling features for distance models",
    "Running the classifier", "Scoring prediction confidence", "Grouping attacks by family", "Building your report"
  ];
  let stepTimer;
  function startOverlay() {
    overlay.classList.add("show"); overlay.setAttribute("aria-hidden", "false");
    term.innerHTML = ""; let i = 0;
    const push = () => {
      const d = document.createElement("div"); d.textContent = steps[Math.min(i++, steps.length - 1)];
      term.appendChild(d); while (term.children.length > 5) term.removeChild(term.firstChild);
    };
    push(); stepTimer = setInterval(push, 900);
  }
  window.addEventListener("pageshow", () => { overlay.classList.remove("show"); clearInterval(stepTimer); });

  form.addEventListener("submit", e => {
    const isDemo = e.submitter && e.submitter.getAttribute("formaction") && e.submitter.getAttribute("formaction").includes("demo");
    if (!isDemo && !fileInput.files.length) {
      e.preventDefault(); showToast("Choose a CSV file first, or use the demo data.");
      dz.focus(); dz.scrollIntoView({ block: "center", behavior: "smooth" }); return;
    }
    startOverlay();
  });

  // count-up numbers
  const fmt = (el, v) => {
    const f = el.dataset.format, pre = el.dataset.prefix || "";
    el.textContent = pre + (f === "compact" ? (v / 1e6).toFixed(2) + "M" : Math.round(v).toLocaleString());
  };
  const io = new IntersectionObserver(entries => entries.forEach(en => {
    if (!en.isIntersecting) return; io.unobserve(en.target);
    const el = en.target, to = Number(el.dataset.to), t0 = performance.now();
    const tick = t => { const p = Math.min(1, (t - t0) / 1300); fmt(el, to * (1 - Math.pow(1 - p, 3))); if (p < 1) requestAnimationFrame(tick); };
    requestAnimationFrame(tick);
  }), { threshold: .4 });
  document.querySelectorAll(".count").forEach(el => io.observe(el));

  const io2 = new IntersectionObserver(entries => entries.forEach(en => {
    if (en.isIntersecting) { en.target.style.width = en.target.dataset.w + "%"; io2.unobserve(en.target); }
  }), { threshold: .3 });
  document.querySelectorAll(".meter-track i").forEach(el => io2.observe(el));
});
