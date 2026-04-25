function parseEmail(text) {
  let subject = "";
  let body = text;

  const subjectMatch = text.match(/^Subject:\s*(.+)$/im);
  if (subjectMatch) {
    subject = subjectMatch[1].trim();
    body = text.replace(/^Subject:\s*.+$/im, "").trim();
  }

  body = body.replace(/^From:\s*.+$/im, "").trim();
  body = body.replace(/^To:\s*.+$/im, "").trim();
  body = body.replace(/^Date:\s*.+$/im, "").trim();
  body = body.replace(/^Cc:\s*.+$/im, "").trim();
  body = body.replace(/^\s+/, "");

  return { subject, body };
}

function animateNumber(el, target) {
  const duration = 800;
  const start = Number.parseInt(el.textContent, 10) || 0;
  const range = target - start;
  const startTime = performance.now();

  function step(now) {
    const elapsed = now - startTime;
    const progress = Math.min(elapsed / duration, 1);
    const ease = 1 - Math.pow(1 - progress, 3);
    el.textContent = Math.round(start + range * ease);
    if (progress < 1) {
      requestAnimationFrame(step);
    }
  }

  requestAnimationFrame(step);
}

function escapeHtml(text) {
  const div = document.createElement("div");
  div.textContent = text;
  return div.innerHTML;
}

function activateTab(tabBtns, tabContents, target) {
  tabBtns.forEach((btn) => btn.classList.remove("active"));
  tabContents.forEach((content) => content.classList.add("hidden"));

  const activeBtn = document.querySelector(`[data-tab="${target}"]`);
  const activeTab = document.getElementById(`tab-${target}`);

  if (activeBtn) {
    activeBtn.classList.add("active");
  }
  if (activeTab) {
    activeTab.classList.remove("hidden");
  }
}

function showToast(message, type) {
  const existing = document.querySelector(".toast");
  if (existing) {
    existing.remove();
  }

  const colors = {
    warning: "#fbbf24",
    error: "#fca5a5",
    success: "#86efac",
  };

  const icons = {
    warning: "&#9888;",
    error: "&#10060;",
    success: "&#10004;",
  };

  const toast = document.createElement("div");
  toast.className = "toast";
  toast.innerHTML = `
            <span class="toast-icon" style="color:${colors[type]}">${icons[type]}</span>
            <span class="toast-msg">${message}</span>
        `;

  document.body.appendChild(toast);
  setTimeout(() => {
    toast.style.opacity = "0";
    toast.style.transform = "translateY(-10px)";
    toast.style.transition = "all 0.25s ease";
    setTimeout(() => toast.remove(), 250);
  }, 2800);
}

function setLoading(analyzeBtn, loading) {
  const text = analyzeBtn.querySelector(".btn-text");
  const loader = analyzeBtn.querySelector(".btn-loader");

  text.classList.toggle("hidden", loading);
  loader.classList.toggle("hidden", !loading);
  analyzeBtn.disabled = loading;
}

function renderResult(data) {
  const banner = document.getElementById("verdictBanner");
  const icon = document.getElementById("verdictIcon");
  const text = document.getElementById("verdictText");
  const score = document.getElementById("scoreDisplay");

  banner.className = `verdict-banner ${data.verdict_class}`;

  const icons = {
    clean: "&#10003;",
    "probably-clean": "&#10003;",
    suspicious: "&#9888;",
    "likely-spam": "&#10071;",
    spam: "&#10060;",
  };

  icon.innerHTML = icons[data.verdict_class] || "&#10003;";
  text.textContent = data.verdict;
  animateNumber(score, data.score);

  const maxArc = 251.3;
  const offset = maxArc - (maxArc * data.score) / 100;
  document.getElementById("gaugeFill").style.strokeDashoffset = offset;

  document.getElementById("statWords").textContent = data.word_count;
  document.getElementById("statLinks").textContent = data.link_count;
  document.getElementById("statSubj").textContent = data.subject_length;
  document.getElementById("statBody").textContent = data.body_length;

  const list = document.getElementById("findingsList");
  list.innerHTML = "";

  if (!data.findings || data.findings.length === 0) {
    list.innerHTML = `
                <li class="safe">
                    <span class="finding-dot safe"></span>
                    <span class="finding-text">No suspicious patterns found.</span>
                    <span class="finding-pts safe">0</span>
                </li>
            `;
    return;
  }

  data.findings.forEach(([msg, pts]) => {
    const li = document.createElement("li");
    const isRisk = pts > 0;
    li.className = isRisk ? "risk" : "safe";
    li.innerHTML = `
                    <span class="finding-dot ${isRisk ? "risk" : "safe"}"></span>
                    <span class="finding-text">${escapeHtml(msg)}</span>
                    <span class="finding-pts ${isRisk ? "risk" : "safe"}">${isRisk ? "+" : ""}${pts}</span>
                `;
    list.appendChild(li);
  });
}

function applySample(ui, sample) {
  ui.fullEmailIn.value = `Subject: ${sample.subject}\n\n${sample.body}`;
  ui.subjectIn.value = sample.subject;
  ui.bodyIn.value = sample.body;
  ui.emailCounter.textContent = `${ui.fullEmailIn.value.length} chars`;
  ui.charCounter.textContent = `${sample.body.length} chars`;

  activateTab(ui.tabBtns, ui.tabContents, "input");
  document.getElementById("analyze").scrollIntoView({ behavior: "smooth" });
  showToast("Sample loaded! Click Analyze.", "success");
}

function createSampleCard(sample, ui) {
  const card = document.createElement("div");
  card.className = "sample-card";
  card.innerHTML = `
                    <div class="sample-top">
                        <h4>${escapeHtml(sample.name)}</h4>
                        <span class="sample-badge ${sample.verdict_class}">${sample.verdict}</span>
                    </div>
                    <div class="sample-score ${sample.verdict_class}">${sample.score}% spam probability</div>
                    <div class="sample-desc">${escapeHtml(sample.subject)}</div>
                `;
  card.addEventListener("click", () => applySample(ui, sample));
  return card;
}

async function loadSamples(ui) {
  try {
    const res = await fetch("/api/analyze-samples");
    if (!res.ok) {
      throw new Error("Failed");
    }

    const samples = await res.json();
    ui.samplesGrid.innerHTML = "";
    samples.forEach((sample) => {
      ui.samplesGrid.appendChild(createSampleCard(sample, ui));
    });
  } catch (err) {
    console.error("Samples load failed:", err);
  }
}

document.addEventListener("DOMContentLoaded", () => {
  const ui = {
    form: document.getElementById("spamForm"),
    analyzeBtn: document.getElementById("analyzeBtn"),
    fullEmailIn: document.getElementById("fullEmail"),
    subjectIn: document.getElementById("subject"),
    bodyIn: document.getElementById("body"),
    emailCounter: document.getElementById("emailCounter"),
    charCounter: document.getElementById("charCounter"),
    samplesGrid: document.getElementById("samplesGrid"),
    tabBtns: document.querySelectorAll(".tab-btn"),
    tabContents: document.querySelectorAll(".tab-content"),
  };

  ui.tabBtns.forEach((btn) => {
    btn.addEventListener("click", () => {
      activateTab(ui.tabBtns, ui.tabContents, btn.dataset.tab);
    });
  });

  ui.fullEmailIn.addEventListener("input", () => {
    const text = ui.fullEmailIn.value;
    ui.emailCounter.textContent = `${text.length} chars`;

    const parsed = parseEmail(text);
    if (parsed.subject) {
      ui.subjectIn.value = parsed.subject;
    }
    if (parsed.body) {
      ui.bodyIn.value = parsed.body;
      ui.charCounter.textContent = `${parsed.body.length} chars`;
    }
  });

  ui.bodyIn.addEventListener("input", () => {
    ui.charCounter.textContent = `${ui.bodyIn.value.length} chars`;
  });

  ui.form.addEventListener("submit", async (event) => {
    event.preventDefault();

    let subject = ui.subjectIn.value.trim();
    let body = ui.bodyIn.value.trim();
    const fullText = ui.fullEmailIn.value.trim();

    if (fullText && !subject && !body) {
      const parsed = parseEmail(fullText);
      subject = parsed.subject;
      body = parsed.body;
    }

    if (!subject && !body) {
      showToast("Please paste an email or enter subject/body", "warning");
      return;
    }

    setLoading(ui.analyzeBtn, true);

    try {
      const res = await fetch("/api/check", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ subject, body }),
      });

      if (!res.ok) {
        throw new Error("Request failed");
      }

      const data = await res.json();
      renderResult(data);
      activateTab(ui.tabBtns, ui.tabContents, "result");
    } catch (err) {
      showToast("Analysis failed. Try again.", "error");
      console.error(err);
    } finally {
      setLoading(ui.analyzeBtn, false);
    }
  });

  loadSamples(ui);
});
