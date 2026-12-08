let trafficChartInstance = null;
let attackChartInstance = null;

function fmtNum(n) {
  return Number(n).toLocaleString();
}

function fmtPct(n) {
  return (Number(n) * 100).toFixed(2) + "%";
}

async function loadDashboard() {
  const errBanner = document.getElementById("errorBanner");
  errBanner.classList.add("hidden");

  try {
    const res = await fetch("/api/dashboard-data");
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.error || "Failed to load dashboard data");
    }

    // KPIs
    document.getElementById("totalIncoming").textContent = fmtNum(data.total_incoming);
    document.getElementById("splitInfo").textContent =
      `Train: ${fmtNum(data.train_count)} | Test: ${fmtNum(data.test_count)}`;
    document.getElementById("normalCount").textContent = fmtNum(data.normal_predictions);
    document.getElementById("anomalyCount").textContent = fmtNum(data.anomaly_predictions);
    document.getElementById("rfF1").textContent = fmtPct(data.random_forest.f1_weighted);
    document.getElementById("isoF1Sub").textContent =
      `Isolation Forest F1: ${fmtPct(data.isolation_forest.f1_score)}`;

    // Isolation Forest Metrics & Confusion Matrix
    document.getElementById("isoPrecision").textContent = fmtPct(data.isolation_forest.precision);
    document.getElementById("isoRecall").textContent = fmtPct(data.isolation_forest.recall);
    document.getElementById("isoF1").textContent = fmtPct(data.isolation_forest.f1_score);

    const cm = data.isolation_forest.confusion_matrix;
    const cmBody = document.querySelector("#isoCmTable tbody");
    cmBody.innerHTML = `
      <tr><th>Normal (0)</th><td>${fmtNum(cm[0][0])}</td><td>${fmtNum(cm[0][1])}</td></tr>
      <tr><th>Anomaly (1)</th><td>${fmtNum(cm[1][0])}</td><td>${fmtNum(cm[1][1])}</td></tr>
    `;

    // Random Forest Metrics
    document.getElementById("rfPrecision").textContent = fmtPct(data.random_forest.precision_weighted);
    document.getElementById("rfRecall").textContent = fmtPct(data.random_forest.recall_weighted);
    document.getElementById("rfF1Card").textContent = fmtPct(data.random_forest.f1_weighted);

    // Attack Details Table
    const report = data.random_forest.classification_report;
    const tbody = document.querySelector("#attackTable tbody");
    tbody.innerHTML = "";
    Object.entries(report).forEach(([label, metrics]) => {
      if (["accuracy", "macro avg", "weighted avg"].includes(label)) return;
      const tr = document.createElement("tr");
      tr.innerHTML = `
        <td>${label}</td>
        <td>${fmtPct(metrics.precision)}</td>
        <td>${fmtPct(metrics.recall)}</td>
        <td>${fmtPct(metrics["f1-score"])}</td>
        <td>${fmtNum(metrics.support)}</td>
      `;
      tbody.appendChild(tr);
    });

    // Traffic Doughnut Chart
    if (trafficChartInstance) trafficChartInstance.destroy();
    trafficChartInstance = new Chart(document.getElementById("trafficChart"), {
      type: "doughnut",
      data: {
        labels: ["Normal (1)", "Anomaly (-1)"],
        datasets: [{
          data: [data.normal_predictions, data.anomaly_predictions],
          backgroundColor: ["#22c55e", "#ef4444"],
          borderWidth: 0
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { labels: { color: "#f1f5f9" } } }
      }
    });

    // Attack Distribution Bar Chart
    const attackEntries = Object.entries(data.attack_distribution || {});
    if (attackChartInstance) attackChartInstance.destroy();
    attackChartInstance = new Chart(document.getElementById("attackChart"), {
      type: "bar",
      data: {
        labels: attackEntries.map(([k]) => k),
        datasets: [{
          label: "Test Records",
          data: attackEntries.map(([, v]) => v),
          backgroundColor: "#38bdf8"
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          x: { ticks: { color: "#94a3b8" }, grid: { color: "#334155" } },
          y: { ticks: { color: "#94a3b8" }, grid: { color: "#334155" } }
        }
      }
    });
  } catch (err) {
    errBanner.textContent = err.message;
    errBanner.classList.remove("hidden");
  }
}

document.getElementById("refreshBtn").addEventListener("click", loadDashboard);
loadDashboard();
