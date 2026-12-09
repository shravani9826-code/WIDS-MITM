// Client-side table filtering for Traffic, Alerts, and Nodes pages

function setupTableFilter(inputId, selectId, tableId, selectColIndex) {
  const input = document.getElementById(inputId);
  const select = document.getElementById(selectId);
  const table = document.getElementById(tableId);
  if (!table) return;

  function applyFilter() {
    const query = input ? input.value.trim().toLowerCase() : "";
    const selected = select ? select.value.trim().toLowerCase() : "";
    const rows = table.querySelectorAll("tbody tr");

    rows.forEach((row) => {
      const text = row.textContent.toLowerCase();
      const matchesText = !query || text.includes(query);
      let matchesSelect = true;
      if (selected && selectColIndex !== null && row.cells[selectColIndex]) {
        matchesSelect = row.cells[selectColIndex].textContent.trim().toLowerCase().includes(selected);
      }
      row.style.display = matchesText && matchesSelect ? "" : "none";
    });
  }

  if (input) input.addEventListener("input", applyFilter);
  if (select) select.addEventListener("change", applyFilter);
}

document.addEventListener("DOMContentLoaded", () => {
  setupTableFilter("trafficSearch", "trafficClassFilter", "trafficTable", 7);
  setupTableFilter("alertSearch", "alertSeverityFilter", "alertsTable", 7);
  setupTableFilter("nodeSearch", "nodeCategoryFilter", "nodesTable", 1);
});
