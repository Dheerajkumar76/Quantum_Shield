/**
 * QuantumShield Interactive SVG Chart Library
 * Renders high-performance, dark-theme SVG charts for latency, throughput, and artifact sizes.
 */

const QSCharts = {
  renderBarChart: function(containerId, data, options = {}) {
    const container = document.getElementById(containerId);
    if (!container) return;

    const width = options.width || 600;
    const height = options.height || 220;
    const padding = { top: 25, right: 30, bottom: 40, left: 60 };

    const chartWidth = width - padding.left - padding.right;
    const chartHeight = height - padding.top - padding.bottom;

    // Find max value
    const maxValue = Math.max(...data.map(d => d.value), 0.001) * 1.15;

    // Build SVG
    let svg = `<svg viewBox="0 0 ${width} ${height}" class="chart-svg" preserveAspectRatio="xMidYMid meet">`;

    // Horizontal grid lines
    const gridSteps = 4;
    for (let i = 0; i <= gridSteps; i++) {
      const yVal = (maxValue / gridSteps) * i;
      const yPos = padding.top + chartHeight - (chartHeight / gridSteps) * i;

      svg += `<line x1="${padding.left}" y1="${yPos}" x2="${width - padding.right}" y2="${yPos}" stroke="rgba(255,255,255,0.06)" stroke-dasharray="3,3" />`;
      svg += `<text x="${padding.left - 8}" y="${yPos + 4}" fill="#64748b" font-family="'JetBrains Mono', monospace" font-size="10" text-anchor="end">${yVal.toFixed(yVal < 1 ? 2 : 1)}</text>`;
    }

    // Y Axis unit label
    if (options.yLabel) {
      svg += `<text x="${padding.left}" y="${padding.top - 10}" fill="#94a3b8" font-size="11" font-weight="600">${options.yLabel}</text>`;
    }

    // Bars
    const groupCount = data.length;
    const barWidth = Math.min(48, (chartWidth / groupCount) * 0.55);
    const groupSpacing = chartWidth / groupCount;

    data.forEach((item, index) => {
      const x = padding.left + index * groupSpacing + (groupSpacing - barWidth) / 2;
      const bHeight = (item.value / maxValue) * chartHeight;
      const y = padding.top + chartHeight - bHeight;

      const color = item.color || '#00f2fe';

      // Bar with subtle gradient and rounded top
      svg += `
        <g class="chart-bar-group" data-label="${item.label}" data-val="${item.value}">
          <rect x="${x}" y="${y}" width="${barWidth}" height="${bHeight}" fill="${color}" rx="4" ry="4" opacity="0.85">
            <title>${item.label}: ${item.value} ${options.unit || ''}</title>
          </rect>
          <text x="${x + barWidth / 2}" y="${y - 6}" fill="#e2e8f0" font-family="'JetBrains Mono', monospace" font-size="11" font-weight="600" text-anchor="middle">
            ${item.value}
          </text>
          <text x="${x + barWidth / 2}" y="${height - 14}" fill="#94a3b8" font-size="11" font-weight="500" text-anchor="middle">
            ${item.label}
          </text>
        </g>
      `;
    });

    svg += '</svg>';
    container.innerHTML = svg;
  },

  renderGroupedBarChart: function(containerId, series, categories, options = {}) {
    const container = document.getElementById(containerId);
    if (!container) return;

    const width = options.width || 700;
    const height = options.height || 240;
    const padding = { top: 35, right: 30, bottom: 45, left: 65 };

    const chartWidth = width - padding.left - padding.right;
    const chartHeight = height - padding.top - padding.bottom;

    // Find max value across all series
    let allValues = [];
    series.forEach(s => s.values.forEach(v => allValues.push(v)));
    const maxValue = Math.max(...allValues, 0.01) * 1.18;

    let svg = `<svg viewBox="0 0 ${width} ${height}" class="chart-svg" preserveAspectRatio="xMidYMid meet">`;

    // Legend
    let legendX = padding.left;
    series.forEach(s => {
      svg += `
        <rect x="${legendX}" y="10" width="10" height="10" fill="${s.color}" rx="2" />
        <text x="${legendX + 14}" y="19" fill="#cbd5e1" font-size="11" font-weight="600">${s.name}</text>
      `;
      legendX += (s.name.length * 7) + 40;
    });

    // Grid lines
    for (let i = 0; i <= 4; i++) {
      const yVal = (maxValue / 4) * i;
      const yPos = padding.top + chartHeight - (chartHeight / 4) * i;
      svg += `<line x1="${padding.left}" y1="${yPos}" x2="${width - padding.right}" y2="${yPos}" stroke="rgba(255,255,255,0.06)" stroke-dasharray="3,3" />`;
      svg += `<text x="${padding.left - 8}" y="${yPos + 4}" fill="#64748b" font-family="'JetBrains Mono', monospace" font-size="10" text-anchor="end">${yVal.toFixed(yVal < 1 ? 2 : 1)}</text>`;
    }

    const catWidth = chartWidth / categories.length;
    const barWidth = Math.min(22, (catWidth * 0.7) / series.length);

    categories.forEach((cat, cIdx) => {
      const catCenterX = padding.left + cIdx * catWidth + catWidth / 2;
      const groupStartX = catCenterX - (series.length * barWidth) / 2;

      series.forEach((s, sIdx) => {
        const val = s.values[cIdx] || 0;
        const bHeight = (val / maxValue) * chartHeight;
        const x = groupStartX + sIdx * barWidth;
        const y = padding.top + chartHeight - bHeight;

        svg += `
          <rect x="${x}" y="${y}" width="${barWidth - 2}" height="${bHeight}" fill="${s.color}" rx="2" opacity="0.9">
            <title>${cat} - ${s.name}: ${val} ${options.unit || ''}</title>
          </rect>
        `;
      });

      // Category label
      svg += `<text x="${catCenterX}" y="${height - 16}" fill="#94a3b8" font-size="11" text-anchor="middle">${cat}</text>`;
    });

    svg += '</svg>';
    container.innerHTML = svg;
  }
};
