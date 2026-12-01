document.addEventListener('DOMContentLoaded', () => {
  const socket = io();

  const headerClientsCount = document.getElementById('header-clients-count');
  const headerActiveMode = document.getElementById('header-active-mode');
  const headerActiveCrypto = document.getElementById('header-active-crypto');
  const clientBadge = document.getElementById('client-badge');
  const clientsList = document.getElementById('clients-list');
  const topoClient1 = document.getElementById('topo-client1');
  const topoClient2 = document.getElementById('topo-client2');

  // Sunucu Güç / Manuel Açma-Kapama Elemanları
  const tcpIndicator = document.getElementById('tcp-indicator');
  const tcpPortLabel = document.getElementById('tcp-port-label');
  const btnHeaderToggle = document.getElementById('btn-header-toggle');
  const headerToggleText = document.getElementById('header-toggle-text');
  const serverPowerBadge = document.getElementById('server-power-badge');
  const btnToggleServer = document.getElementById('btn-toggle-server');
  const toggleBtnText = document.getElementById('toggle-btn-text');

  const trafficStream = document.getElementById('traffic-stream');
  const terminalLogs = document.getElementById('terminal-logs');
  const btnClearTraffic = document.getElementById('btn-clear-traffic');

  const metricGenTime = document.getElementById('metric-gen-time');
  const metricProcTime = document.getElementById('metric-proc-time');
  const metricTotalTime = document.getElementById('metric-total-time');
  const metricPacketSize = document.getElementById('metric-packet-size');
  const metricsTableBody = document.getElementById('metrics-table-body');
  const btnExportCsv = document.getElementById('btn-export-csv');
  const serverFilesList = document.getElementById('server-files-list');
  const fileCountBadge = document.getElementById('file-count');

  let currentFilter = 'ALL';
  let allMetricsData = [];

  // SocketIO Dinleyicileri
  socket.on('connect', () => {
    appendLog('SYSTEM', 'Web Arayüzü sunucuya bağlandı.');
  });

  socket.on('state_update', (state) => {
    // Sunucu Güç Durumu
    if (state.tcp_active) {
      if (tcpIndicator) tcpIndicator.className = 'indicator online';
      if (tcpPortLabel) tcpPortLabel.textContent = `${state.tcp_port} (Açık)`;
      if (serverPowerBadge) {
        serverPowerBadge.textContent = 'Açık (Dinlemede)';
        serverPowerBadge.className = 'badge badge-success';
      }
      if (btnToggleServer) {
        btnToggleServer.className = 'btn btn-danger';
        btnToggleServer.innerHTML = `<i class="fa-solid fa-power-off"></i> <span>Sunucuyu Kapat (Durdur)</span>`;
      }
      if (btnHeaderToggle) {
        btnHeaderToggle.className = 'btn btn-sm btn-danger';
        btnHeaderToggle.innerHTML = `<i class="fa-solid fa-power-off"></i> <span>Sunucuyu Durdur</span>`;
      }
    } else {
      if (tcpIndicator) tcpIndicator.className = 'indicator offline';
      if (tcpPortLabel) tcpPortLabel.textContent = 'Durduruldu (Kapalı)';
      if (serverPowerBadge) {
        serverPowerBadge.textContent = 'Kapalı';
        serverPowerBadge.className = 'badge badge-danger';
      }
      if (btnToggleServer) {
        btnToggleServer.className = 'btn btn-success';
        btnToggleServer.innerHTML = `<i class="fa-solid fa-play"></i> <span>Sunucuyu Başlat (Aç)</span>`;
      }
      if (btnHeaderToggle) {
        btnHeaderToggle.className = 'btn btn-sm btn-success';
        btnHeaderToggle.innerHTML = `<i class="fa-solid fa-play"></i> <span>Sunucuyu Başlat</span>`;
      }
    }

    // Üst Bar
    headerClientsCount.textContent = `${state.clients_count} / 2`;
    headerActiveMode.textContent = state.active_mode;
    headerActiveCrypto.textContent = state.active_crypto;
    clientBadge.textContent = `${state.clients_count} Aktif`;

    // Topoloji güncelle
    if (state.clients.length >= 1) {
      topoClient1.textContent = state.clients[0].name;
      topoClient1.classList.add('active');
    } else {
      topoClient1.textContent = 'İstemci 1';
      topoClient1.classList.remove('active');
    }

    if (state.clients.length >= 2) {
      topoClient2.textContent = state.clients[1].name;
      topoClient2.classList.add('active');
    } else {
      topoClient2.textContent = 'İstemci 2';
      topoClient2.classList.remove('active');
    }

    // İstemciler Listesi
    renderClients(state.clients);

    // Dosyalar Listesi
    renderFiles(state.files);

    // Metrikler
    if (state.metrics && state.metrics.length > 0) {
      allMetricsData = state.metrics;
      renderMetrics(state.metrics);
    }
  });

  socket.on('server_log', (log) => {
    appendLog(log.level, `[${log.time}] [${log.level}] ${log.message}`);
  });

  socket.on('traffic_item', (item) => {
    renderTrafficItem(item);
  });

  function renderClients(clients) {
    if (!clients || clients.length === 0) {
      clientsList.innerHTML = `
        <div class="empty-state">
          <i class="fa-solid fa-user-clock"></i>
          <p>Henüz istemci bağlanmadı.<br><small>İstemciler 12345 portundan bekleniyor...</small></p>
        </div>`;
      return;
    }

    clientsList.innerHTML = clients.map((c, idx) => `
      <div class="client-item">
        <div class="client-head">
          <span class="client-name"><i class="fa-solid fa-user"></i> ${escapeHtml(c.name)}</span>
          <span class="badge ${c.mode.includes('Güvenli') ? 'badge-success' : ''}">İstemci ${idx + 1}</span>
        </div>
        <div class="client-detail-row">
          <span>Soket Adresi:</span>
          <strong>${escapeHtml(c.addr)}</strong>
        </div>
        <div class="client-detail-row">
          <span>Mod:</span>
          <span>${escapeHtml(c.mode)}</span>
        </div>
        <div class="client-detail-row">
          <span>Yöntem:</span>
          <span>${escapeHtml(c.crypto)}</span>
        </div>
        <div class="client-detail-row">
          <span>AES-128 Key:</span>
          <span class="client-key-code">${escapeHtml(c.key_preview)}</span>
        </div>
        <div class="client-detail-row">
          <span>Paketler:</span>
          <span>Gelen: ${c.packets_in} &bull; İletilen: ${c.packets_out}</span>
        </div>
      </div>
    `).join('');
  }

  function renderFiles(files) {
    if (!files || files.length === 0) {
      serverFilesList.innerHTML = `<p class="empty-text">Henüz dosya iletilmedi.</p>`;
      fileCountBadge.textContent = "0 Dosya";
      return;
    }

    fileCountBadge.textContent = `${files.length} Dosya`;
    serverFilesList.innerHTML = files.map(f => `
      <div class="file-item">
        <div>
          <strong><i class="fa-solid fa-file-pdf text-danger"></i> ${escapeHtml(f.name)}</strong>
          <div style="font-size:10px; color:var(--text-muted);">${formatBytes(f.size)} &bull; ${f.mtime}</div>
        </div>
        <a href="/api/files/${encodeURIComponent(f.name)}" class="file-link" download>
          <i class="fa-solid fa-download"></i> İndir
        </a>
      </div>
    `).join('');
  }

  function renderTrafficItem(item) {
    // Stream welcome'ı kaldır
    const welcome = trafficStream.querySelector('.stream-welcome');
    if (welcome) welcome.remove();

    const div = document.createElement('div');
    div.className = 'traffic-packet';

    const isSecure = item.was_encrypted;
    const badgeHtml = isSecure 
      ? `<span class="secure-tag"><i class="fa-solid fa-lock"></i> Şifreli Alındı &bull; Çözüldü &bull; Yeniden Şifrelendi</span>`
      : `<span class="insecure-tag"><i class="fa-solid fa-lock-open"></i> Güvensiz Açık Veri</span>`;

    let contentHtml = '';
    if (item.type === 'text') {
      contentHtml = `<strong>Mesaj:</strong> ${escapeHtml(item.content)}`;
    } else if (item.type === 'file') {
      contentHtml = `<strong>PDF Dosyası Kaydedildi:</strong> <i class="fa-solid fa-file-pdf"></i> ${escapeHtml(item.filename)} (${formatBytes(item.file_size)})`;
    }

    div.innerHTML = `
      <div class="packet-header">
        <div class="packet-route">
          <span class="tag-sender"><i class="fa-solid fa-user"></i> ${escapeHtml(item.sender)}</span>
          <span class="tag-arrow"><i class="fa-solid fa-arrow-right"></i></span>
          <span class="tag-server"><i class="fa-solid fa-server"></i> Sunucu</span>
          <span class="tag-arrow"><i class="fa-solid fa-arrow-right"></i></span>
          <span class="tag-receiver"><i class="fa-solid fa-users"></i> Diğer İstemci</span>
        </div>
        <span style="color:var(--text-muted); font-size:11px;">${item.time}</span>
      </div>
      <div class="packet-body">
        ${contentHtml}
      </div>
      <div class="packet-meta">
        ${badgeHtml}
        <span>Gelen Paket: <strong>${item.raw_size} bayt</strong></span>
        <span>Çözülen Boyut: <strong>${item.payload_size || item.file_size} bayt</strong></span>
      </div>
    `;

    trafficStream.prepend(div);
    if (trafficStream.children.length > 50) {
      trafficStream.removeChild(trafficStream.lastChild);
    }
  }

  function renderMetrics(metrics) {
    if (!metrics || metrics.length === 0) return;
    const last = metrics[metrics.length - 1];

    metricGenTime.innerHTML = `${last.gen_time_ms} <small>ms</small>`;
    metricProcTime.innerHTML = `${last.process_time_ms} <small>ms</small>`;
    metricTotalTime.innerHTML = `${last.total_handshake_ms} <small>ms</small>`;
    metricPacketSize.innerHTML = `${last.total_packet_bytes} <small>byte</small>`;

    metricsTableBody.innerHTML = metrics.slice(-10).reverse().map(m => `
      <tr>
        <td><strong>${escapeHtml(m.method)}</strong></td>
        <td>${escapeHtml(m.client)}</td>
        <td>${m.gen_time_ms} ms</td>
        <td><strong>${m.total_handshake_ms} ms</strong></td>
        <td>${m.total_packet_bytes} B</td>
      </tr>
    `).join('');
  }

  // ===== SEKME (TAB) YÖNETİMİ =====
  const navTabs = document.querySelectorAll('.nav-tab');
  const tabPanes = document.querySelectorAll('.tab-pane');

  navTabs.forEach(tab => {
    tab.addEventListener('click', () => {
      navTabs.forEach(t => t.classList.remove('active'));
      tabPanes.forEach(p => p.classList.remove('active'));

      tab.classList.add('active');
      const targetId = tab.dataset.tab;
      const targetPane = document.getElementById(targetId);
      if (targetPane) targetPane.classList.add('active');

      if (targetId === 'server-tab-manual-aes') {
        runServerAesComparison();
      }
    });
  });

  // ===== BENCHMARK & MANUEL AES (SERVER) =====
  const btnServerAutoBenchmark = document.getElementById('btn-server-auto-benchmark');
  const serverBenchmarkStatus = document.getElementById('server-benchmark-status');
  const btnServerCopyBenchmarkMd = document.getElementById('btn-server-copy-benchmark-md');
  const btnServerDownloadBenchmarkCsv = document.getElementById('btn-server-download-benchmark-csv');
  let serverBmResults = null;

  if (btnServerAutoBenchmark) {
    btnServerAutoBenchmark.addEventListener('click', async () => {
      btnServerAutoBenchmark.disabled = true;
      btnServerAutoBenchmark.innerHTML = `<i class="fa-solid fa-spinner fa-spin"></i> Ölçüm Yapılıyor...`;
      if (serverBenchmarkStatus) serverBenchmarkStatus.style.display = 'block';

      try {
        const resp = await fetch('/api/run_benchmark', { method: 'POST' });
        const data = await resp.json();
        if (data.success && data.results) {
          serverBmResults = data.results;
          const r = data.results;
          if (r["RSA-2048"]) {
            document.getElementById('s-bm-rsa-gen').textContent = `${r["RSA-2048"].average.gen_time_ms} ms`;
            document.getElementById('s-bm-rsa-exch').textContent = `${r["RSA-2048"].average.exchange_time_ms} ms`;
            document.getElementById('s-bm-rsa-pkt').textContent = `${r["RSA-2048"].average.packet_size_bytes} B`;
          }
          if (r["Diffie-Hellman 2048"]) {
            document.getElementById('s-bm-dh-gen').textContent = `${r["Diffie-Hellman 2048"].average.gen_time_ms} ms`;
            document.getElementById('s-bm-dh-exch').textContent = `${r["Diffie-Hellman 2048"].average.exchange_time_ms} ms`;
            document.getElementById('s-bm-dh-pkt').textContent = `${r["Diffie-Hellman 2048"].average.packet_size_bytes} B`;
          }
          if (r["ECC (ECDH)"]) {
            document.getElementById('s-bm-ecc-gen').textContent = `${r["ECC (ECDH)"].average.gen_time_ms} ms`;
            document.getElementById('s-bm-ecc-exch').textContent = `${r["ECC (ECDH)"].average.exchange_time_ms} ms`;
            document.getElementById('s-bm-ecc-pkt').textContent = `${r["ECC (ECDH)"].average.packet_size_bytes} B`;
          }
          if (r["Kyber (ML-KEM-768)"]) {
            document.getElementById('s-bm-kyber-gen').textContent = `${r["Kyber (ML-KEM-768)"].average.gen_time_ms} ms`;
            document.getElementById('s-bm-kyber-exch').textContent = `${r["Kyber (ML-KEM-768)"].average.exchange_time_ms} ms`;
            document.getElementById('s-bm-kyber-pkt').textContent = `${r["Kyber (ML-KEM-768)"].average.packet_size_bytes} B`;
          }
          if (serverBenchmarkStatus) serverBenchmarkStatus.style.display = 'none';
        }
      } catch (err) {
        alert("Benchmark hatası: " + err);
        if (serverBenchmarkStatus) serverBenchmarkStatus.style.display = 'none';
      } finally {
        btnServerAutoBenchmark.disabled = false;
        btnServerAutoBenchmark.innerHTML = `<i class="fa-solid fa-play"></i> 10'lu Benchmark Serisini Yeniden Çalıştır`;
      }
    });
  }

  const btnServerRunAes = document.getElementById('btn-server-run-aes');
  const sAesText = document.getElementById('s-aes-text');
  const sManualAesHex = document.getElementById('s-manual-aes-hex');
  const sManualAesTrace = document.getElementById('s-manual-aes-trace');
  const sLibAesNonce = document.getElementById('s-lib-aes-nonce');
  const sLibAesTotal = document.getElementById('s-lib-aes-total');

  async function runServerAesComparison() {
    const text = (sAesText ? sAesText.value : 'KaradenizTeknik!') || 'KaradenizTeknik!';
    if (sManualAesHex) sManualAesHex.textContent = 'Hesaplanıyor...';

    try {
      const resp = await fetch('/api/manual_aes_compare', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ text: text })
      });
      const data = await resp.json();
      if (data.success && data.report) {
        const rep = data.report;
        if (sManualAesHex) sManualAesHex.textContent = rep.manual_aes.ciphertext_hex;
        if (sLibAesNonce) sLibAesNonce.textContent = rep.library_aes.nonce_hex;
        if (sLibAesTotal) sLibAesTotal.textContent = rep.library_aes.ciphertext_total_hex;

        if (sManualAesTrace && rep.manual_aes.steps) {
          sManualAesTrace.innerHTML = rep.manual_aes.steps.map(s => `
            <div class="trace-line">
              <span><strong>[Round ${s.round}]</strong> ${escapeHtml(s.name)}:</span>
              <span style="color:var(--accent-cyan);">${s.state_hex}</span>
            </div>
          `).join('');
        }
      }
    } catch (e) {
      console.error(e);
    }
  }

  if (btnServerRunAes) {
    btnServerRunAes.addEventListener('click', runServerAesComparison);
  }

  function appendLog(level, text) {
    const line = document.createElement('div');
    line.className = `log-line log-${level.toLowerCase()}`;
    line.dataset.level = level;
    line.textContent = text;

    if (currentFilter !== 'ALL' && level !== currentFilter) {
      line.style.display = 'none';
    }

    terminalLogs.appendChild(line);
    terminalLogs.scrollTop = terminalLogs.scrollHeight;
  }

  function triggerToggleServer() {
    socket.emit('toggle_server');
  }

  if (btnToggleServer) btnToggleServer.addEventListener('click', triggerToggleServer);
  if (btnHeaderToggle) btnHeaderToggle.addEventListener('click', triggerToggleServer);

  socket.on('server_control_status', (res) => {
    appendLog('SYSTEM', res.message);
  });

  // Filtreler
  document.querySelectorAll('.filter-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      currentFilter = btn.dataset.filter;

      document.querySelectorAll('#terminal-logs .log-line').forEach(line => {
        if (currentFilter === 'ALL' || line.dataset.level === currentFilter) {
          line.style.display = '';
        } else {
          line.style.display = 'none';
        }
      });
    });
  });

  btnClearTraffic.addEventListener('click', () => {
    trafficStream.innerHTML = `
      <div class="stream-welcome">
        <i class="fa-solid fa-satellite-dish"></i>
        <h4>Trafik Akışı Temizlendi</h4>
      </div>`;
  });

  btnExportCsv.addEventListener('click', () => {
    if (!allMetricsData || allMetricsData.length === 0) {
      alert("Dışa aktarılacak metrik kaydı yok.");
      return;
    }
    let csv = "Zaman,Yontem,Istemci,Uretim_ms,Islem_ms,Toplam_ms,Giden_byte,Gelen_byte,Toplam_Paket_byte\n";
    allMetricsData.forEach(m => {
      csv += `"${m.time}","${m.method}","${m.client}",${m.gen_time_ms},${m.process_time_ms},${m.total_handshake_ms},${m.sent_bytes},${m.received_bytes},${m.total_packet_bytes}\n`;
    });
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `kripto_olcum_raporu_${Date.now()}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  });

  function formatBytes(bytes) {
    if (bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i];
  }

  function escapeHtml(str) {
    if (!str) return '';
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }
});
