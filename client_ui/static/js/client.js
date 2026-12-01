document.addEventListener('DOMContentLoaded', () => {
  let socket = null;
  try {
    socket = io();
  } catch (err) {
    console.error("SocketIO başlatma hatası:", err);
  }

  // DOM Elemanları
  const connIndicator = document.getElementById('conn-indicator');
  const connStatusText = document.getElementById('conn-status-text');
  const headerUsername = document.getElementById('header-username');
  const headerMode = document.getElementById('header-mode');

  const serverIpInput = document.getElementById('server-ip');
  const serverPortInput = document.getElementById('server-port');
  const usernameInput = document.getElementById('username');
  const modeRadios = document.querySelectorAll('input[name="mode"]');
  const cryptoSelect = document.getElementById('crypto-select');
  const cryptoGroup = document.getElementById('crypto-group');
  const insecureNotice = document.getElementById('insecure-mode-notice');
  const btnConnect = document.getElementById('btn-connect');
  const btnDisconnect = document.getElementById('btn-disconnect');

  const sessionAlgo = document.getElementById('session-algo');
  const sessionKey = document.getElementById('session-key');
  const sessionEncStatus = document.getElementById('session-enc-status');

  const chatMessages = document.getElementById('chat-messages');
  const chatForm = document.getElementById('chat-form');
  const chatInput = document.getElementById('chat-input');
  const btnSend = document.getElementById('btn-send');
  const fileInput = document.getElementById('file-input');
  const filePreviewBar = document.getElementById('file-preview-bar');
  const selectedFileName = document.getElementById('selected-file-name');
  const btnSendFile = document.getElementById('btn-send-file');
  const btnCancelFile = document.getElementById('btn-cancel-file');
  const chatModeBadge = document.getElementById('chat-mode-badge');

  const inspectorContent = document.getElementById('inspector-content');
  const inspectorBadge = document.getElementById('inspector-badge');

  const clientMetricGen = document.getElementById('client-metric-gen');
  const clientMetricHandshake = document.getElementById('client-metric-handshake');
  const clientMetricPacket = document.getElementById('client-metric-packet');
  const avgTableBody = document.getElementById('avg-table-body');
  const avgSummaryBox = document.getElementById('avg-summary-box');
  const avgSummaryText = document.getElementById('avg-summary-text');
  const btnExportClientCsv = document.getElementById('btn-export-client-csv');

  let isConnected = false;
  let selectedFileObj = null;
  let measurementHistory = [];

  // Sayfa açıldığında başlangıç durumu
  if (chatInput) {
    chatInput.placeholder = "Mesaj yazmak için önce sol panelden 'Sunucuya Bağlan' butonuna tıklayın";
  }

  // Güvenli vs Güvensiz Mod Görünürlük Kontrolü
  function updateModeVisibility() {
    const checkedRadio = document.querySelector('input[name="mode"]:checked');
    const isSecure = checkedRadio ? (checkedRadio.value === "2") : true;
    if (cryptoGroup) {
      cryptoGroup.style.display = isSecure ? 'block' : 'none';
    }
    if (insecureNotice) {
      insecureNotice.style.display = isSecure ? 'none' : 'flex';
    }
  }

  modeRadios.forEach(r => {
    r.addEventListener('change', updateModeVisibility);
    r.addEventListener('click', updateModeVisibility);
  });
  updateModeVisibility(); // Sayfa açılır açılmaz anında uygula!

  // Eğer kullanıcı bağlanmadan sohbet kutusuna tıklarsa uyar
  const chatFooter = document.querySelector('.chat-footer');
  if (chatFooter) {
    chatFooter.addEventListener('click', () => {
      if (!isConnected && btnConnect) {
        btnConnect.classList.add('pulse-highlight');
        setTimeout(() => btnConnect.classList.remove('pulse-highlight'), 1200);
      }
    });
  }

  if (socket) {
    socket.on('connect', () => {
      console.log("[+] Web arayüzü köprüye bağlandı (SocketIO aktif).");
    });

    socket.on('connect_error', (err) => {
      console.error("[-] SocketIO bağlantı hatası:", err);
    });
  }

  // Bağlan Butonu
  if (btnConnect) {
    btnConnect.addEventListener('click', () => {
      let ip = (serverIpInput.value || '127.0.0.1').trim().replace(/\s+/g, '.');
      while (ip.includes('..')) ip = ip.replace('..', '.');
      if (!ip) ip = '127.0.0.1';
      serverIpInput.value = ip;

      const port = parseInt(serverPortInput.value) || 12345;
      const user = usernameInput.value.trim() || 'İstemci';
      const checkedRadio = document.querySelector('input[name="mode"]:checked');
      const mode = checkedRadio ? checkedRadio.value : "2";
      const crypto = (mode === "2" && cryptoSelect) ? cryptoSelect.value : "0";

      btnConnect.disabled = true;
      btnConnect.innerHTML = `<i class="fa-solid fa-spinner fa-spin"></i> Bağlanılıyor...`;

      if (!socket) {
        alert("Arayüz soket bağlantısı kurulamadı. Sayfayı yenileyiniz.");
        btnConnect.disabled = false;
        btnConnect.innerHTML = `<i class="fa-solid fa-link"></i> Sunucuya Bağlan`;
        return;
      }

      socket.emit('connect_server', {
        server_ip: ip,
        server_port: port,
        username: user,
        mode: mode,
        crypto: crypto
      });
    });
  }

  // Bağlantıyı Kes
  btnDisconnect.addEventListener('click', () => {
    socket.emit('disconnect_server');
  });

  // SocketIO Durum Yanıtı
  socket.on('connection_status', (data) => {
    btnConnect.disabled = false;
    btnConnect.innerHTML = `<i class="fa-solid fa-link"></i> Sunucuya Bağlan`;

    if (data.connected) {
      isConnected = true;
      connIndicator.className = 'indicator online';
      connStatusText.textContent = 'Bağlandı';
      headerUsername.textContent = data.username;
      headerMode.textContent = data.mode_text;

      btnConnect.style.display = 'none';
      btnDisconnect.style.display = 'inline-flex';

      // Inputları etkinleştir
      chatInput.disabled = false;
      fileInput.disabled = false;
      btnSend.disabled = false;
      chatInput.focus();

      chatModeBadge.textContent = data.mode_text;
      chatModeBadge.className = 'badge badge-success';

      sessionAlgo.textContent = data.crypto_text;
      sessionEncStatus.textContent = data.mode_text.includes('Güvenli') ? 'AES-128 Aktif' : 'Şifresiz (Düz Metin)';
      sessionEncStatus.className = data.mode_text.includes('Güvenli') ? 'text-success' : 'text-danger';

      if (data.metric) {
        sessionKey.textContent = data.metric.key_preview;
        updateMetrics(data.metric);
      } else {
        sessionKey.textContent = 'Yok (Güvensiz İletişim)';
      }

      appendSystemNotice(`Sunucuya başarıyla bağlanıldı. (${data.mode_text})`);
    } else {
      isConnected = false;
      connIndicator.className = 'indicator offline';
      connStatusText.textContent = 'Bağlantı Yok';
      headerMode.textContent = '-';

      btnConnect.style.display = 'inline-flex';
      btnDisconnect.style.display = 'none';

      chatInput.disabled = true;
      fileInput.disabled = true;
      btnSend.disabled = true;

      chatModeBadge.textContent = 'Bağlantı Yok';
      chatModeBadge.className = 'badge';

      if (data.error) {
        alert("Bağlantı Hatası: " + data.error);
        appendSystemNotice(`Hata: ${data.error}`);
      } else if (data.message) {
        appendSystemNotice(data.message);
      }
    }
  });

  // Mesaj Gönderme
  chatForm.addEventListener('submit', (e) => {
    e.preventDefault();
    const text = chatInput.value.trim();
    if (!text || !isConnected) return;

    socket.emit('send_text', { text: text });
    chatInput.value = '';
    chatInput.focus();
  });

  // PDF Dosyası Seçimi
  fileInput.addEventListener('change', (e) => {
    const file = e.target.files[0];
    if (!file) return;

    if (!file.name.toLowerCase().endsWith('.pdf')) {
      alert("Lütfen sadece PDF dosyası seçin (.pdf)");
      fileInput.value = '';
      return;
    }

    selectedFileObj = file;
    selectedFileName.innerHTML = `<i class="fa-solid fa-file-pdf"></i> ${escapeHtml(file.name)} (${formatBytes(file.size)})`;
    filePreviewBar.style.display = 'flex';
  });

  btnCancelFile.addEventListener('click', () => {
    selectedFileObj = null;
    fileInput.value = '';
    filePreviewBar.style.display = 'none';
  });

  btnSendFile.addEventListener('click', () => {
    if (!selectedFileObj || !isConnected) return;

    const reader = new FileReader();
    reader.onload = function(evt) {
      socket.emit('send_file', {
        filename: selectedFileObj.name,
        file_bytes: evt.target.result
      });
      selectedFileObj = null;
      fileInput.value = '';
      filePreviewBar.style.display = 'none';
    };
    reader.readAsDataURL(selectedFileObj);
  });

  // Yeni Mesaj Alındı / Gönderildi
  socket.on('new_message', (msg) => {
    removeChatWelcome();
    const bubble = document.createElement('div');
    bubble.className = `message-bubble ${msg.is_self ? 'outgoing' : 'incoming'}`;

    const badgeClass = msg.was_encrypted ? 'secure' : 'insecure';
    const badgeText = msg.was_encrypted ? '🔒 AES-128' : '🔓 Açık Metin';

    bubble.innerHTML = `
      <div class="bubble-head">
        <span class="bubble-sender">${escapeHtml(msg.sender)}</span>
        <span>${msg.time} &bull; <span class="bubble-badge ${badgeClass}">${badgeText}</span></span>
      </div>
      <div class="bubble-text">${escapeHtml(msg.text)}</div>
    `;

    chatMessages.appendChild(bubble);
    chatMessages.scrollTop = chatMessages.scrollHeight;
  });

  // Yeni Dosya Alındı / Gönderildi
  socket.on('new_file', (file) => {
    removeChatWelcome();
    const bubble = document.createElement('div');
    bubble.className = `message-bubble ${file.is_self ? 'outgoing' : 'incoming'}`;

    const badgeClass = file.was_encrypted ? 'secure' : 'insecure';
    const badgeText = file.was_encrypted ? '🔒 AES-128' : '🔓 Açık Metin';

    const downloadLink = file.saved_filename 
      ? `<a href="/downloads/${encodeURIComponent(file.saved_filename)}" class="btn btn-xs btn-success" download="${escapeHtml(file.filename)}"><i class="fa-solid fa-download"></i> İndir</a>`
      : `<span class="badge badge-success">Gönderildi</span>`;

    bubble.innerHTML = `
      <div class="bubble-head">
        <span class="bubble-sender">${escapeHtml(file.sender)}</span>
        <span>${file.time} &bull; <span class="bubble-badge ${badgeClass}">${badgeText}</span></span>
      </div>
      <div class="bubble-file">
        <i class="fa-solid fa-file-pdf"></i>
        <div class="bubble-file-details">
          <div class="bubble-file-name">${escapeHtml(file.filename)}</div>
          <div class="bubble-file-size">${formatBytes(file.size)}</div>
        </div>
        ${downloadLink}
      </div>
    `;

    chatMessages.appendChild(bubble);
    chatMessages.scrollTop = chatMessages.scrollHeight;
  });

  // Wireshark / Paket Denetçisi
  socket.on('inspector_packet', (pkt) => {
    inspectorBadge.textContent = pkt.direction === 'OUT' ? 'Giden Paket' : 'Gelen Paket';
    inspectorBadge.className = `badge ${pkt.direction === 'OUT' ? 'badge-primary' : 'badge-success'}`;

    const dirText = pkt.direction === 'OUT' ? 'AĞA GİDEN VERİ' : 'AĞDAN ALINAN VERİ';
    const encText = pkt.was_encrypted ? 'AES-GCM/CBC İLE ŞİFRELİ' : 'ŞİFRESİZ (Wireshark Açıkça Okur)';

    inspectorContent.innerHTML = `
      <div class="inspector-row"><span style="color:var(--accent-cyan);">[${pkt.time}]</span> <strong>${dirText}</strong> (${pkt.type.toUpperCase()})</div>
      <div class="inspector-row">Toplam Paket Boyutu: <strong>${pkt.total_bytes} bayt</strong> &bull; Yük: <strong>${pkt.payload_bytes} bayt</strong></div>
      <div class="inspector-row">Güvenlik Durumu: <span style="color:${pkt.was_encrypted ? 'var(--accent-emerald)' : 'var(--accent-rose)'};">${encText}</span></div>
      <div class="inspector-row">Hex Önizleme (İlk 64 bayt):</div>
      <div class="inspector-hex">${pkt.hex_preview}</div>
    `;
  });

  socket.on('error_message', (err) => {
    alert(err.error);
  });

  function updateMetrics(metric) {
    clientMetricGen.innerHTML = `${metric.gen_time_ms} <small>ms</small>`;
    clientMetricHandshake.innerHTML = `${metric.handshake_time_ms} <small>ms</small>`;
    clientMetricPacket.innerHTML = `${metric.packet_size_bytes} <small>byte</small>`;

    measurementHistory.push(metric);
    renderMeasurementHistory();
  }

  function renderMeasurementHistory() {
    if (measurementHistory.length === 0) return;

    avgTableBody.innerHTML = measurementHistory.map((m, idx) => `
      <tr>
        <td>${idx + 1}</td>
        <td><strong>${escapeHtml(m.method)}</strong></td>
        <td>${m.gen_time_ms} ms</td>
        <td><strong>${m.handshake_time_ms} ms</strong></td>
        <td>${m.packet_size_bytes} B</td>
      </tr>
    `).join('');

    // Ortalama Hesaplama (10 Ölçüm)
    const count = measurementHistory.length;
    const avgGen = (measurementHistory.reduce((acc, x) => acc + x.gen_time_ms, 0) / count).toFixed(2);
    const avgHs = (measurementHistory.reduce((acc, x) => acc + x.handshake_time_ms, 0) / count).toFixed(2);
    const avgPkt = (measurementHistory.reduce((acc, x) => acc + x.packet_size_bytes, 0) / count).toFixed(0);

    avgSummaryBox.style.display = 'block';
    avgSummaryText.innerHTML = `
      Toplam Ölçüm Sayısı: <strong>${count}</strong><br>
      Ortalama Üretim Süresi: <strong>${avgGen} ms</strong><br>
      Ortalama El Sıkışma Süresi: <strong>${avgHs} ms</strong><br>
      Ortalama Paket Boyutu: <strong>${avgPkt} bayt</strong>
    `;
  }

  btnExportClientCsv.addEventListener('click', () => {
    if (measurementHistory.length === 0) {
      alert("Dışa aktarılacak ölçüm kaydı bulunmuyor.");
      return;
    }
    let csv = "Olcum_No,Zaman,Yontem,Uretim_ms,El_Sikisma_ms,Paket_Boyutu_byte\n";
    measurementHistory.forEach((m, idx) => {
      csv += `${idx + 1},"${m.time}","${m.method}",${m.gen_time_ms},${m.handshake_time_ms},${m.packet_size_bytes}\n`;
    });
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `istemci_olcum_raporu_${Date.now()}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  });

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

      if (targetId === 'tab-manual-aes') {
        runManualAesComparison();
      }
    });
  });

  // ===== 10'LU OTOMATİK BENCHMARK MOTORU (BÖLÜM 4) =====
  const btnRunAutoBenchmark = document.getElementById('btn-run-auto-benchmark');
  const benchmarkStatus = document.getElementById('benchmark-status');
  const btnCopyBenchmarkMd = document.getElementById('btn-copy-benchmark-md');
  const btnDownloadBenchmarkCsv = document.getElementById('btn-download-benchmark-csv');

  let benchmarkResultsData = null;

  if (btnRunAutoBenchmark) {
    btnRunAutoBenchmark.addEventListener('click', async () => {
      btnRunAutoBenchmark.disabled = true;
      btnRunAutoBenchmark.innerHTML = `<i class="fa-solid fa-spinner fa-spin"></i> 10 Ölçüm Yapılıyor...`;
      benchmarkStatus.style.display = 'block';

      try {
        const resp = await fetch('/api/run_benchmark', { method: 'POST' });
        const data = await resp.json();
        if (data.success && data.results) {
          benchmarkResultsData = data.results;
          renderBenchmarkTable(data.results);
          benchmarkStatus.style.display = 'none';
        } else {
          alert("Benchmark hatası: " + (data.error || "Bilinmeyen hata"));
          benchmarkStatus.style.display = 'none';
        }
      } catch (err) {
        alert("Benchmark isteği başarısız: " + err);
        benchmarkStatus.style.display = 'none';
      } finally {
        btnRunAutoBenchmark.disabled = false;
        btnRunAutoBenchmark.innerHTML = `<i class="fa-solid fa-play"></i> 10'lu Benchmark Serisini Yeniden Çalıştır`;
      }
    });
  }

  function renderBenchmarkTable(res) {
    // RSA
    if (res["RSA-2048"]) {
      const avg = res["RSA-2048"].average;
      document.getElementById('bm-rsa-gen').textContent = `${avg.gen_time_ms} ms`;
      document.getElementById('bm-rsa-exch').textContent = `${avg.exchange_time_ms} ms`;
      document.getElementById('bm-rsa-pkt').textContent = `${avg.packet_size_bytes} Byte`;
    }
    // DH
    if (res["Diffie-Hellman 2048"]) {
      const avg = res["Diffie-Hellman 2048"].average;
      document.getElementById('bm-dh-gen').textContent = `${avg.gen_time_ms} ms`;
      document.getElementById('bm-dh-exch').textContent = `${avg.exchange_time_ms} ms`;
      document.getElementById('bm-dh-pkt').textContent = `${avg.packet_size_bytes} Byte`;
    }
    // ECC
    if (res["ECC (ECDH)"]) {
      const avg = res["ECC (ECDH)"].average;
      document.getElementById('bm-ecc-gen').textContent = `${avg.gen_time_ms} ms`;
      document.getElementById('bm-ecc-exch').textContent = `${avg.exchange_time_ms} ms`;
      document.getElementById('bm-ecc-pkt').textContent = `${avg.packet_size_bytes} Byte`;
    }
    // Kyber
    if (res["Kyber (ML-KEM-768)"]) {
      const avg = res["Kyber (ML-KEM-768)"].average;
      document.getElementById('bm-kyber-gen').textContent = `${avg.gen_time_ms} ms`;
      document.getElementById('bm-kyber-exch').textContent = `${avg.exchange_time_ms} ms`;
      document.getElementById('bm-kyber-pkt').textContent = `${avg.packet_size_bytes} Byte`;
    }
  }

  if (btnCopyBenchmarkMd) {
    btnCopyBenchmarkMd.addEventListener('click', () => {
      if (!benchmarkResultsData) {
        alert("Lütfen önce '10'lu Benchmark Serisini Başlat' butonuna basarak ölçümleri yapın.");
        return;
      }
      const r = benchmarkResultsData;
      let md = "| Yöntem | Anahtar Nasıl Paylaşılır? | Anahtar Üretme Süresi (ms) | Anahtar Değişimi Süresi (ms) | Paket Boyutu (Byte) | Kuantum Dayanıklılığı |\n";
      md += "|---|---|---|---|---|---|\n";
      md += `| RSA-2048 | İstemci rastgele AES üretir, sunucunun açık anahtarı ile şifreler | ${r["RSA-2048"]?.average.gen_time_ms || "-"} | ${r["RSA-2048"]?.average.exchange_time_ms || "-"} | ${r["RSA-2048"]?.average.packet_size_bytes || "-"} | Dayanıksız (Shor Alg.) |\n`;
      md += `| Diffie-Hellman 2048 | İki taraf açık değerlerini karşılıklı gönderir, ortak sır türetir | ${r["Diffie-Hellman 2048"]?.average.gen_time_ms || "-"} | ${r["Diffie-Hellman 2048"]?.average.exchange_time_ms || "-"} | ${r["Diffie-Hellman 2048"]?.average.packet_size_bytes || "-"} | Dayanıksız (Shor Alg.) |\n`;
      md += `| ECC (ECDH) | DH ile aynı fikir, SECP256R1 eğrisi üzerinde | ${r["ECC (ECDH)"]?.average.gen_time_ms || "-"} | ${r["ECC (ECDH)"]?.average.exchange_time_ms || "-"} | ${r["ECC (ECDH)"]?.average.packet_size_bytes || "-"} | Dayanıksız (Shor Alg.) |\n`;
      md += `| Kyber (ML-KEM-768) | Sunucu açık anahtar gönderir, istemci kapsüller (KEM), sunucu açar | ${r["Kyber (ML-KEM-768)"]?.average.gen_time_ms || "-"} | ${r["Kyber (ML-KEM-768)"]?.average.exchange_time_ms || "-"} | ${r["Kyber (ML-KEM-768)"]?.average.packet_size_bytes || "-"} | Dayanıklı (Post-Quantum Kafes) |\n`;

      navigator.clipboard.writeText(md).then(() => {
        alert("Rapor Bölüm 4 Markdown tablosu panoya kopyalandı! Doğrudan raporunuza yapıştırabilirsiniz.");
      }).catch(() => {
        prompt("Aşağıdaki metni kopyalayın:", md);
      });
    });
  }

  if (btnDownloadBenchmarkCsv) {
    btnDownloadBenchmarkCsv.addEventListener('click', () => {
      if (!benchmarkResultsData) {
        alert("Lütfen önce benchmark testini çalıştırın.");
        return;
      }
      let csv = "Yontem,Olcum_No,Uretim_ms,Degisim_ms,Paket_Boyutu_Byte\n";
      for (const [method, data] of Object.entries(benchmarkResultsData)) {
        data.runs.forEach(run => {
          csv += `"${method}",${run.iteration},${run.gen_time_ms},${run.exchange_time_ms},${run.packet_size_bytes}\n`;
        });
        csv += `"${method} (ORTALAMA)",ORTALAMA,${data.average.gen_time_ms},${data.average.exchange_time_ms},${data.average.packet_size_bytes}\n`;
      }
      const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `kripto_10_olcum_benchmark_${Date.now()}.csv`;
      a.click();
      URL.revokeObjectURL(url);
    });
  }

  // ===== MANUEL AES KARŞILAŞTIRMA LABORATUVARI (BÖLÜM 5) =====
  const btnRunAesCompare = document.getElementById('btn-run-aes-compare');
  const aesSampleText = document.getElementById('aes-sample-text');
  const manualAesHex = document.getElementById('manual-aes-hex');
  const manualAesTrace = document.getElementById('manual-aes-trace');
  const libAesNonce = document.getElementById('lib-aes-nonce');
  const libAesTotalHex = document.getElementById('lib-aes-total-hex');
  const libAesLen = document.getElementById('lib-aes-len');
  const aesAcademicExplanation = document.getElementById('aes-academic-explanation');

  async function runManualAesComparison() {
    const text = (aesSampleText ? aesSampleText.value : 'KaradenizTeknik!') || 'KaradenizTeknik!';
    if (manualAesHex) manualAesHex.textContent = 'Hesaplanıyor...';

    try {
      const resp = await fetch('/api/manual_aes_compare', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ text: text })
      });
      const data = await resp.json();
      if (data.success && data.report) {
        const rep = data.report;
        if (manualAesHex) manualAesHex.textContent = rep.manual_aes.ciphertext_hex;
        if (libAesNonce) libAesNonce.textContent = rep.library_aes.nonce_hex;
        if (libAesTotalHex) libAesTotalHex.textContent = rep.library_aes.ciphertext_total_hex;
        if (libAesLen) libAesLen.textContent = `${rep.library_aes.ciphertext_len} bayt`;

        if (manualAesTrace && rep.manual_aes.steps) {
          manualAesTrace.innerHTML = rep.manual_aes.steps.map(s => `
            <div class="trace-line">
              <span><strong>[Round ${s.round}]</strong> ${escapeHtml(s.name)}:</span>
              <span style="color:var(--accent-cyan);">${s.state_hex}</span>
            </div>
          `).join('');
        }
      }
    } catch (e) {
      console.error("Manuel AES karşılaştırma hatası:", e);
    }
  }

  if (btnRunAesCompare) {
    btnRunAesCompare.addEventListener('click', runManualAesComparison);
  }

  // Sayfa yüklendiğinde arka planda karşılaştırmayı hazırla
  setTimeout(runManualAesComparison, 1000);
    const welcome = chatMessages.querySelector('.chat-welcome');
    if (welcome) welcome.remove();
  }

  function appendSystemNotice(text) {
    removeChatWelcome();
    const notice = document.createElement('div');
    notice.style.textAlign = 'center';
    notice.style.fontSize = '11px';
    notice.style.color = 'var(--text-muted)';
    notice.style.margin = '6px 0';
    notice.innerHTML = `<em>&bull; ${escapeHtml(text)} &bull;</em>`;
    chatMessages.appendChild(notice);
    chatMessages.scrollTop = chatMessages.scrollHeight;
  }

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
