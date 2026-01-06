document.addEventListener('DOMContentLoaded', () => {
    const scanBtn = document.getElementById('scan-all-btn');
    const clearBtn = document.getElementById('clear-data-btn');
    const copyExcelBtn = document.getElementById('copy-excel-btn');
    const tableBody = document.querySelector('#iocTable tbody');

    // ==========================================
    // 1. CONFIGURATION & STATE
    // ==========================================
    const CONFIG = {
        MAX_CONCURRENT: 1,      
        DELAY_FRESH:5000,     
        DELAY_CACHED: 0,     
        DELAY_ERROR: 30000,     
        JITTER_FACTOR: 5000     
    };

    // eslint-disable-next-line no-unused-vars
    let isScanning = false;
    let shouldStop = false;
    let scanQueue = [];
    let controller = null;
    // ==========================================
    // 2. STORAGE & UI HANDLERS
    // ==========================================

    function saveToLocalStorage() {
        const rows = tableBody.querySelectorAll('tr');
        const data = [];
        rows.forEach(row => {
            const inputVal = row.querySelector('.ioc-input').value;
            // Ambil HTML agar warna/class ikut tersimpan
            const vtCell = row.querySelector('[data-col="vt"]');
            
            // Simpan jika ada input atau jika sudah ada hasil (menghindari save baris kosong)
            if (inputVal || (vtCell.innerHTML && !vtCell.textContent.includes('Waiting'))) {
                data.push({
                    idx: row.querySelector('.row-idx').textContent,
                    input: inputVal,
                    vt: { html: row.querySelector('[data-col="vt"]').innerHTML, class: row.querySelector('[data-col="vt"]').className },
                    ipa: { html: row.querySelector('[data-col="ipa"]').innerHTML, class: row.querySelector('[data-col="ipa"]').className },
                    ctx: { html: row.querySelector('[data-col="ctx"]').innerHTML, class: row.querySelector('[data-col="ctx"]').className },
                    otx: { html: row.querySelector('[data-col="otx"]').innerHTML, class: row.querySelector('[data-col="otx"]').className }
                });
            }
        });
        localStorage.setItem('iocScanData', JSON.stringify(data));
    }

    function loadFromLocalStorage() {
        const savedData = localStorage.getItem('iocScanData');
        if (!savedData) return;
        const data = JSON.parse(savedData);
        const rows = tableBody.querySelectorAll('tr');
        data.forEach((item) => {
            const rowIndex = parseInt(item.idx) - 1;
            if (rows[rowIndex]) {
                rows[rowIndex].querySelector('.ioc-input').value = item.input;
                const restoreCell = (colName, dataObj) => {
                    const cell = rows[rowIndex].querySelector(`[data-col="${colName}"]`);
                    if(cell && dataObj) { cell.innerHTML = dataObj.html; cell.className = dataObj.class; }
                };
                restoreCell('vt', item.vt);
                restoreCell('ipa', item.ipa);
                restoreCell('ctx', item.ctx);
                restoreCell('otx', item.otx);
            }
        });
    }

    tableBody.addEventListener('input', (e) => {
        if (e.target.classList.contains('ioc-input')) saveToLocalStorage();
    });

    if (clearBtn) {
        clearBtn.addEventListener('click', () => {
            if(confirm('Are you sure you want to clear all data?')) {
                localStorage.removeItem('iocScanData');
                location.reload();
            }
        });
    }

    if (copyExcelBtn) {
        copyExcelBtn.addEventListener('click', () => {
            const rows = tableBody.querySelectorAll('tr');
            let clipboardText = "IoC Input\tVirusTotal\tAbuseIPDB\tCTX\tOTX\n";
            let hasData = false;

            rows.forEach(row => {
                const iocInput = row.querySelector('.ioc-input').value.trim();
                if (iocInput) {
                    hasData = true;
                    const vt = row.querySelector('[data-col="vt"]').textContent.trim();
                    const ipa = row.querySelector('[data-col="ipa"]').textContent.trim();
                    const ctx = row.querySelector('[data-col="ctx"]').textContent.trim();
                    const otx = row.querySelector('[data-col="otx"]').textContent.trim();
                    clipboardText += `${iocInput}\t${vt}\t${ipa}\t${ctx}\t${otx}\n`;
                }
            });

            if (!hasData) return alert("No data to copy.");

            // METODE BARU UNTUK HTTP (NON-HTTPS)
            const textArea = document.createElement("textarea");
            textArea.value = clipboardText;
            
            // Pastikan textarea tidak terlihat tapi tetap ada di DOM
            textArea.style.position = "fixed";
            textArea.style.left = "-9999px";
            textArea.style.top = "0";
            document.body.appendChild(textArea);
            
            textArea.focus();
            textArea.select();

            try {
                // Menggunakan execCommand sebagai alternatif navigator.clipboard
                const successful = document.execCommand('copy');
                if (successful) {
                    const originalHTML = copyExcelBtn.innerHTML;
                    copyExcelBtn.innerHTML = `<iconify-icon icon="mdi:check"></iconify-icon> Copied!`;
                    copyExcelBtn.style.backgroundColor = '#198754';
                    copyExcelBtn.style.color = 'white';
                    
                    setTimeout(() => {
                        copyExcelBtn.innerHTML = originalHTML;
                        copyExcelBtn.style.backgroundColor = '';
                        copyExcelBtn.style.color = ''; 
                    }, 2000);
                } else {
                    alert('Gagal menyalin data.');
                }
            } catch (err) {
                alert('Browser tidak mendukung fitur salin ini.');
            }

            document.body.removeChild(textArea);
        });
    }

    // ==========================================
    // 3. WORKER QUEUE SYSTEM
    // ==========================================

    const delay = (ms) => new Promise(resolve => setTimeout(resolve, ms));

    async function countdownDelay(row, duration, reason) {
        let remaining = Math.ceil(duration / 1000);
        while (remaining > 0 && !shouldStop) {
            setRowStatus(row, `${reason} (${remaining}s)`);
            await delay(1000);
            remaining--;
        }
        // Hanya bersihkan status jika tidak di-stop paksa
        // Ini akan membersihkan tulisan "Waiting..." sebelum scan dimulai
        if (!shouldStop) clearRowResults(row);
    }

    async function processQueue() {
        if (scanQueue.length === 0 || shouldStop) {
            finishScanning();
            return;
        }

        const task = scanQueue.shift(); 
        const { row, iocValue, iocType } = task;

        // 1. Set Status UI
        clearRowResults(row);
        setRowStatus(row, 'Scanning...');
        row.scrollIntoView({ behavior: 'smooth', block: 'center' });

        try {
            // 2. Eksekusi Request
            const resultData = await processSingleIoC(row, iocValue, iocType);
            
            // [FIX] Simpan data segera setelah sukses
            saveToLocalStorage();

            // 3. Hitung Dynamic Delay
            let waitTime = 0;
            let statusMsg = "Cooling down";

            if (resultData) {
                if (resultData.cached === true) {
                    waitTime = CONFIG.DELAY_CACHED;
                    statusMsg = "Cached Data";
                } else {
                    const baseDelay = CONFIG.DELAY_FRESH;
                    const jitter = Math.random() * CONFIG.JITTER_FACTOR;
                    waitTime = baseDelay + jitter;
                    statusMsg = "Rate Limiting";
                }
            } else {
                waitTime = CONFIG.DELAY_ERROR;
                statusMsg = "Error Backoff";
            }

            // 4. Terapkan Delay PADA BARIS BERIKUTNYA (Bukan baris ini)
            // [FIX UTAMA] Jangan gunakan 'row' (current) karena akan menghapus hasil scan.
            // Gunakan 'scanQueue[0].row' (next item) untuk menampilkan countdown.
            if (scanQueue.length > 0) {
                const nextTask = scanQueue[0];
                console.log(`[RateLimit] Waiting before next item...`);
                await countdownDelay(nextTask.row, waitTime, statusMsg);
            }

        } catch (err) {
            console.error(err);
            setRowStatus(row, 'Queue Error', 'error');
            await delay(2000);
        }

        if (!shouldStop) {
            processQueue();
        }
    }

    function startScanEngine() {
        const rows = tableBody.querySelectorAll('tr');
        scanQueue = []; 

        rows.forEach(row => {
            const inputVal = row.querySelector('.ioc-input').value.trim();
            const vtCell = row.querySelector('[data-col="vt"]');
            
            // Hanya masukkan ke antrian jika belum ada hasil valid
            const isAlreadyScanned = vtCell.textContent.trim() !== '' && 
                                     !vtCell.textContent.includes('Error') && 
                                     !vtCell.textContent.includes('Waiting'); 

            if (inputVal && !isAlreadyScanned) {
                const iocType = getIoCType(inputVal);
                if (iocType !== 'unknown') {
                    scanQueue.push({ row: row, iocValue: inputVal, iocType: iocType });
                } else {
                    setRowStatus(row, 'Unknown Type', 'error');
                }
            }
        });

        if (scanQueue.length === 0) {
            alert("No new items to scan.");
            return;
        }

        isScanning = true;
        shouldStop = false;
        scanBtn.disabled = true;
        scanBtn.innerHTML = `<span class="spinner-border spinner-border-sm"></span> Processing (${scanQueue.length})...`;
        
        let stopBtn = document.getElementById('stop-scan-btn');
        if(!stopBtn) {
            stopBtn = document.createElement('button');
            stopBtn.id = 'stop-scan-btn';
            stopBtn.className = 'custom-stop-btn'; 
            stopBtn.innerHTML = `<iconify-icon icon="mdi:stop-circle-outline"></iconify-icon> Stop`;
            stopBtn.onclick = stopScanning;

            scanBtn.parentNode.insertBefore(stopBtn, scanBtn.nextSibling);
        }
        stopBtn.style.display = 'inline-flex';

        processQueue();
    }

    function stopScanning() {
        shouldStop = true;
        if (controller) {
            controller.abort(); 
        }
        scanQueue = [];
        finishScanning();
    }

    function finishScanning() {
        isScanning = false;
        scanBtn.disabled = false;
        scanBtn.innerHTML = `<iconify-icon icon="mdi:radar"></iconify-icon> Scan All`;
        const stopBtn = document.getElementById('stop-scan-btn');
        if(stopBtn) stopBtn.style.display = 'none';
        saveToLocalStorage();
    }

    // ==========================================
    // 4. API HANDLER
    // ==========================================

    async function processSingleIoC(row, iocValue, iocType) {
        controller = new AbortController();
        try {
            const payload = {
                ioc_value: iocValue,
                ioc_type: iocType,
                checkers: ['virustotal', 'ctx', 'levelblue', 'abuseipdb']
            };

            const response = await fetch('/api/check', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload),
                signal: controller.signal
            });

            if (!response.ok) {
                if (response.status === 429) {
                    setRowStatus(row, 'Rate Limited (429)', 'error');
                    return null;
                }
                throw new Error(`HTTP ${response.status}`);
            }

            const data = await response.json();
            updateRowResults(row, data.summary);
            return data;

        } catch (error) {
            if (error.name === 'AbortError') {
                console.log('Fetch aborted by user');
                setRowStatus(row, 'Stopped', ''); // Opsional: kasih status 'Stopped'
                return null;
            }
            console.error(`Error scanning ${iocValue}:`, error);
            setRowStatus(row, 'API Error', 'error');
            return null;
        }
    }

    // ==========================================
    // 5. UI HELPERS
    // ==========================================

    function updateRowResults(row, summary) {
        // VirusTotal
        const vtCell = row.querySelector('[data-col="vt"]');
        if (summary.virustotal) {
            const { score, total } = summary.virustotal;
            vtCell.textContent = `${score}/${total}.`;
            vtCell.className = score > 0 ? 'result-cell suspicious' : 'result-cell clean';
        } else { vtCell.textContent = 'N/A'; }

        // AbuseIPDB
        const ipaCell = row.querySelector('[data-col="ipa"]');
        if (summary.abuseipdb) {
            const score = parseInt(summary.abuseipdb.score, 10);
            ipaCell.textContent = summary.abuseipdb.score + "%";
            if (!isNaN(score)) {
                if (score >= 90) ipaCell.className = 'result-cell malicious';
                else if (score >= 30) ipaCell.className = 'result-cell suspicious';
                else ipaCell.className = 'result-cell clean';
            } else if(summary.abuseipdb.score !== 'N/A') ipaCell.className = 'result-cell error';
        } else { ipaCell.textContent = 'N/A'; }

        // CTX
        const ctxCell = row.querySelector('[data-col="ctx"]');
        if (summary.ctx) {
            ctxCell.textContent = summary.ctx.status;
            ctxCell.className = summary.ctx.status === 'Malicious' ? 'result-cell malicious' : 'result-cell clean';
        } else { ctxCell.textContent = 'N/A'; }

        // OTX
        const otxCell = row.querySelector('[data-col="otx"]');
        if (summary.levelblue) {
            otxCell.textContent = `${summary.levelblue.pulses}`;
            if (summary.levelblue.pulses > 0) otxCell.className = 'result-cell suspicious';
        } else { otxCell.textContent = 'N/A'; }
    }

    function setRowStatus(row, text, className = '') {
        const cells = row.querySelectorAll('.result-cell');
        cells.forEach((cell, index) => {
            cell.className = `result-cell ${className}`;
            cell.textContent = (index === 0) ? text : ''; 
        });
    }

    function clearRowResults(row) {
        const cells = row.querySelectorAll('.result-cell');
        cells.forEach(cell => {
            cell.textContent = '';
            cell.className = 'result-cell';
        });
    }

    function getIoCType(value) {
        const ipRegex = /^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$/;
        const domainRegex = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$/i;
        const md5Regex = /^[a-fA-F0-9]{32}$/;
        const sha1Regex = /^[a-fA-F0-9]{40}$/;
        const sha256Regex = /^[a-fA-F0-9]{64}$/;

        if (ipRegex.test(value)) return 'ip';
        if (domainRegex.test(value)) return 'domain';
        if (md5Regex.test(value) || sha1Regex.test(value) || sha256Regex.test(value)) return 'hash';
        return 'unknown';
    }

    function populateTable(rowCount) {
        let html = '';
        for (let i = 1; i <= rowCount; i++) {
            html += `
                <tr>
                    <td class="row-idx">${i}</td>
                    <td class="input-cell"><input type="text" class="ioc-input" placeholder=""></td>
                    <td class="result-cell" data-col="vt"></td>
                    <td class="result-cell" data-col="ipa"></td>
                    <td class="result-cell" data-col="ctx"></td>
                    <td class="result-cell" data-col="otx"></td>
                </tr>
            `;
        }
        tableBody.innerHTML = html;
        loadFromLocalStorage();
    }

    tableBody.addEventListener('paste', (event) => {
        if (event.target && event.target.classList.contains('ioc-input')) {
            event.preventDefault();
            const pasteData = (event.clipboardData || window.clipboardData).getData('text');
            const lines = pasteData.split(/\r?\n/).filter(line => line.trim() !== '');
            if (lines.length === 0) return;
            const allInputs = tableBody.querySelectorAll('.ioc-input');
            const currentIndex = Array.from(allInputs).indexOf(event.target);
            if (currentIndex === -1) return;
            for (let i = 0; i < lines.length; i++) {
                const targetIndex = currentIndex + i;
                if (allInputs[targetIndex]) allInputs[targetIndex].value = lines[i].trim();
            }
            saveToLocalStorage();
        }
    });

    populateTable(250);
    scanBtn.addEventListener('click', startScanEngine);
});
