import sys
import json
import os
import re
import time
import random
import threading
import sqlite3
import logging  # <--- Penting untuk logging
from datetime import datetime, timedelta
from concurrent.futures import ThreadPoolExecutor, as_completed

from flask import Flask, render_template, request, jsonify
from dotenv import load_dotenv, set_key 

# ==========================================
# 1. KONFIGURASI & GLOBAL VARIABLES
# ==========================================

load_dotenv()

CACHE_TTL = 172800  # 48 Jam (seconds)
CACHE_MAX_SIZE = 300  # Maksimal row di database
LIMITS = {
    'virustotal': 4,
    'levelblue': 60,
    'abuseipdb': 10,
    'ctx': 10
}

# Lokasi file
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ENV_PATH = os.path.join(BASE_DIR, '.env')
STATS_FILE = os.path.join(BASE_DIR, 'stats.json')
DB_PATH = os.path.join(BASE_DIR, 'cache.db')

# --- SETUP LOGGER PERFORMANCE (FILE) ---
# Logger ini menyimpan data ke file scan_performance.log dalam format CSV
perf_logger = logging.getLogger('performance_logger')
perf_logger.setLevel(logging.INFO)

LOG_FILE = os.path.join(BASE_DIR, 'scan_performance.log')
perf_handler = logging.FileHandler(LOG_FILE)
# Format CSV: Timestamp, Pesan (IOC, Tipe, Checker, Durasi, Status)
perf_formatter = logging.Formatter('%(asctime)s,%(message)s', datefmt='%Y-%m-%d %H:%M:%S')
perf_handler.setFormatter(perf_formatter)
perf_logger.addHandler(perf_handler)

# --- GLOBAL LOCKS & DATA ---
STATS_DATA = {}
STATS_LOCK = threading.Lock()
CACHE_LOCK = threading.Lock()
TEMPLATE_DATA = {} 

app = Flask(__name__)

# ==========================================
# 2. DATABASE HELPER FUNCTIONS (SQLITE)
# ==========================================

def init_db():
    """Membuat tabel cache jika belum ada"""
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS scan_cache (
                key TEXT PRIMARY KEY,
                data TEXT,
                timestamp REAL
            )
        ''')
        conn.commit()
    print("[SYSTEM] Database SQLite terhubung (cache.db)")

def get_cache_from_db(key):
    """Mengambil data dari SQLite. Cek TTL. Update timestamp jika hit (LRU logic)."""
    try:
        with sqlite3.connect(DB_PATH) as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT data, timestamp FROM scan_cache WHERE key = ?", (key,))
            row = cursor.fetchone()
            
            if row:
                data_json, timestamp = row
                current_time = time.time()
                
                # Cek Kedaluwarsa (TTL)
                if current_time - timestamp < CACHE_TTL:
                    # Cache Valid -> Update timestamp
                    with CACHE_LOCK:
                        conn.execute("UPDATE scan_cache SET timestamp = ? WHERE key = ?", (current_time, key))
                        conn.commit()
                    
                    print(f"[CACHE] HIT (SQLite): {key.split('|')[0]}")
                    return json.loads(data_json)
                else:
                    # Cache Expired -> Hapus
                    with CACHE_LOCK:
                        conn.execute("DELETE FROM scan_cache WHERE key = ?", (key,))
                        conn.commit()
                    print(f"[CACHE] EXPIRED: {key.split('|')[0]}")
                    return None
            return None
    except Exception as e:
        print(f"[ERROR DB READ] {e}")
        return None

def save_cache_to_db(key, data_dict):
    """Menyimpan data ke SQLite dan menghapus data lama jika melebihi MAX_SIZE"""
    try:
        data_str = json.dumps(data_dict)
        current_time = time.time()
        
        with CACHE_LOCK:
            with sqlite3.connect(DB_PATH) as conn:
                cursor = conn.cursor()
                
                # 1. Insert atau Replace data baru
                cursor.execute("INSERT OR REPLACE INTO scan_cache (key, data, timestamp) VALUES (?, ?, ?)", 
                               (key, data_str, current_time))
                
                # 2. Cek jumlah data (Max Size Cleanup)
                cursor.execute("SELECT COUNT(*) FROM scan_cache")
                count = cursor.fetchone()[0]
                
                if count > CACHE_MAX_SIZE:
                    # Hapus data terlama
                    how_many_to_delete = count - CACHE_MAX_SIZE
                    cursor.execute(f"""
                        DELETE FROM scan_cache 
                        WHERE key IN (
                            SELECT key FROM scan_cache ORDER BY timestamp ASC LIMIT {how_many_to_delete}
                        )
                    """)
                    print(f"[SYSTEM] Cache limit reached. Deleted {how_many_to_delete} old items.")
                
                conn.commit()
    except Exception as e:
        print(f"[ERROR DB WRITE] {e}")

# ==========================================
# 3. HELPER FUNCTIONS (STATS)
# ==========================================

def load_stats_from_disk():
    global STATS_DATA
    if os.path.exists(STATS_FILE):
        try:
            with open(STATS_FILE, 'r') as f:
                STATS_DATA = json.load(f)
            print("[SYSTEM] Statistik berhasil dimuat.")
        except Exception as e:
            STATS_DATA = {}
    else:
        print("[SYSTEM] File stats.json belum ada.")

def save_stats_to_disk():
    try:
        with open(STATS_FILE, 'w') as f:
            json.dump(STATS_DATA, f)
    except Exception as e:
        print(f"[ERROR] Gagal menyimpan statistik: {e}")

# ==========================================
# 4. CLASS RATE LIMITER
# ==========================================

class TokenBucket:
    def __init__(self, rate_per_minute):
        self.capacity = 1.0
        self.tokens = 1.0
        self.rate = rate_per_minute / 60.0
        self.last_refill = time.time()
        self.lock = threading.Lock() 

    def get_wait_time(self):
        with self.lock:
            now = time.time()
            elapsed = now - self.last_refill
            self.tokens = min(self.capacity, self.tokens + elapsed * self.rate)
            self.last_refill = now

            if self.tokens >= 1.0:
                self.tokens -= 1.0
                return 0.0 
            else:
                wait_time = (1.0 - self.tokens) / self.rate
                self.tokens = 0.0 
                return wait_time

LIMITERS = {key: TokenBucket(rate) for key, rate in LIMITS.items()}

# ==========================================
# 5. IMPORT CHECKERS
# ==========================================

try:
    from checkers.ctx import check_ctx
    from checkers.otx import check_otx
    from checkers.virustotal import check_virustotal
    from checkers.abuseipdb import check_abuseipdb
except ImportError:
    print("WARNING: Modul checker tidak lengkap. Menggunakan dummy function.")
    def placeholder(v, t): return f"Module Missing for {v}"
    check_ctx = check_otx = check_virustotal = check_abuseipdb = placeholder

ALL_CHECKERS_MAP = {
    'virustotal': (check_virustotal, 'VirusTotal'),
    'ctx':        (check_ctx,        'CTX.io'),
    'levelblue':  (check_otx,        'OTX AlienVault'),
    'abuseipdb':  (check_abuseipdb,  'AbuseIPDB')
}

# ==========================================
# 6. CORE LOGIC (MODIFIED FOR TIMER & LOGGING)
# ==========================================

def load_templates_once():
    global TEMPLATE_DATA
    file_path = os.path.join(BASE_DIR, 'templates.json')
    if os.path.exists(file_path):
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                TEMPLATE_DATA = json.load(f)
            print(f"[SYSTEM] {len(TEMPLATE_DATA)} templates loaded.")
        except Exception as e:
            print(f"[ERROR] Gagal load templates: {e}")

def run_single_checker(key, ioc_value, ioc_type):
    """
    Menjalankan checker tunggal dengan fitur:
    1. Rate Limiting
    2. Timer (Durasi Scan)
    3. Logging ke Terminal (Visual Rapi)
    4. Logging ke File (CSV Format)
    """
    func, name = ALL_CHECKERS_MAP[key]
    max_retries = 2
    
    # --- Rate Limiter Logic ---
    if key in LIMITERS:
        wait_time = LIMITERS[key].get_wait_time()
        if wait_time > 0:
            if wait_time > 10: 
                msg = f"Rate Limit Exceeded (Wait {wait_time:.0f}s)"
                perf_logger.info(f"{ioc_value},{ioc_type},{name},0,RATE_LIMIT")
                return key, msg
            time.sleep(wait_time)

    for attempt in range(max_retries + 1):
        try:
            # --- START TIMER ---
            start_time = time.time()
            
            # Jalankan Checker
            result = func(ioc_value, ioc_type)
            
            # --- STOP TIMER ---
            end_time = time.time()
            duration = end_time - start_time
            time_str = datetime.now().strftime('%H:%M')
            
            # --- TAMPILAN TERMINAL ---
            print(f"[TIMER] {name:<15} : {duration:.4f} sec")
            print(f"        ↳ {time_str} | {ioc_value} | SUCCESS")

            # --- SIMPAN KE LOG FILE (CSV) ---
            # Format: IOC, Tipe, Checker, Durasi, Status
            perf_logger.info(f"{ioc_value},{ioc_type},{name},{duration:.4f},SUCCESS")

            return key, result
            
        except Exception as e:
            error_msg = str(e)
            
            # Retry logic untuk timeout/koneksi
            if "timeout" in error_msg.lower() or "connection" in error_msg.lower():
                if attempt < max_retries:
                    print(f"[RETRY] {name} retrying... ({attempt+1}/{max_retries})")
                    time.sleep(2)
                    continue
            
            # Jika Gagal Total
            end_time = time.time()
            duration = end_time - start_time
            time_str = datetime.now().strftime('%H:%M')
            
            # --- TAMPILAN TERMINAL (ERROR) ---
            print(f"[TIMER] {name:<15} : {duration:.4f} sec")
            print(f"        ↳ {time_str} | {ioc_value} | FAILED")
            
            # --- SIMPAN KE LOG FILE (ERROR) ---
            perf_logger.info(f"{ioc_value},{ioc_type},{name},{duration:.4f},FAILED - {error_msg}")
            
            return key, f"Error: {error_msg}"

def run_parallel_checks(ioc_value, ioc_type, checkers_requested):
    results = {}
    valid_keys = [k for k in checkers_requested if k in ALL_CHECKERS_MAP]
    
    # Header Job
    print(f"\n{'='*50}")
    print(f"[JOB START] IOC: {ioc_value} | Type: {ioc_type}")
    print(f"{'='*50}")

    with ThreadPoolExecutor(max_workers=5) as executor:
        # Di sini semua thread langsung di-submit hampir bersamaan
        future_map = {
            executor.submit(run_single_checker, key, ioc_value, ioc_type): key 
            for key in valid_keys
        }
        
        for future in as_completed(future_map):
            key, data = future.result()
            results[key] = data
            
    print(f"{'='*50}\n[JOB COMPLETED]\n")
    return results

# ==========================================
# 7. FLASK ROUTES
# ==========================================

@app.route('/')
def home(): return render_template('index.html')

@app.route('/bulk')
def bulk(): return render_template('bulk.html')

@app.route('/api/templates')
def get_templates(): return jsonify(TEMPLATE_DATA)

@app.route('/update-env', methods=['POST'])
def update_env():
    try:
        data = request.get_json()
        target_keys = {
            'VT_API_KEY1': data.get('vt_key1'),
            'VT_API_KEY2': data.get('vt_key2'),
            'CTX_API_KEY': data.get('ctx_key'),
            'OTX_API_KEY': data.get('otx_key'),
            'ABUSEIPDB_API_KEY': data.get('abuse_key')
        }
        updated_count = 0
        for key, value in target_keys.items():
            if value and value.strip():
                set_key(ENV_PATH, key, value)
                os.environ[key] = value
                updated_count += 1
        return jsonify({'status': 'success', 'message': f'{updated_count} API Key berhasil diupdate.'})
    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)}), 500

@app.route('/api/stats', methods=['GET'])
def get_stats():
    days_to_show = 7
    stats_array = []
    with STATS_LOCK:
        today = datetime.now()
        for i in range(days_to_show):
            target_date = today - timedelta(days=(days_to_show - 1 - i))
            date_str = target_date.strftime('%Y-%m-%d')
            stats_array.append(STATS_DATA.get(date_str, 0))
    return jsonify(stats_array)

@app.route('/api/check', methods=['POST'])
def api_check():
    data = request.json
    ioc_value = str(data.get('ioc_value', '')).strip()
    ioc_type = str(data.get('ioc_type', '')).strip()
    file_name = data.get('file_name', '')
    checkers_list = data.get('checkers', list(ALL_CHECKERS_MAP.keys()))

    if not ioc_value or not ioc_type:
        return jsonify({"error": "Missing IOC Data"}), 400

    # ---------------------------------------------------------
    # 1. CEK CACHE DULU (SQLite)
    # ---------------------------------------------------------
    checkers_list.sort()
    cache_key = f"{ioc_value}|{ioc_type}|{','.join(checkers_list)}"
    
    cached_data = get_cache_from_db(cache_key)
    if cached_data:
        cached_data['cached'] = True 
        return jsonify(cached_data)

    # ---------------------------------------------------------
    # 2. UPDATE STATS & JALANKAN SCAN (Real Scan)
    # ---------------------------------------------------------
    today_str = datetime.now().strftime('%Y-%m-%d')
    with STATS_LOCK:
        if today_str not in STATS_DATA:
            STATS_DATA[today_str] = 0
        STATS_DATA[today_str] += 1
        save_stats_to_disk()

    # Jalankan Scanning (Parallel)
    raw_results = run_parallel_checks(ioc_value, ioc_type, checkers_list)

    # ---------------------------------------------------------
    # 3. FORMATTING OUTPUT
    # ---------------------------------------------------------
    display_ioc = ioc_value.replace('.', '[.]') if ioc_type in ['ip', 'domain'] else ioc_value
    header = f"1. {display_ioc} {file_name}" if ioc_type in ['hash', 'ip'] else f"1. *.{display_ioc}"
    
    scan_lines = [header]
    def get_res(k): return str(raw_results.get(k, 'N/A'))
    
    scan_lines.append(f"* Cyfima .../10")
    if 'virustotal' in raw_results: scan_lines.append(f"* Virus Total {get_res('virustotal')}")
    scan_lines.append(f"* IBM X-change ...")
    if 'levelblue' in raw_results:  scan_lines.append(f"* OTX AlienVault {get_res('levelblue').lower()}")
    if 'ctx' in raw_results:        scan_lines.append(f"* CTX {get_res('ctx').lower()}")
    if 'abuseipdb' in raw_results:  scan_lines.append(f"* AbuseIPDB Score {get_res('abuseipdb')}")

    scan_output = "\n".join(scan_lines)

    # ---------------------------------------------------------
    # 4. CREATE SUMMARY & SAVE CACHE
    # ---------------------------------------------------------
    summary_data = {}
    if 'virustotal' in raw_results:
        val = get_res('virustotal')
        match = re.search(r'(\d+)/(\d+)', val)
        if match:
            summary_data['virustotal'] = {
                'score': int(match.group(1)), 
                'total': int(match.group(2))
            }
        else:
            summary_data['virustotal'] = {'score': 0, 'total': 95, 'error': val}

    if 'levelblue' in raw_results:
        val = get_res('levelblue')
        pulses = 0
        if "pulses" in val:
            try: pulses = int(val.split(' ')[0])
            except: pass
        summary_data['levelblue'] = {'pulses': pulses, 'status_text': val}

    if 'ctx' in raw_results:
        val = get_res('ctx').lower()
        status = 'Normal' if any(x in val for x in ['clean', 'benign', 'none', 'normal']) else 'Malicious'
        summary_data['ctx'] = {'status': status}

    if 'abuseipdb' in raw_results:
        summary_data['abuseipdb'] = {'score': get_res('abuseipdb')}

    final_response = {
        "ioc_value": ioc_value,
        "file_name": file_name,
        "scan_output": scan_output,
        "summary": summary_data,
        "cached": False
    }
    
    save_cache_to_db(cache_key, final_response)

    return jsonify(final_response)

# ==========================================
# 8. MAIN EXECUTION
# ==========================================

if __name__ == '__main__':
    load_templates_once()
    load_stats_from_disk()
    init_db()  # Inisialisasi DB Cache
    
    print("[SYSTEM] Multi CTI Agent Backend Started (Accessible on Network)")
    # host='0.0.0.0' adalah kunci agar bisa diakses dari luar
    app.run(host='0.0.0.0', port=5000, debug=True, use_reloader=False)
