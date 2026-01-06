import os
import time
import requests
import socket
from dotenv import load_dotenv
from requests.adapters import HTTPAdapter
from urllib3.poolmanager import PoolManager

# --- KONFIGURASI ADAPTER UNTUK MEMAKSA IPV4 ---
# Class ini berguna jika jaringan kamu dual-stack (IPv4/IPv6) tapi bermasalah koneksinya
# Ini akan memaksa requests menggunakan interface IPv4.
class IPv4SourceAdapter(HTTPAdapter):
    def __init__(self, source_address='0.0.0.0', **kwargs):
        self.source_address = (source_address, 0)
        super(IPv4SourceAdapter, self).__init__(**kwargs)

    def init_poolmanager(self, connections, maxsize, block=False):
        self.poolmanager = PoolManager(
            num_pools=connections, maxsize=maxsize,
            block=block,
            source_address=self.source_address
        )

# --- SETUP ENV & SESSION ---

# Load env variables
dotenv_path = os.path.join(os.path.dirname(__file__), '..', '.env')
load_dotenv(dotenv_path)

API_KEY = os.getenv("ABUSEIPDB_API_KEY")

# Inisialisasi Session
ABUSEIPDB_SESSION = requests.Session()

# 1. Mount Adapter IPv4 ke session untuk protokol http dan https
# Ini solusi ampuh mengatasi "hanging" atau timeout yang tidak jelas penyebabnya
adapter = IPv4SourceAdapter()
ABUSEIPDB_SESSION.mount('http://', adapter)
ABUSEIPDB_SESSION.mount('https://', adapter)

# 2. Update Headers (PENTING: User-Agent)
ABUSEIPDB_SESSION.headers.update({
    "Accept": "application/json",
    "Key": API_KEY,
    # Menggunakan User-Agent browser agar tidak diblokir firewall AbuseIPDB
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
})
def check_abuseipdb(ioc_value, ioc_type, retries=3, delay=3): # Delay naik jadi 3s
    
    if ioc_type != 'ip':
        return "N/A"

    if not API_KEY:
        print("[!] Error AbuseIPDB: API Key tidak ditemukan di .env")
        return "Auth Error"
    
    url = "https://api.abuseipdb.com/api/v2/check"
    params = {
        "ipAddress": ioc_value,
        "maxAgeInDays": "30"  # REVISI 1: Turunkan ke 30 hari biar cepat
    }

    for attempt in range(1, retries + 1):
        try:
            # REVISI 2: Naikkan Read Timeout ke 30 detik
            response = ABUSEIPDB_SESSION.get(url, params=params, timeout=(10, 30))

            # ... (kode handling status code sama seperti sebelumnya) ...
            if response.status_code in [401, 403]: return "Auth Error"
            if response.status_code == 429: return "Rate Limit"
            if response.status_code >= 500:
                print(f"⚠️  AbuseIPDB Server Error. Retrying...")
                time.sleep(delay)
                continue

            response.raise_for_status()
            data = response.json().get("data")
            if not data: return "Error No Data"
            
            return str(data.get("abuseConfidenceScore", 0))

        except requests.exceptions.ReadTimeout:
            print(f"⚠️  Read Timeout (Server lambat) - Percobaan {attempt}/{retries}")
            # Progressive delay: Tunggu makin lama setiap gagal (3s, 6s, 9s...)
            time.sleep(delay * attempt) 
            continue
            
        except (requests.exceptions.ConnectTimeout, requests.exceptions.ConnectionError) as e:
            print(f"⚠️  Koneksi Bermasalah: {e}")
            time.sleep(delay)
            continue
            
        except Exception as e:
            print(f"[!] Error AbuseIPDB Fatal: {e}")
            return "Error"

    return "Error: Timeout"