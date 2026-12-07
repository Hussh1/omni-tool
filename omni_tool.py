import argparse
import base64
import datetime
import hashlib
import ipaddress
import json
import os
import platform
import re
import secrets
import shutil
import socket
import ssl
import string
import subprocess
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

BANNER = r"""
+----------------------------------------------------------------------+
|    ___  __  __ _   _ ___   _____ ___   ___  _                        |
|   / _ \|  \/  | \ | |_ _| |_   _/ _ \ / _ \| |                       |
|  | | | | |\/| |  \| || |    | || | | | | | | |                       |
|  | |_| | |  | | |\  || |    | || |_| | |_| | |___                    |
|   \___/|_|  |_|_| \_|___|   |_| \___/ \___/|_____|                   |
|              [ 40-in-1 Network & Security Panel | Hussh1 ]          |
+----------------------------------------------------------------------+
"""

TOOLS_CATALOG: dict[int, tuple[str, str]] = {
    1: ("Gateway IP", "Ağ geçidi / modem IP tespiti (WSL NAT fallback)"),
    2: ("Local IP & Host", "Yerel IP adresi ve hostname bilgisi"),
    3: ("Web Port Check", "80, 443, 8080, 8443 erişilebilirlik kontrolü"),
    4: ("Custom Port Scan", "Özel TCP port listesi tarama (-e 80,443)"),
    5: ("Common Ports", "Yaygın servis portlarını tarama"),
    6: ("Banner Grabbing", "Servis / HTTP banner başlığı okuma (-e port)"),
    7: ("HTTP Headers", "HTTP/HTTPS durum kodu ve güvenlik başlıkları"),
    8: ("TLS Certificate", "SSL/TLS sertifika sahibi ve bitiş tarihi"),
    9: ("DNS A Lookup", "Alan adını IPv4/IPv6 adreslerine çözümleme"),
    10: ("Reverse DNS", "IP adresi için PTR / hostname sorgulama"),
    11: ("ARP Table", "Yerel ağ ARP tablosunu görüntüleme"),
    12: ("Active Sockets", "Aktif bağlantılar / soket tablosu özeti"),
    13: ("Route Table", "Ağ yönlendirme tablosunu listeleme"),
    14: ("TCP RTT Ping", "Hedef porta TCP gecikme (ms) ölçümü"),
    15: ("Subnet /24 Scan", "Yerel /24 ağda aktif hostları bulma"),
    16: ("MAC & OUI", "MAC adresi biçimlendirme ve OUI ön eki"),
    17: ("System Info", "İşletim sistemi, mimari ve Python sürümü"),
    18: ("Env Variables", "PATH, USER, HOME, WSL, PROXY değişkenleri"),
    19: ("Path & Mode", "Dosya/klasör izinleri ve boyut bilgisi"),
    20: ("File SHA256", "Dosya bütünlüğü için SHA-256 özeti"),
    21: ("Text Hashes", "Metin için MD5, SHA1 ve SHA256 üretme"),
    22: ("File Hashes", "Dosya için SHA256 ve MD5 hesaplama"),
    23: ("Hash Verify", "Metin ve beklenen SHA256 karşılaştırma"),
    24: ("Base64 Codec", "Base64 şifreleme / çözme (dec:...)"),
    25: ("URL Codec", "URL encode / decode (dec:...)"),
    26: ("Hex Codec", "Hex encode / decode (dec:...)"),
    27: ("ROT13 Cipher", "ROT13 metin dönüştürme / çözme"),
    28: ("JWT Decoder", "JWT payload kısmını okuma"),
    29: ("Password Gen", "Güçlü rastgele parola / token üretme"),
    30: ("Password Entropy", "Parola uzunluğu ve entropi tahmini"),
    31: ("Dir Bruteforce", "Yaygın web dizin ve yollarını kontrol"),
    32: ("Robots & Security", "robots.txt ve security.txt okuma"),
    33: ("HTTP Methods", "OPTIONS, HEAD ve GET yanıt kontrolü"),
    34: ("URL Parser", "URL bileşenlerini (host, port, path) ayırma"),
    35: ("Log IP Extractor", "Log dosyasından IP adreslerini çıkarma"),
    36: ("Regex Extractor", "Metin/dosyadan IPv4 ve e-posta bulma"),
    37: ("JSON Formatter", "JSON doğrulama ve okunaklı biçimleme"),
    38: ("Epoch <-> Date", "Unix timestamp ile UTC tarih dönüşümü"),
    39: ("CIDR Calculator", "CIDR ağ maskesi ve kullanılabilir host sayısı"),
    40: ("Quick Recon", "Gateway + Yerel IP + Açık port hızlı özet"),
}

COMMON_PORTS = [21, 22, 23, 53, 80, 110, 143, 443, 445, 554, 3306, 3389, 8080, 8443]
COMMON_DIRS = ["admin", "login", "dashboard", "api", "robots.txt", ".git/HEAD", "config", "backup", "status", "health"]


def print_tool_panel() -> None:
    print("=" * 114)
    print("                                          [ 40 ARAÇ PANELİ ]")
    print("=" * 114)
    for idx in range(1, 21):
        left_name, left_desc = TOOLS_CATALOG[idx]
        right_idx = idx + 20
        right_name, right_desc = TOOLS_CATALOG[right_idx]
        left_col = f"[{idx:02d}] {left_name:<15} - {left_desc[:30]:<30}"
        right_col = f"[{right_idx:02d}] {right_name:<15} - {right_desc[:30]:<30}"
        print(f"{left_col} | {right_col}")
    print("=" * 114)


def is_wsl() -> bool:
    try:
        with open("/proc/version", "r", encoding="utf-8") as f:
            v = f.read().lower()
            return "microsoft" in v or "wsl" in v
    except Exception:
        return False


def is_virtual_wsl_ip(ip: str) -> bool:
    parts = ip.split(".")
    if len(parts) != 4:
        return False
    try:
        o1, o2 = int(parts[0]), int(parts[1])
        return o1 == 172 and 16 <= o2 <= 31
    except ValueError:
        return False


def parse_ipconfig_gateway(out: str) -> str | None:
    for line in out.splitlines():
        if "Default Gateway" in line or "Varsayılan Ağ Geçidi" in line:
            m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", line)
            if m:
                ip = m.group(1)
                if ip != "0.0.0.0" and not is_virtual_wsl_ip(ip):
                    return ip
    return None


def get_gateway() -> str | None:
    sys_name = platform.system().lower()
    if "windows" in sys_name:
        try:
            out = subprocess.check_output(["ipconfig"], text=True, errors="ignore")
            return parse_ipconfig_gateway(out)
        except Exception:
            return None

    linux_gw = None
    try:
        with open("/proc/net/route", "r", encoding="utf-8") as f:
            for line in f.readlines()[1:]:
                parts = line.strip().split()
                if len(parts) >= 3 and parts[1] == "00000000":
                    h = parts[2]
                    linux_gw = ".".join(str(int(h[i:i + 2], 16)) for i in (6, 4, 2, 0))
                    break
    except Exception:
        pass

    if not linux_gw:
        try:
            out = subprocess.check_output(["ip", "route"], text=True, errors="ignore")
            m = re.search(r"default via (\d{1,3}(?:\.\d{1,3}){3})", out)
            if m:
                linux_gw = m.group(1)
        except Exception:
            pass

    if is_wsl() and (not linux_gw or is_virtual_wsl_ip(linux_gw)):
        ipconfig_bin = shutil.which("ipconfig.exe") or "/mnt/c/Windows/System32/ipconfig.exe"
        try:
            out = subprocess.check_output([ipconfig_bin], text=True, errors="ignore")
            gw = parse_ipconfig_gateway(out)
            if gw:
                return gw
        except Exception:
            pass
    return linux_gw


def get_local_ip() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except Exception:
        return "127.0.0.1"


def scan_tcp_ports(target: str, ports: list[int], timeout: float = 0.7) -> list[int]:
    open_ports = []

    def _check(p: int) -> int | None:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                if s.connect_ex((target, p)) == 0:
                    return p
        except Exception:
            pass
        return None

    with ThreadPoolExecutor(max_workers=25) as ex:
        for res in ex.map(_check, ports):
            if res is not None:
                open_ports.append(res)
    return sorted(open_ports)


def run_cmd_preview(cmd: list[str], limit: int = 25) -> str:
    try:
        out = subprocess.check_output(cmd, text=True, errors="ignore")
        lines = out.splitlines()
        return "\n".join(lines[:limit]) if lines else "(Boş çıktı)"
    except Exception as e:
        return f"Hata: {e}"


def normalize_url(target: str) -> str:
    if not target.startswith(("http://", "https://")):
        return f"http://{target}"
    return target


def execute_tool(tool_id: int, target: str | None = None, extra: str | None = None) -> str:
    gw = target or get_gateway() or "192.168.1.1"
    val = extra or ""

    if tool_id == 1:
        return f"Tespit edilen ağ geçidi: {get_gateway() or 'Bulunamadı'}"
    if tool_id == 2:
        return f"Hostname: {socket.gethostname()} | Yerel IP: {get_local_ip()}"
    if tool_id == 3:
        ports = scan_tcp_ports(gw, [80, 443, 8080, 8443], 0.8)
        return f"Hedef {gw} erişilebilir web portları: {ports}"
    if tool_id == 4:
        port_list = [int(x) for x in (val or "80,443").split(",") if x.strip().isdigit()]
        return f"{gw} açık portlar: {scan_tcp_ports(gw, port_list, 0.8)}"
    if tool_id == 5:
        return f"{gw} yaygın portlar: {scan_tcp_ports(gw, COMMON_PORTS, 0.6)}"
    if tool_id == 6:
        p = int(val) if val.isdigit() else 80
        try:
            with socket.create_connection((gw, p), timeout=1.5) as s:
                s.settimeout(1.5)
                if p in (80, 8080):
                    s.sendall(f"HEAD / HTTP/1.0\r\nHost: {gw}\r\n\r\n".encode())
                return s.recv(1024).decode("utf-8", errors="ignore").strip() or "Boş banner"
        except Exception as e:
            return f"Banner alınamadı: {e}"
    if tool_id == 7:
        url = normalize_url(gw)
        try:
            ctx = ssl._create_unverified_context()
            req = urllib.request.Request(url, headers={"User-Agent": "OmniTool/1.0"})
            with urllib.request.urlopen(req, timeout=3, context=ctx) as r:
                hdrs = dict(r.headers)
                interesting = {k: hdrs.get(k) for k in ("Server", "X-Frame-Options", "Content-Security-Policy", "X-Content-Type-Options") if k in hdrs}
                return f"URL: {url} | Status: {r.status} | Headers: {interesting}"
        except Exception as e:
            return f"HTTP hatası: {e}"
    if tool_id == 8:
        host = gw.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]
        try:
            ctx = ssl._create_unverified_context()
            with socket.create_connection((host, 443), timeout=3) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
                    return f"Host: {host} | Subject: {cert.get('subject')} | NotAfter: {cert.get('notAfter')}"
        except Exception as e:
            return f"TLS kontrol hatası: {e}"
    if tool_id == 9:
        domain = gw.replace("https://", "").replace("http://", "").split("/")[0]
        try:
            infos = socket.getaddrinfo(domain, None)
            ips = sorted({i[4][0] for i in infos})
            return f"{domain} -> {', '.join(ips)}"
        except Exception as e:
            return f"DNS hatası: {e}"
    if tool_id == 10:
        try:
            name, aliases, _ = socket.gethostbyaddr(gw)
            return f"{gw} -> {name} (aliases: {aliases})"
        except Exception as e:
            return f"PTR bulunamadı: {e}"
    if tool_id == 11:
        if os.path.exists("/proc/net/arp"):
            with open("/proc/net/arp", "r", encoding="utf-8") as f:
                return f.read().strip()
        return run_cmd_preview(["arp", "-a"])
    if tool_id == 12:
        if os.path.exists("/proc/net/tcp"):
            with open("/proc/net/tcp", "r", encoding="utf-8") as f:
                return "\n".join(f.read().splitlines()[:20])
        return run_cmd_preview(["netstat", "-ano"])
    if tool_id == 13:
        if os.path.exists("/proc/net/route"):
            with open("/proc/net/route", "r", encoding="utf-8") as f:
                return f.read().strip()
        return run_cmd_preview(["route", "print"])
    if tool_id == 14:
        t0 = time.perf_counter()
        try:
            with socket.create_connection((gw, 80), timeout=1.5):
                pass
            rtt = (time.perf_counter() - t0) * 1000
            return f"{gw}:80 TCP RTT = {rtt:.2f} ms"
        except Exception as e:
            return f"RTT ölçülemedi: {e}"
    if tool_id == 15:
        base = ".".join(gw.split(".")[:3])
        hosts = [f"{base}.{i}" for i in range(1, 255)]
        alive = []

        def _ping_tcp(h: str) -> str | None:
            for p in (80, 443, 53, 22):
                try:
                    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                        s.settimeout(0.25)
                        if s.connect_ex((h, p)) == 0:
                            return h
                except Exception:
                    pass
            return None

        with ThreadPoolExecutor(max_workers=50) as ex:
            for r in ex.map(_ping_tcp, hosts):
                if r:
                    alive.append(r)
        return f"Aktif hostlar ({base}.0/24): {alive}"
    if tool_id == 16:
        clean = re.sub(r"[^0-9A-Fa-f]", "", val or "001122334455").upper()
        if len(clean) != 12:
            return "Geçerli 12 hex karakterli MAC girin (ör. 00:11:22:33:44:55)"
        mac_colon = ":".join(clean[i:i + 2] for i in range(0, 12, 2))
        return f"MAC: {mac_colon} | OUI: {clean[:6]}"
    if tool_id == 17:
        return f"OS: {platform.system()} {platform.release()} | Arch: {platform.machine()} | Python: {platform.python_version()}"
    if tool_id == 18:
        keys = sorted(k for k in os.environ if any(w in k.upper() for w in ("PATH", "USER", "HOME", "WSL", "PROXY")))
        return "\n".join(f"{k}={os.environ.get(k)}" for k in keys)
    if tool_id == 19:
        path = val or "."
        if not os.path.exists(path):
            return f"Yol bulunamadı: {path}"
        st = os.stat(path)
        return f"Path: {path} | Mode: {oct(st.st_mode)} | Size: {st.st_size} bytes"
    if tool_id == 20:
        path = val or __file__
        if not os.path.isfile(path):
            return f"Dosya bulunamadı: {path}"
        h = hashlib.sha256(open(path, "rb").read()).hexdigest()
        return f"SHA256 ({path}): {h}"
    if tool_id == 21:
        text = (val or "test").encode()
        return f"MD5: {hashlib.md5(text).hexdigest()}\nSHA1: {hashlib.sha1(text).hexdigest()}\nSHA256: {hashlib.sha256(text).hexdigest()}"
    if tool_id == 22:
        p = val or __file__
        if not os.path.isfile(p):
            return f"Dosya yok: {p}"
        data = open(p, "rb").read()
        return f"SHA256: {hashlib.sha256(data).hexdigest()}\nMD5: {hashlib.md5(data).hexdigest()}"
    if tool_id == 23:
        parts = val.split(":", 1) if ":" in val else (val, "")
        digest = hashlib.sha256(parts[0].encode()).hexdigest()
        return f"SHA256: {digest} | Eşleşme: {digest.lower() == parts[1].strip().lower()}"
    if tool_id == 24:
        if val.startswith("dec:"):
            raw = val[4:].strip()
            return base64.b64decode(raw + "=" * ((4 - len(raw) % 4) % 4)).decode("utf-8", errors="ignore")
        return base64.b64encode((val or "omni_tool").encode()).decode()
    if tool_id == 25:
        if val.startswith("dec:"):
            return urllib.parse.unquote(val[4:])
        return urllib.parse.quote(val or "a b&c=1")
    if tool_id == 26:
        if val.startswith("dec:"):
            return bytes.fromhex(val[4:].strip()).decode("utf-8", errors="ignore")
        return (val or "omni").encode().hex()
    if tool_id == 27:
        txt = val or "hello"
        trans = str.maketrans(
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
            "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm",
        )
        return txt.translate(trans)
    if tool_id == 28:
        try:
            payload = val.split(".")[1]
            payload += "=" * ((4 - len(payload) % 4) % 4)
            return base64.urlsafe_b64decode(payload).decode("utf-8", errors="ignore")
        except Exception as e:
            return f"JWT çözümlenemedi: {e}"
    if tool_id == 29:
        length = int(val) if val.isdigit() else 20
        alphabet = string.ascii_letters + string.digits + "!@#$%^&*"
        return "".join(secrets.choice(alphabet) for _ in range(length))
    if tool_id == 30:
        pw = val or "ChangeMe123!"
        pool = 0
        if any(c.islower() for c in pw): pool += 26
        if any(c.isupper() for c in pw): pool += 26
        if any(c.isdigit() for c in pw): pool += 10
        if any(not c.isalnum() for c in pw): pool += 32
        entropy = len(pw) * (pool.bit_length() or 1)
        return f"Uzunluk: {len(pw)} | Yaklaşık Entropi: {entropy} bit"
    if tool_id == 31:
        base_url = normalize_url(gw).rstrip("/")
        found = []
        ctx = ssl._create_unverified_context()
        for d in COMMON_DIRS:
            u = f"{base_url}/{d}"
            try:
                with urllib.request.urlopen(u, timeout=1.5, context=ctx) as r:
                    found.append(f"{u} [{r.status}]")
            except Exception:
                pass
        return f"Bulunan yollar: {found}"
    if tool_id == 32:
        base_url = normalize_url(gw).rstrip("/")
        for path in ("/robots.txt", "/.well-known/security.txt"):
            try:
                with urllib.request.urlopen(base_url + path, timeout=2) as r:
                    return f"--- {path} ---\n" + r.read(600).decode("utf-8", errors="ignore")
            except Exception:
                pass
        return "robots.txt / security.txt bulunamadı."
    if tool_id == 33:
        url = normalize_url(gw)
        results = {}
        ctx = ssl._create_unverified_context()
        for method in ("OPTIONS", "HEAD", "GET"):
            try:
                req = urllib.request.Request(url, method=method)
                with urllib.request.urlopen(req, timeout=2, context=ctx) as r:
                    results[method] = r.status
            except Exception as e:
                results[method] = str(e)
        return str(results)
    if tool_id == 34:
        p = urllib.parse.urlparse(normalize_url(val or gw))
        return f"Scheme: {p.scheme} | Host: {p.hostname} | Port: {p.port} | Path: {p.path} | Query: {p.query}"
    if tool_id == 35:
        if not os.path.isfile(val):
            return "Geçerli bir log dosyası yolu verin (--extra /var/log/...)."
        txt = open(val, "r", encoding="utf-8", errors="ignore").read()
        ips = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", txt)
        return f"Toplam IP eşleşmesi: {len(ips)} | İlk 10: {ips[:10]}"
    if tool_id == 36:
        sample = val if os.path.isfile(val) is False and val else (open(val, "r", encoding="utf-8", errors="ignore").read() if val else "")
        ips = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", sample)
        mails = re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", sample)
        return f"IPs: {ips} | Emails: {mails}"
    if tool_id == 37:
        try:
            return json.dumps(json.loads(val or '{"status":"ok"}'), indent=2, ensure_ascii=False)
        except Exception as e:
            return f"Geçersiz JSON: {e}"
    if tool_id == 38:
        if val.isdigit():
            dt = datetime.datetime.fromtimestamp(int(val), tz=datetime.timezone.utc)
            return dt.isoformat()
        return str(int(time.time()))
    if tool_id == 39:
        try:
            net = ipaddress.ip_network(val or "192.168.1.0/24", strict=False)
            return f"Network: {net} | Netmask: {net.netmask} | Usable Hosts: {max(net.num_addresses - 2, 0)}"
        except Exception as e:
            return f"CIDR hatası: {e}"
    if tool_id == 40:
        detected = get_gateway() or "192.168.1.1"
        open_p = scan_tcp_ports(detected, [53, 80, 443, 8080, 8443], 0.7)
        return f"Gateway: {detected} | Local IP: {get_local_ip()} | Open Ports: {open_p}"

    return "Geçersiz araç numarası (1-40 arası seçin)."


def main():
    print(BANNER)
    print_tool_panel()

    parser = argparse.ArgumentParser(description="40-in-1 Python Network & Security CLI")
    parser.add_argument("-t", "--tool", type=int, help="Tool ID (1-40)")
    parser.add_argument("-i", "--target", help="Target IP, domain, or URL")
    parser.add_argument("-e", "--extra", help="Extra parameter (ports, text, path, CIDR, etc.)")
    args = parser.parse_args()

    if args.tool:
        print(execute_tool(args.tool, args.target, args.extra))
        return

    print("Kullanmak istediğin aracın numarasını gir (paneli tekrar görmek için 'p', çıkmak için 'q'):")
    while True:
        choice = input("\nAraç No [1-40 / p / q]: ").strip().lower()
        if choice == "q":
            break
        if choice == "p":
            print_tool_panel()
            continue
        if not choice.isdigit() or not (1 <= int(choice) <= 40):
            print("1 ile 40 arasında bir numara, 'p' veya 'q' girin.")
            continue
        tid = int(choice)
        name, desc = TOOLS_CATALOG[tid]
        print(f"[*] Seçilen Araç [{tid:02d}] {name}: {desc}")
        tgt = input("Hedef (IP/domain/URL, boş bırakılabilir): ").strip() or None
        ext = input("Ek parametre (opsiyonel): ").strip() or None
        print("-" * 65)
        print(execute_tool(tid, tgt, ext))
        print("-" * 65)


if __name__ == "__main__":
    main()