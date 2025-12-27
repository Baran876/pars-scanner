#!/usr/bin/env python3
import socket
import requests
import whois
import os
import ssl
from datetime import datetime

# Renkler
KIRMIZI = '\033[91m'
YESIL = '\033[92m'
MAVI = '\033[94m'
SARI = '\033[93m'
RESET = '\033[0m'

def sertifika_bilgisi(domain):
    try:
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(socket.socket(), server_hostname=domain) as s:
            s.settimeout(3.0)
            s.connect((domain, 443))
            cert = s.getpeercert()
            
            # Sertifika Veren Şirket (Issuer)
            issuer = dict(x[0] for x in cert['issuer'])
            sirket = issuer.get('organizationName', 'Bilinmiyor')
            
            # Geçerlilik Tarihi
            bitis_str = cert['notAfter']
            bitis_tarihi = datetime.strptime(bitis_str, '%b %d %H:%M:%S %Y %Z')
            
            return sirket, bitis_tarihi.strftime('%d-%m-%Y')
    except:
        return "Alınamadı", "Alınamadı"

def tara():
    os.system('clear')
    print(f"{KIRMIZI}--- PARS V3: DERİN TARAMA ---{RESET}")
    hedef = input(f"{SARI}Hedef Site (örn: google.com): {RESET}").strip().replace("https://", "").replace("http://", "").split("/")[0]

    print(f"\n{MAVI}[*] Veriler analiz ediliyor...{RESET}\n")

    try:
        # 1. IP ve OS
        ip = socket.gethostbyname(hedef)
        print(f"{YESIL}[+] IP Adresi:{RESET} {ip}")

        # 2. Whois & Kuruluş Yılı
        w = whois.whois(hedef)
        kurulus = w.creation_date
        if isinstance(kurulus, list): kurulus = kurulus[0]
        kurulus_yili = kurulus.year if kurulus else "Bilinmiyor"
        
        print(f"{YESIL}[+] Kayıt Şirketi:{RESET} {w.registrar}")
        print(f"{YESIL}[+] Kuruluş Yılı:{RESET} {kurulus_yili}")
        print(f"{YESIL}[+] Kayıtlı Ülke:{RESET} {w.country}")

        # 3. SSL Sertifika Detayları
        ss_sirket, ss_tarih = sertifika_bilgisi(hedef)
        print(f"{YESIL}[+] Sertifika Sağlayıcı:{RESET} {ss_sirket}")
        print(f"{YESIL}[+] Sertifika Bitiş:{RESET} {ss_tarih}")

        # 4. Sunucu Yazılımı
        r = requests.get(f"https://{hedef}", timeout=5, headers={'User-Agent': 'Mozilla/5.0'})
        print(f"{YESIL}[+] Sunucu Yazılımı:{RESET} {r.headers.get('Server', 'Gizli')}")

    except Exception as e:
        print(f"{KIRMIZI}[!] Hata: {e}{RESET}")

if __name__ == "__main__":
    tara()
