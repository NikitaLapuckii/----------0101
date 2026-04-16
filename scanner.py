import os
import sys
import time
import hashlib
import base64
import logging
import argparse
import requests
from typing import Dict, Optional, List

API_KEY = os.environ.get("VT_API_KEY")
BASE_URL = "https://www.virustotal.com/api/v3"
HEADERS = {"x-apikey": API_KEY} if API_KEY else {}

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-8s | %(message)s",
    handlers=[
        logging.FileHandler("virustotal.log", encoding="utf-8"),
        logging.StreamHandler(sys.stdout)
    ]
)
logger = logging.getLogger(__name__)

def wait_for_rate_limit():
    time.sleep(16)

def calculate_sha256(file_path: str) -> str:
    sha256_hash = hashlib.sha256()
    with open(file_path, "rb") as f:
        for byte_block in iter(lambda: f.read(4096), b""):
            sha256_hash.update(byte_block)
    return sha256_hash.hexdigest()

def base64_url_encode(url: str) -> str:
    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")

def parse_stats(stats: Dict[str, int]) -> Dict[str, int]:
    return {
        "malicious": stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
        "harmless": stats.get("harmless", 0),
        "undetected": stats.get("undetected", 0)
    }

def print_report(stats: dict, av_results: Optional[dict] = None, categories: Optional[List[str]] = None):
    print("\n" + "="*45)
    print("  РЕЗУЛЬТАТЫ АНАЛИЗА VIRUSTOTAL")
    print("="*45)
    for k, v in stats.items():
        color = "🔴" if k == "malicious" else "🟡" if k == "suspicious" else "🟢" if k == "harmless" else "⚪"
        print(f"  {color} {k.capitalize():<12}: {v}")
        
    if categories:
        print(f"  Категории   : {', '.join(categories)}")
        
    if av_results:
        threats = {k: v for k, v in av_results.items() if v.get("category") in ("malicious", "suspicious")}
        if threats:
            print("\n   Обнаружения антивирусов:")
            for engine, info in threats.items():
                print(f"    • {engine}: {info.get('result', 'N/A')}")
    print("="*45 + "\n")

def get_file_report(file_hash: str) -> Optional[dict]:
    logger.info(f"Проверка отчета для хеша: {file_hash}")
    wait_for_rate_limit()
    try:
        response = requests.get(f"{BASE_URL}/files/{file_hash}", headers=HEADERS)
        if response.status_code == 200:
            logger.info("Отчет найден в базе.")
            return response.json()
        elif response.status_code == 404:
            logger.info("Отчет не найден. Требуется загрузка файла.")
            return None
        elif response.status_code == 429:
            logger.warning("Превышен лимит запросов. Ожидание...")
            time.sleep(60)
            return get_file_report(file_hash)
        else:
            response.raise_for_status()
    except requests.RequestException as e:
        logger.error(f"Ошибка сети/API: {e}")
        return None

def upload_file(file_path: str) -> Optional[str]:
    file_size = os.path.getsize(file_path)
    if file_size > 32 * 1024 * 1024:
        logger.warning(f"Файл слишком большой ({file_size/1024**2:.1f} МБ). Лимит бесплатного тарифа: 32 МБ.")
        print(" Файл превышает 32 МБ. Проверка невозможна на бесплатном тарифе.")
        return None

    logger.info(f"Загрузка файла: {file_path}")
    wait_for_rate_limit()
    try:
        with open(file_path, "rb") as f:
            response = requests.post(f"{BASE_URL}/files", headers=HEADERS, files={"file": (os.path.basename(file_path), f)})
        
        if response.status_code == 200:
            return response.json()["data"]["id"]
        response.raise_for_status()
    except requests.RequestException as e:
        logger.error(f"Ошибка загрузки: {e}")
        return None

def get_analysis(analysis_id: str) -> Optional[dict]:
    logger.info(f"Ожидание завершения анализа: {analysis_id}")
    url = f"{BASE_URL}/analyses/{analysis_id}"
    
    for _ in range(12):
        wait_for_rate_limit()
        try:
            response = requests.get(url, headers=HEADERS)
            if response.status_code == 200:
                data = response.json()["data"]["attributes"]
                if data["status"] == "completed":
                    return data
            elif response.status_code == 429:
                time.sleep(60)
                continue
        except requests.RequestException as e:
            logger.error(f"Ошибка получения анализа: {e}")
            time.sleep(5)
    logger.warning("Анализ не завершился за отведенное время.")
    return None

def scan_file(file_path: str):
    if not os.path.exists(file_path):
        print(" Ошибка: Файл не найден.")
        return

    print(" Шаг 1: Вычисляем SHA-256 файла...")
    file_hash = calculate_sha256(file_path)
    print(f" Хеш: {file_hash}\n")

    print(" Шаг 2: Проверяем наличие отчета в базе...")
    report = get_file_report(file_hash)

    if report:
        stats = parse_stats(report["data"]["attributes"]["last_analysis_stats"])
        av_res = report["data"]["attributes"].get("last_analysis_results", {})
        print_report(stats, av_res)
    else:
        print("Файл новый. Загрузка на анализ...")
        analysis_id = upload_file(file_path)
        if not analysis_id: return

        print("Анализ выполняется (обычно 15-40 сек)...")
        result = get_analysis(analysis_id)
        if result:
            stats = parse_stats(result.get("stats", {}))
            print_report(stats)
        else:
            print("Анализ в процессе. Проверьте позже: `python scanner.py --hash <хеш>`")

def scan_url(url: str):
    """Проверка URL-адреса (F8-F11)."""
    print(f"Отправка URL на анализ: {url}")
    wait_for_rate_limit()
    try:
        response = requests.post(f"{BASE_URL}/urls", headers=HEADERS, data={"url": url})
        if response.status_code == 200:
            analysis_id = response.json()["data"]["id"]
            print("Ожидание анализа URL...")
            result = get_analysis(analysis_id)
            if result:
                stats = parse_stats(result.get("stats", {}))
                categories = result.get("categories", [])
                print_report(stats, categories=categories)
        elif response.status_code == 400:
            print("Ошибка: Неверный формат URL.")
        else:
            response.raise_for_status()
    except requests.RequestException as e:
        logger.error(f"Ошибка проверки URL: {e}")

def scan_hash(hash_val: str):
    print(f"Поиск отчета для хеша: {hash_val}")
    report = get_file_report(hash_val)
    if report:
        stats = parse_stats(report["data"]["attributes"]["last_analysis_stats"])
        av_res = report["data"]["attributes"].get("last_analysis_results", {})
        print_report(stats, av_res)
    else:
        print("Отчет по данному хешу не найден. Попробуйте загрузить файл вручную.")

def interactive_mode():
    while True:
        print("\n=== VIRUSTOTAL SCANNER ===")
        print("1. Проверить файл")
        print("2. Проверить URL")
        print("3. Проверить по хешу (SHA-256)")
        print("4. Выход")
        choice = input("Выберите действие: ").strip()

        if choice == "1":
            path = input("Путь к файлу: ").strip().strip('"')
            scan_file(path)
        elif choice == "2":
            url = input(" URL: ").strip()
            scan_url(url)
        elif choice == "3":
            h = input("SHA-256 хеш: ").strip()
            scan_hash(h)
        elif choice == "4":
            print("Завершение работы.")
            break
        else:
            print("Неверный выбор. Попробуйте снова.")

def validate_api_key():
    if not API_KEY:
        logging.critical("Ошибка: Системная переменная VT_API_KEY не найдена.")
        logging.critical("Установите её через: [Environment]::SetEnvironmentVariable('VT_API_KEY', 'ваш_ключ', 'User')")
        sys.exit(1)

def main():
    validate_api_key()
    parser = argparse.ArgumentParser(description="Анализатор файлов и URL через VirusTotal API v3")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--file", help="Путь к локальному файлу")
    group.add_argument("--url", help="URL-адрес для проверки")
    group.add_argument("--hash", help="SHA-256 хеш файла")
    args = parser.parse_args()

    if not any([args.file, args.url, args.hash]):
        interactive_mode()
    else:
        if args.file: scan_file(args.file)
        elif args.url: scan_url(args.url)
        elif args.hash: scan_hash(args.hash)

if __name__ == "__main__":
    main()