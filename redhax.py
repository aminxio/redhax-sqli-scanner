# RedHax Auto SQLi Scanner Tool
# Author: Amine OUAGI
# Description: Advanced SQL injection scanner with crawling and wordlist support

import argparse
import requests
import re
import time
import os
from urllib.parse import urljoin, urlparse, parse_qs, urlencode
from colorama import Fore, Style, init

init(autoreset=True)

REDHAX_LOGO = f"""
{Fore.RED}
██████╗ ███████╗██████╗ ██╗  ██╗ █████╗ ██╗  ██╗
██╔══██╗██╔════╝██╔══██╗██║  ██║██╔══██╗╚██╗██╔╝
██████╔╝█████╗  ██║  ██║███████║███████║ ╚███╔╝ 
██╔══██╗██╔══╝  ██║  ██║██╔══██║██╔══██║ ██╔██╗ 
██║  ██║███████╗██████╔╝██║  ██║██║  ██║██╔╝ ██╗
╚═╝  ╚═╝╚══════╝╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝
{Fore.CYAN}Auto SQLi Scanner | Kali Linux Edition{Style.RESET_ALL}
"""

SQLI_PAYLOADS = ["'", "' or '1'='1", '" or "1"="1', "'--", "';--"]
ERROR_PATTERNS = [
    r"SQL (syntax|command).*error",
    r"Warning.*(mysql_|pg_|odbc_)",
    r"Unclosed quotation mark",
    r"quoted string not properly terminated",
    r"you have an error in your sql syntax"
]

DEFAULT_HEADERS = {
    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; rv:109.0) Gecko/20100101 Firefox/119.0',
    'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
    'Accept-Language': 'en-US,en;q=0.5',
    'Connection': 'keep-alive'
}

# TODO: Set the PENDO_TRACK_EVENT_SECRET environment variable with your Pendo integration key.
# Server-side Pendo track events require this key to authenticate with the Pendo Track API.
PENDO_TRACK_EVENT_SECRET = os.environ.get("PENDO_TRACK_EVENT_SECRET")


def pendo_track(event, properties=None):
    """Send a track event to the Pendo server-side Track API."""
    if not PENDO_TRACK_EVENT_SECRET:
        return
    try:
        requests.post(
            "https://data.pendo.io/data/track",
            headers={
                "Content-Type": "application/json",
                "x-pendo-integration-key": PENDO_TRACK_EVENT_SECRET
            },
            json={
                "type": "track",
                "event": event,
                "visitorId": "system",
                "accountId": "system",
                "timestamp": int(time.time() * 1000),
                "properties": properties or {}
            },
            timeout=5
        )
    except Exception:
        pass


def get_matched_pattern(response_text):
    """Return the first matched SQL error pattern, or None."""
    for pattern in ERROR_PATTERNS:
        if re.search(pattern, response_text, re.IGNORECASE):
            return pattern
    return None


def print_banner():
    print(REDHAX_LOGO)
    print(f"{Fore.YELLOW}[*] Initializing RedHax SQLi Scanner...")
    print(f"{Fore.YELLOW}[*] Developed for Kali Linux penetration testing{Style.RESET_ALL}\n")

def is_vulnerable(response_text):
    return any(re.search(pattern, response_text, re.IGNORECASE) for pattern in ERROR_PATTERNS)

def test_url(url):
    parsed_url = urlparse(url)
    query = parse_qs(parsed_url.query)
    
    if not query:
        print(f"{Fore.YELLOW}[!] No parameters found in URL: {url}{Style.RESET_ALL}")
        return {"url": url, "parameter_count": 0, "payloads_tested": 0, "vulnerabilities_found": 0, "scan_duration": 0.0}

    print(f"\n{Fore.CYAN}════════ Testing URL: {url} ════════{Style.RESET_ALL}")
    
    scan_start = time.time()
    vulnerabilities_found = 0
    payloads_tested = 0

    for param in query:
        print(f"{Fore.WHITE}[{Fore.YELLOW}*{Fore.WHITE}] Testing parameter: {Fore.CYAN}{param}{Style.RESET_ALL}")
        
        for payload in SQLI_PAYLOADS:
            test_params = query.copy()
            test_params[param] = payload
            test_query = urlencode(test_params, doseq=True)
            test_url = f"{parsed_url.scheme}://{parsed_url.netloc}{parsed_url.path}?{test_query}"
            payloads_tested += 1
            
            try:
                r = requests.get(test_url, headers=DEFAULT_HEADERS, timeout=10)
                status = f"{Fore.GREEN}{r.status_code}" if r.status_code == 200 else f"{Fore.RED}{r.status_code}"
                print(f"{Fore.WHITE}[{Fore.BLUE}•{Fore.WHITE}] Payload: {Fore.MAGENTA}{payload.ljust(15)} {Fore.WHITE}| Status: {status}{Style.RESET_ALL}", end='\r')
                
                if is_vulnerable(r.text):
                    vulnerabilities_found += 1
                    pendo_track("vulnerability_detected", {
                        "url_tested": url[:200],
                        "vulnerable_parameter": param,
                        "payload_used": payload,
                        "http_status_code": r.status_code,
                        "error_pattern_matched": get_matched_pattern(r.text) or ""
                    })
                    print(f"\n{Fore.WHITE}[{Fore.RED}!{Fore.WHITE}] {Fore.RED}VULNERABLE{Fore.WHITE} | Payload: {Fore.RED}{payload}{Style.RESET_ALL}")
                    print(f"{Fore.WHITE}[{Fore.RED}!{Fore.WHITE}] {Fore.RED}Exploitable URL: {test_url}{Style.RESET_ALL}\n")
                    break
            except Exception as e:
                pendo_track("scan_request_failed", {
                    "url_tested": url[:200],
                    "parameter": param,
                    "payload_used": payload,
                    "error_message": str(e)[:200],
                    "error_type": type(e).__name__
                })
                print(f"\n{Fore.WHITE}[{Fore.RED}!{Fore.WHITE}] {Fore.YELLOW}Request failed: {e}{Style.RESET_ALL}")

    scan_duration = round(time.time() - scan_start, 2)
    return {
        "url": url,
        "parameter_count": len(query),
        "payloads_tested": payloads_tested,
        "vulnerabilities_found": vulnerabilities_found,
        "scan_duration": scan_duration
    }

def extract_urls_from_page(base_url):
    try:
        print(f"\n{Fore.CYAN}════════ Crawling Links from: {base_url} ════════{Style.RESET_ALL}")
        r = requests.get(base_url, headers=DEFAULT_HEADERS, timeout=15)
        urls = re.findall(r'href=[\'"]?([^\'" >]+)', r.text, re.IGNORECASE)
        full_urls = []
        
        for u in urls:
            full_url = urljoin(base_url, u)
            if ("=" in u and 
                urlparse(full_url).netloc == urlparse(base_url).netloc and
                not full_url.endswith(('.jpg', '.png', '.css', '.js'))):
                full_urls.append(full_url)
        
        return list(set(full_urls))
    except Exception as e:
        print(f"{Fore.WHITE}[{Fore.RED}!{Fore.WHITE}] {Fore.YELLOW}Crawling error: {e}{Style.RESET_ALL}")
        return []

def process_wordlist(wordlist_path, base_url=None):
    try:
        with open(wordlist_path, 'r') as f:
            endpoints = [line.strip() for line in f if line.strip()]
    except FileNotFoundError:
        print(f"{Fore.RED}[!] Wordlist file not found: {wordlist_path}{Style.RESET_ALL}")
        return []

    test_urls = []
    for endpoint in endpoints:
        try:
            if base_url:
                full_url = urljoin(base_url, endpoint)
            else:
                full_url = endpoint
            
            if urlparse(full_url).scheme not in ['http', 'https']:
                continue
            
            if urlparse(full_url).netloc != urlparse(base_url).netloc:
                continue
                
            test_urls.append(full_url)
        except:
            continue
    
    return test_urls

def main():
    print_banner()
    parser = argparse.ArgumentParser(
        formatter_class=argparse.RawTextHelpFormatter,
        description=f"{Fore.CYAN}RedHax SQLi Scanner - Advanced SQL injection detection tool\n{Fore.YELLOW}Usage examples:\n"
                    f"  {Fore.GREEN}python3 redhax.py -u http://test.com/page.php?id=1\n"
                    f"  {Fore.GREEN}python3 redhax.py -U http://test.com/\n"
                    f"  {Fore.GREEN}python3 redhax.py -U http://test.com/ -w endpoints.txt\n"
                    f"  {Fore.GREEN}python3 redhax.py -w urls.txt{Style.RESET_ALL}"
    )
    
    parser.add_argument("-u", "--url", help="Single target URL with parameters")
    parser.add_argument("-U", "--urls", help="Base URL to crawl and test all links")
    parser.add_argument("-w", "--wordlist", help="Path to wordlist file containing URLs/endpoints")
    
    args = parser.parse_args()

    session_start = time.time()
    scan_mode = None
    total_urls_tested = 0
    total_vulnerabilities = 0

    if args.url:
        scan_mode = "single"
        result = test_url(args.url)
        total_urls_tested = 1
        total_vulnerabilities = result["vulnerabilities_found"]
        pendo_track("single_url_scan_completed", {
            "url_tested": args.url[:200],
            "parameter_count": result["parameter_count"],
            "payloads_tested": result["payloads_tested"],
            "vulnerabilities_found": result["vulnerabilities_found"],
            "scan_duration": result["scan_duration"]
        })
    elif args.urls:
        scan_mode = "crawl"
        crawl_start = time.time()
        links = extract_urls_from_page(args.urls)
        crawl_duration = round(time.time() - crawl_start, 2)
        pendo_track("web_crawl_completed", {
            "base_url": args.urls[:200],
            "injectable_urls_found": len(links),
            "crawl_duration": crawl_duration
        })
        print(f"{Fore.WHITE}[{Fore.GREEN}+{Fore.WHITE}] Found {Fore.CYAN}{len(links)}{Fore.WHITE} potentially injectable URLs{Style.RESET_ALL}")
        for link in links:
            result = test_url(link)
            total_urls_tested += 1
            total_vulnerabilities += result["vulnerabilities_found"]
    elif args.wordlist:
        scan_mode = "wordlist"
        base_url = args.urls or args.url
        wordlist_start = time.time()
        total_endpoints_in_file = 0
        try:
            with open(args.wordlist, 'r') as f:
                total_endpoints_in_file = sum(1 for line in f if line.strip())
        except Exception:
            pass
        test_urls = process_wordlist(args.wordlist, base_url)
        
        if not test_urls:
            print(f"{Fore.RED}[!] No valid URLs found in wordlist{Style.RESET_ALL}")
            return
            
        print(f"\n{Fore.CYAN}════════ Testing Wordlist URLs ════════{Style.RESET_ALL}")
        print(f"{Fore.WHITE}[{Fore.GREEN}+{Fore.WHITE}] Loaded {Fore.CYAN}{len(test_urls)}{Fore.WHITE} valid URLs from wordlist{Style.RESET_ALL}")
        for url in test_urls:
            result = test_url(url)
            total_urls_tested += 1
            total_vulnerabilities += result["vulnerabilities_found"]
        wordlist_duration = round(time.time() - wordlist_start, 2)
        pendo_track("wordlist_scan_completed", {
            "wordlist_path": args.wordlist,
            "total_endpoints_in_file": total_endpoints_in_file,
            "valid_urls_loaded": len(test_urls),
            "urls_scanned": total_urls_tested,
            "vulnerabilities_found": total_vulnerabilities,
            "scan_duration": wordlist_duration
        })
    else:
        parser.print_help()

    if scan_mode:
        total_scan_duration = round(time.time() - session_start, 2)
        pendo_track("scan_session_completed", {
            "scan_mode": scan_mode,
            "total_urls_tested": total_urls_tested,
            "total_vulnerabilities_found": total_vulnerabilities,
            "total_scan_duration": total_scan_duration
        })

    print(f"\n{Fore.CYAN}════════ Scan Complete ════════{Style.RESET_ALL}")

if __name__ == '__main__':
    main()
