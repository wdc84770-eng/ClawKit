#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ClawKit - HTTP Dir Brute
HTTP 目录/文件爆破
参考: dirsearch, gobuster
"""

import requests,argparse,threading,queue,time,random as _random
from urllib.parse import urljoin

try:
    from colorama import init,Fore,Style
    init();G=Fore.GREEN;Y=Fore.YELLOW;C=Fore.CYAN;R=Fore.RED;W=Fore.WHITE;X=Style.RESET_ALL
except:G=Y=C=R=W=X=""

UA_POOL=[
    # Chrome
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    # Firefox
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14.6; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (X11; Linux i686; rv:133.0) Gecko/20100101 Firefox/133.0",
    # Edge
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
    # Safari
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15",
    # Mobile
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.6778.135 Mobile Safari/537.36",
    "Mozilla/5.0 (Linux; Android 14; SM-S9080) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.6778.135 Mobile Safari/537.36",
]

DEFAULT=["admin/","login","wp-admin/","administrator/","backup/","uploads/","upload/","images/","js/","css/","api/",".git/HEAD",".env",".DS_Store","robots.txt","sitemap.xml","phpinfo.php","test.php","info.php","config.php.bak","web.config",".htaccess","readme.html","install/","phpmyadmin/","manager/html","console/","swagger-ui.html"]
RESULTS=[];Q=queue.Queue();LOCK=threading.Lock();F=set()

def brute(url,path,tout,follow,hdrs,random_ua,prx):
    u=urljoin(url.rstrip("/")+"/",path.lstrip("/"))
    h=dict(hdrs)
    if random_ua:h["User-Agent"]=_random.choice(UA_POOL)
    try:
        r=requests.get(u,headers=h,timeout=tout,allow_redirects=follow,proxies=prx,verify=False)
        if not F or r.status_code in F:
            with LOCK:RESULTS.append((r.status_code,len(r.content),u))
    except:pass

def worker(url,tout,follow,hdrs,random_ua,prx):
    while not Q.empty():brute(url,Q.get(),tout,follow,hdrs,random_ua,prx);Q.task_done()

def cs(code):
    if 200<=code<300:return f"{G}{code}{X}"
    if 300<=code<400:return f"{Y}{code}{X}"
    if 400<=code<500:return f"{C}{code}{X}"
    return f"{W}{code}{X}"

def main():
    global F
    p=argparse.ArgumentParser(description="ClawKit - HTTP Dir Brute")
    p.add_argument("-u","--url",required=True)
    p.add_argument("-w","--wordlist")
    p.add_argument("-t","--threads",type=int,default=30)
    p.add_argument("--timeout",type=float,default=5.0)
    p.add_argument("-f","--filter")
    p.add_argument("--no-follow",action="store_true")
    p.add_argument("--cookie")
    p.add_argument("--proxy")
    p.add_argument("--random-ua",action="store_true",help="random User-Agent per request to evade WAF")
    a=p.parse_args()
    if a.wordlist:
        paths=[l.strip() for l in open(a.wordlist,"r",encoding="utf-8",errors="ignore") if l.strip() and not l.startswith("#")]
    else:
        paths=DEFAULT
        print(f"{Y}[!] Using built-in {len(paths)} paths{X}")
    if a.filter:F={int(x.strip()) for x in a.filter.split(",")}
    hdrs={"User-Agent":_random.choice(UA_POOL)} if a.random_ua else {"User-Agent":UA_POOL[0]}
    if a.cookie:hdrs["Cookie"]=a.cookie
    prx={"http":a.proxy,"https":a.proxy} if a.proxy else None
    requests.packages.urllib3.disable_warnings()
    url=a.url if a.url.startswith("http") else f"http://{a.url}"
    print(f"{C}[*] Target: {url}{X}")
    print(f"{C}[*] Paths: {len(paths)}{X}")
    print(f"{C}[*] Threads: {a.threads}{X}")
    if a.random_ua:print(f"{C}[*] UA Mode: random ({len(UA_POOL)} UAs){X}")
    print("-"*50);t0=time.time()
    for path in paths:Q.put(path)
    ts=[]
    for _ in range(min(a.threads,len(paths))):
        t=threading.Thread(target=worker,args=(url,a.timeout,not a.no_follow,hdrs,a.random_ua,prx))
        t.daemon=True;t.start();ts.append(t)
    Q.join();RESULTS.sort(key=lambda x:x[0])
    for s,sz,u in RESULTS:print(f"{cs(s)} [{sz:>6}B] {u}")
    print("-"*50);print(f"{Y}[*] Done: {len(RESULTS)} results, {time.time()-t0:.2f}s{X}")

if __name__=="__main__":main()