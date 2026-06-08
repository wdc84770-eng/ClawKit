#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ClawKit - Unauthorized Access Scanner
未授权访问接口检测
参考: nuclei unauth 模板
"""

import requests,argparse,threading,queue,time,sys,os,random as _random

try:
    from colorama import init,Fore,Style
    init();G=Fore.GREEN;Y=Fore.YELLOW;C=Fore.CYAN;R=Fore.RED;M=Fore.MAGENTA;X=Style.RESET_ALL
except:G=Y=C=R=M=X=""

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

RESULTS=[];Q=queue.Queue();LOCK=threading.Lock()

def load_targets(path):
    """Load unauth check targets from file"""
    targets=[]
    with open(path,"r",encoding="utf-8",errors="ignore") as f:
        for line in f:
            line=line.strip()
            if not line or line.startswith("#") or line.startswith("="):
                continue
            parts=line.split("|")
            path=parts[0].strip()
            keywords=[k.strip() for k in parts[1].split(",")] if len(parts)>1 else []
            targets.append((path,keywords))
    return targets

def check_unauth(base_url,target,timeout,headers,random_ua,proxies):
    """Check a single unauth target"""
    path,keywords=target
    from urllib.parse import urljoin
    url=urljoin(base_url.rstrip("/")+"/",path.lstrip("/"))
    h=dict(headers)
    if random_ua:h["User-Agent"]=_random.choice(UA_POOL)
    try:
        r=requests.get(url,headers=h,timeout=timeout,proxies=proxies,verify=False,allow_redirects=True)
        if r.status_code==200:
            content=r.text
            matched=[]
            if keywords:
                for kw in keywords:
                    if kw.lower() in content.lower():
                        matched.append(kw)
                if matched:
                    with LOCK:
                        RESULTS.append(("HIT",path,url,r.status_code,len(content),matched))
                else:
                    with LOCK:
                        RESULTS.append(("200  ",path,url,r.status_code,len(content),[]))
            else:
                with LOCK:
                    RESULTS.append(("200  ",path,url,r.status_code,len(content),[]))
    except requests.RequestException:
        pass

def worker(base_url,timeout,headers,random_ua,proxies):
    while not Q.empty():
        check_unauth(base_url,Q.get(),timeout,headers,random_ua,proxies)
        Q.task_done()

def main():
    p=argparse.ArgumentParser(description="ClawKit - Unauthorized Access Scanner")
    p.add_argument("-u","--url",required=True,help="Target URL")
    p.add_argument("-w","--wordlist",help="Unauth target list")
    p.add_argument("-t","--threads",type=int,default=20,help="Threads (default: 20)")
    p.add_argument("--timeout",type=float,default=5.0,help="Timeout seconds (default: 5)")
    p.add_argument("--cookie",help="Cookie string")
    p.add_argument("--proxy",help="Proxy URL (e.g. http://127.0.0.1:8080)")
    p.add_argument("--all",action="store_true",help="Show all 200 responses, not just keyword matches")
    p.add_argument("--random-ua",action="store_true",help="random User-Agent per request to evade WAF")
    a=p.parse_args()

    # Load targets
    if a.wordlist:
        targets=load_targets(a.wordlist)
    else:
        script_dir=os.path.dirname(os.path.abspath(__file__))
        default_path=os.path.join(script_dir,"wordlists","unauth_paths.txt")
        targets=load_targets(default_path)
        print(f"{Y}[!] Using built-in {len(targets)} unauth check targets{X}")

    # Headers
    hdrs={"User-Agent":_random.choice(UA_POOL) if a.random_ua else UA_POOL[0],"Accept":"text/html,application/json,*/*"}
    if a.cookie:hdrs["Cookie"]=a.cookie

    # Proxy
    prx={"http":a.proxy,"https":a.proxy} if a.proxy else None
    requests.packages.urllib3.disable_warnings()

    url=a.url if a.url.startswith("http") else f"http://{a.url}"
    print(f"{C}[*] Target: {url}{X}")
    print(f"{C}[*] Checks: {len(targets)} paths{X}")
    print(f"{C}[*] Threads: {a.threads}{X}")
    if a.random_ua:print(f"{C}[*] UA Mode: random ({len(UA_POOL)} UAs){X}")
    print(f"{'-'*50}")

    t0=time.time()
    for target in targets:Q.put(target)
    ts=[]
    for _ in range(min(a.threads,len(targets))):
        t=threading.Thread(target=worker,args=(url,a.timeout,hdrs,a.random_ua,prx))
        t.daemon=True;t.start();ts.append(t)
    Q.join()
    RESULTS.sort(key=lambda x:(x[0]!="HIT",x[1]))

    hits=0
    for tag,path,url,status,size,matched in RESULTS:
        if tag=="HIT" or a.all:
            kws=f" [{', '.join(matched)}]" if matched else ""
            color=G if tag=="HIT" else W
            print(f"{color}[{tag}] [{size:>6}B] {url}{kws}{X}")
            if tag=="HIT":hits+=1

    print(f"{'-'*50}")
    if hits:
        print(f"{M}[!] {hits} potential unauth access(es) found!{X}")
    else:
        print(f"{Y}[*] No keyword-matching unauth access found{X}")
    print(f"{C}[*] Done: {len(RESULTS)} responses, {time.time()-t0:.2f}s{X}")

if __name__=="__main__":main()