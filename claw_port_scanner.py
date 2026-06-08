#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ClawKit - TCP Port Scanner
多线程端口扫描 + Banner 抓取 + 服务识别
参考: nmap, masscan
"""

import socket, argparse, threading, queue, time

try:
    from colorama import init, Fore, Style
    init(); G=Fore.GREEN;Y=Fore.YELLOW;C=Fore.CYAN;R=Fore.RED;X=Style.RESET_ALL
except: G=Y=C=R=X=""

COMMON={21:"FTP",22:"SSH",23:"Telnet",25:"SMTP",53:"DNS",80:"HTTP",110:"POP3",111:"RPC",135:"RPC",139:"NetBIOS",143:"IMAP",443:"HTTPS",445:"SMB",993:"IMAPS",995:"POP3S",1723:"PPTP",3306:"MySQL",3389:"RDP",5432:"PostgreSQL",5900:"VNC",6379:"Redis",7001:"WebLogic",8080:"HTTP-Proxy",8443:"HTTPS-Alt",9090:"WebSphere",27017:"MongoDB"}
RESULTS=[];Q=queue.Queue();LOCK=threading.Lock();TIMEOUT=2.0

def scan(host,port):
    try:
        s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.settimeout(TIMEOUT)
        if s.connect_ex((host,port))==0:
            b="";svc=COMMON.get(port,"unknown")
            try:s.settimeout(1.0);t=s.recv(1024).decode("utf-8",errors="ignore").strip();b=t.split(chr(10))[0][:80] if t else ""
            except:pass
            with LOCK:RESULTS.append((port,svc,b))
        s.close()
    except:pass

def worker(host):
    while not Q.empty():scan(host,Q.get());Q.task_done()

def pp(s):
    ports=[]
    for p in s.split(","):
        p=p.strip()
        if "-" in p:a,b=p.split("-");ports.extend(range(int(a),int(b)+1))
        else:ports.append(int(p))
    return sorted(set(ports))

def main():
    global TIMEOUT
    p=argparse.ArgumentParser(description="ClawKit - TCP Port Scanner")
    p.add_argument("-t","--target",required=True,help="Target IP or domain")
    p.add_argument("-p","--ports",default="1-1000",help="Port range (default: 1-1000)")
    p.add_argument("--threads",type=int,default=100,help="Threads (default: 100)")
    p.add_argument("--timeout",type=float,default=2.0,help="Timeout seconds (default: 2.0)")
    a=p.parse_args();TIMEOUT=a.timeout
    try:host=socket.gethostbyname(a.target)
    except:return print(f"{R}[-] Cannot resolve: {a.target}{X}")
    ports=pp(a.ports)
    print(f"{C}[*] Target: {host} ({a.target}){X}")
    print(f"{C}[*] Ports: {a.ports} ({len(ports)} total){X}")
    print(f"{C}[*] Threads: {a.threads}{X}")
    print("-"*50);t0=time.time()
    for port in ports:Q.put(port)
    ts=[]
    for _ in range(min(a.threads,len(ports))):
        t=threading.Thread(target=worker,args=(host,));t.daemon=True;t.start();ts.append(t)
    Q.join();RESULTS.sort(key=lambda x:x[0])
    for port,svc,banner in RESULTS:print(f"{G}[+] {port}/tcp {svc}{X}{' | '+banner if banner else ''}")
    print("-"*50);print(f"{Y}[*] Done: {len(RESULTS)} open / {len(ports)} scanned, {time.time()-t0:.2f}s{X}")

if __name__=="__main__":main()
