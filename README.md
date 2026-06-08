# ClawKit

> 轻量级渗透测试工具集 | Python 安全脚本集合

集成了端口扫描、目录爆破、未授权访问检测三个核心模块，适用于渗透测试初期的信息收集与漏洞发现。

## 工具列表

| 工具 | 功能 | 亮点 |
|------|------|------|
| `claw_port_scanner.py` | 多线程 TCP 端口扫描 + Banner 抓取 | TCP全并发，1-65535端口秒出 |
| `claw_dir_brute.py` | HTTP 目录/文件爆破 | 支持随机UA轮换，防WAF拦截 |
| `claw_unauth.py` | 未授权访问接口检测 | 120+内置字典，关键字匹配降低误报，支持随机UA |

## 快速开始

```bash
pip install -r requirements.txt

# 端口扫描
python claw_port_scanner.py -t 192.168.1.1 -p 1-1000 --threads 50

# 目录爆破（加 --random-ua 防封）
python claw_dir_brute.py -u http://test.com -w wordlists/common_dirs.txt --random-ua

# 未授权检测（加 --random-ua 防封）
python claw_unauth.py -u http://test.com --random-ua
```

## 免责声明

本工具仅供安全测试与学习使用，禁止用于未授权测试。