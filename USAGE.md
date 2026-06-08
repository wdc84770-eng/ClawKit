# ClawKit 使用教程

## 环境准备

```bash
cd ClawKit
pip install -r requirements.txt
```

---

## 1. claw_port_scanner.py — 端口扫描

### 基础用法

```bash
# 扫描单IP的1-1000端口（默认）
python claw_port_scanner.py -t 192.168.1.1

# 指定端口范围
python claw_port_scanner.py -t 192.168.1.1 -p 1-65535

# 扫描多个离散端口（重点服务快速排查）
python claw_port_scanner.py -t 192.168.1.1 -p 22,80,443,3306,6379,8080,7001,27017

# 指定线程数（网络好可以开大，默认100）
python claw_port_scanner.py -t 192.168.1.1 -p 1-1000 --threads 200

# 网络环境差时调大超时
python claw_port_scanner.py -t 10.0.0.1 -p 1-1000 --timeout 5
```

### 输出解读
```
[*] Target: 192.168.1.1
[*] Ports: 1-1000 (1000 total)
[*] Threads: 100
--------------------------------------------------
[+] 22/tcp    SSH | SSH-2.0-OpenSSH_8.4
[+] 80/tcp    HTTP | Apache/2.4.41
[+] 443/tcp   HTTPS
[+] 3306/tcp  MySQL
[+] 6379/tcp  Redis
--------------------------------------------------
[*] Done: 5 open / 1000 scanned, 8.23s
```

- [+] 端口开放。| 后是 Banner，能帮助判断具体服务和版本
- 无 Banner 不代表误报，部分服务不主动发欢迎信息
- 最后一行：开放数、扫描总数、耗时

---

## 2. claw_dir_brute.py — 目录爆破

### 基础用法

```bash
# 使用内置字典（28条常见路径，快速排查）
python claw_dir_brute.py -u http://test.com

# 随机UA轮换，降低WAF拦截概率
python claw_dir_brute.py -u http://test.com --random-ua

# 使用自定义大字典
python claw_dir_brute.py -u http://test.com -w big_dict.txt

# 只关注特定状态码，减少噪音
python claw_dir_brute.py -u http://test.com -f 200,403,500

# 带Cookie扫描登录后的页面
python claw_dir_brute.py -u http://test.com --cookie "SESSION=abc123"

# 通过代理观察请求（配合BurpSuite）
python claw_dir_brute.py -u http://test.com --proxy http://127.0.0.1:8080

# 大字典 + 随机UA + 高速线程
python claw_dir_brute.py -u http://test.com -w big_dict.txt -t 50 --random-ua
```

### 输出解读
```
[*] Target: http://test.com
[*] Paths: 2000
[*] Threads: 30
[*] UA Mode: random (14 UAs)
--------------------------------------------------
200 [  2318B] http://test.com/login
301 [   312B] http://test.com/admin          ← 重定向到登录页，存在！
403 [   524B] http://test.com/.git/HEAD      ← 禁止访问但路径存在
500 [   120B] http://test.com/api/debug      ← 服务端报错，可能有关注价值
--------------------------------------------------
[*] Done: 15 results, 12.34s
```

### 状态码颜色
| 颜色 | 状态码 | 含义 |
|------|--------|------|
| 绿色 | 200 | 存在，可访问 |
| 黄色 | 301/302 | 重定向，路径存在 |
| 青色 | 403 | 禁止访问（路径存在，可能绕过） |
| 白色 | 其他 | 不常见状态 |

### --random-ua 说明
启用后每次请求随机从 14 个真实浏览器 UA（Chrome/Firefox/Edge/Safari/Mobile）中选取，避免固定 UA 被 WAF 通过单一指纹拦截。高并发扫描时建议开启。

---

## 3. claw_unauth.py — 未授权访问检测

**这是 ClawKit 的核心工具。** 不只看 200，还检查响应内容中的关键字来确认是否真的存在未授权访问，降低误报。

### 字典格式

wordlists/unauth_paths.txt 中每条记录：
```
路径 | 匹配关键字1,匹配关键字2
```

关键字可选。有关键字时：200 + 响应含关键字 → 确认命中（标记 HIT）。无关键字时：200 → 展示但不标记。

### 基础用法

```bash
# 使用内置字典（120+ 条未授权路径）
python claw_unauth.py -u http://target.com

# 随机UA轮换，降低WAF拦截概率
python claw_unauth.py -u http://target.com --random-ua

# 显示所有 200 响应（包括未确认的）
python claw_unauth.py -u http://target.com --all

# 带Cookie检测登录后的未授权接口
python claw_unauth.py -u http://target.com --cookie "SESSION=abc123"

# 使用自定义字典
python claw_unauth.py -u http://target.com -w my_unauth.txt

# 配合BurpSuite观察请求
python claw_unauth.py -u http://target.com --proxy http://127.0.0.1:8080
```

### 输出解读
```
[*] Target: http://192.168.1.100:8080
[*] Checks: 125 paths
[*] Threads: 20
[*] UA Mode: random (14 UAs)
--------------------------------------------------
[HIT] [   182B] http://192.168.1.100:8080/actuator/health [status]     ← 确认！
[HIT] [  2516B] http://192.168.1.100:8080/druid/index.html [Druid Stat Index]
[HIT] [  6892B] http://192.168.1.100:8080/swagger-ui.html [Swagger UI]
[200 ] [   524B] http://192.168.1.100:8080/actuator/info
[200 ] [   312B] http://192.168.1.100:8080/server-status
--------------------------------------------------
[!] 3 potential unauth access(es) found!
[*] Done: 5 responses, 18.23s
```

- [HIT]：200 + 关键字匹配 → **确认未授权访问，需要立即处置**
- [200 ]：200 但无关键字匹配 → 需人工确认（可能是自定义404页）
- [!] 总结行告诉你发现了几个疑似未授权

### 字典覆盖范围

| 类别 | 检测内容 |
|------|---------|
| Spring Boot | actuator/health, env, mappings, beans, heapdump, loggers 等 |
| Swagger | swagger-ui.html, v2/api-docs, v3/api-docs, doc.html |
| Druid | index.html, datasource.html, sql.html, websession.html |
| 配置文件泄露 | .env, .git/config, application.properties, web.xml |
| 备份文件泄露 | .bak, .old, .sql, .zip, backup/ |
| 调试页面 | phpinfo.php, info.php, test.php, debug/ |
| 管理后台 | admin/, manager/html, console/, phpmyadmin/ |
| 中间件 | jolokia/, solr/admin/, jenkins/script, server-status |
| 云原生 | K8s API, Prometheus, Grafana, Nacos, Sentinel, SkyWalking |

### 实战优先级

真实渗透中拿到一个目标后：
```bash
# 1. 端口扫描 → 知道开了哪些服务
python claw_port_scanner.py -t target.com -p 1-10000

# 2. 目录爆破 → 找隐藏路径
python claw_dir_brute.py -u https://target.com -f 200,301,403 --random-ua

# 3. 未授权检测 → 找可直接访问的敏感接口
python claw_unauth.py -u https://target.com --random-ua
```

三步走下来，一个目标的Web攻击面基本摸清。

---

## 常见问题

**Q: 扫描太慢？**
A: --threads 开大，端口扫描可到 200，目录爆破可到 50，未授权检测不建议超过 30（目标可能限速）。网络差时 --timeout 调到 8-10。

**Q: 被WAF封了？**
A: 先加 --random-ua 开启 UA 轮换。还封就降线程（--threads 5），加延时（--timeout 10），换代理。未授权检测字典比较大，WAF 敏感的话建议分批跑。

**Q: 未授权检测的 [200 ] 要不要管？**
A: 用 --all 看全量，手工访问确认。很多系统自定义404也返回200，关键字就是为了过滤掉这些。

**Q: 三个工具的区别？**
A: 端口扫描 → 看目标开了什么门。目录爆破 → 看门后面有哪些房间。未授权检测 → 看哪些房间没锁门。

**Q: --random-ua 会影响速度吗？**
A: 几乎不影响。每次请求只是从内存列表中随机取一个字符串，开销可忽略。建议对WAF敏感目标始终开启。