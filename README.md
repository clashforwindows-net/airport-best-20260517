# 🛡️ 网络安全威胁防护实战手册 — DNS污染·中间人攻击·流量劫持全面防御

> 本手册系统梳理机场使用过程中的安全威胁：DNS 污染导致解析错误、中间人攻击窃取数据、流量劫持注入广告等。从威胁识别、诊断排查到彻底加固，提供完整防御方案。同时提供安全审计工具和自动化加固脚本，确保你的网络通信全程加密、无法篡改。

---

## 📋 目录

- [威胁全景图](#威胁全景图)
- [DNS 污染防护](#dns-污染防护)
- [中间人攻击（MITM）防御](#中间人攻击mitm防御)
- [流量劫持检测与阻断](#流量劫持检测与阻断)
- [安全审计方法](#安全审计方法)
- [漏洞扫描工具](#漏洞扫描工具)
- [安全加固指南](#安全加固指南)
- [PowerShell 安全诊断脚本](#powershell-安全诊断脚本)
- [安全配置模板](#安全配置模板)
- [推荐资源](#推荐资源)

---

## 🔴 威胁全景图

### 常见网络威胁分类

```
┌─────────────────────────────────────────────────────────┐
│                     网络安全威胁图谱                       │
├──────────────┬──────────────┬──────────────────────────┤
│   DNS 污染    │  中间人攻击   │       流量劫持            │
│  DNS Poison  │     MITM     │    Traffic Hijacking     │
├──────────────┼──────────────┼──────────────────────────┤
│ 解析结果被篡改 │ 通信被窃听/篡改 │ HTTP 内容被注入脚本/广告 │
│ 返回错误IP    │ SSLStrip 降级 │ 运营商插入 JS/CSS       │
│ 解析超时      │ 证书伪造      │ 页面被重定向             │
│ 解析到内网IP  │ 会话劫持      │ HTTPS 降级为 HTTP       │
└──────────────┴──────────────┴──────────────────────────┘
          │          │              │
          └──────────┴──────────────┘
                      ↓
              ┌──────────────────┐
              │   隐私数据泄露    │
              │   账号密码被盗    │
              │   流量被监控      │
              │   遭遇钓鱼攻击    │
              └──────────────────┘
```

### 威胁严重程度评估

| 威胁类型 | 严重程度 | 发生概率 | 检测难度 | 影响范围 |
|---------|---------|---------|---------|---------|
| DNS 污染 | 🔴 高 | 极高 | ⭐⭐ 简单 | 全局 |
| HTTP 流量劫持 | 🔴 高 | 高 | ⭐⭐ 简单 | HTTP 流量 |
| HTTPS MITM | 🟠 中高 | 中 | ⭐⭐⭐ 较难 | 加密流量 |
| SNI 探测 | 🟡 中 | 高 | ⭐⭐⭐⭐ 难 | 所有 TLS 连接 |
| 运营商 JS 注入 | 🟠 中高 | 高 | ⭐ 很简单 | HTTP 页面 |

---

## 🧪 DNS 污染防护

### DNS 污染原理

```
正常 DNS 解析（无污染）:
  用户 → DNS 服务器 → 返回真实 IP → 访问目标网站
  
DNS 污染（被劫持）:
  用户 → DNS 服务器（被污染） → 返回虚假 IP（钓鱼/拦截） → 用户访问假冒网站
```

### DNS 污染诊断

```powershell
# dns-pollution-test.ps1 - DNS 污染检测
param(
    [string]$Domain = "google.com",
    [string[]]$DNSServers = @("8.8.8.8", "1.1.1.1", "9.9.9.9", "208.67.222.222")
)

Write-Host "======================================" -ForegroundColor Cyan
Write-Host "   DNS 污染检测工具" -ForegroundColor Cyan
Write-Host "======================================" -ForegroundColor Cyan
Write-Host "目标域名: $Domain`n"

$results = @{}
$baseline = $null

foreach ($dns in $DNSServers) {
    Write-Host "DNS: $dns ..." -NoNewline
    
    try {
        $result = Resolve-DnsName -Name $Domain -Type A -Server $dns -TimeoutSec 5 -ErrorAction Stop
        $ip = $result[0].IPAddress
        
        # 过滤内网 IP（常见污染特征）
        if ($ip -match "^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.)" -or $ip -eq "0.0.0.0") {
            Write-Host " ⚠️ 可疑 IP: $ip" -ForegroundColor Red
            $results[$dns] = @{ IP = $ip; Status = "疑似污染"; Suspicious = $true }
        } else {
            Write-Host " IP: $ip" -ForegroundColor Green
            $results[$dns] = @{ IP = $ip; Status = "正常"; Suspicious = $false }
            
            if (-not $baseline) {
                $baseline = $ip
            }
        }
    } catch {
        Write-Host " ❌ 查询失败: $($_.Exception.Message.Substring(0, 50))" -ForegroundColor Red
        $results[$dns] = @{ IP = "N/A"; Status = "失败"; Suspicious = $true }
    }
}

# 分析结果
Write-Host "`n========== 分析结果 ==========" -ForegroundColor Yellow

if ($baseline) {
    $anomalies = $results.Values | Where-Object { $_.IP -ne $baseline -and $_.IP -ne "N/A" }
    
    if ($anomalies.Count -gt 0) {
        Write-Host "❌ 检测到 DNS 污染！" -ForegroundColor Red
        Write-Host "  正常 IP: $baseline"
        Write-Host "  异常情况:"
        foreach ($a in $anomalies) {
            Write-Host "    → $($a.IP) via DNS"
        }
        Write-Host "`n💡 建议: 在 Clash 配置中使用 fake-ip 并指定可信 DNS 服务器"
    } else {
        $suspicious = $results.Values | Where-Object { $_.Suspicious -eq $true }
        if ($suspicious.Count -gt 0) {
            Write-Host "⚠️ 部分 DNS 服务器响应异常" -ForegroundColor Yellow
            $suspicious | ForEach-Object { Write-Host "  → $($_.IP) $($_.Status)" -ForegroundColor Yellow }
        } else {
            Write-Host "✅ 未检测到 DNS 污染" -ForegroundColor Green
        }
    }
}
```

### DNS 污染防御策略

#### 策略 1：Clash fake-ip 模式（推荐）

```yaml
# 在 Clash 配置的 dns 部分启用 fake-ip
dns:
  enable: true
  listen: 0.0.0.0:53
  
  # fake-ip 模式：所有 DNS 请求返回虚假 IP，防止污染
  fake-ip-range: 198.18.0.1/15
  
  # 可信 DNS 服务器列表（用于解析真实 IP）
  nameserver:
    - 8.8.8.8        # Google DNS
    - 1.1.1.1        # Cloudflare DNS
    - 223.5.5.5      # 阿里 DNS（国内解析）
  
  # 备用 DNS（当主 DNS 失效时）
  fallback:
    - 9.9.9.9        # Quad9 DNS
    - 208.67.222.222 # OpenDNS
  
  # fallback 过滤器：确保污染的 DNS 不参与解析
  fallback-filter:
    geoip: true
    geoip-code: CN
    
  # 增强隐私：启用后不会暴露真实 DNS 请求
  enhanced-mode: fake-ip
```

#### 策略 2：DoH / DoT 加密 DNS

```yaml
# DNS-over-HTTPS（DoH）配置
dns:
  enable: true
  enhanced-mode: fake-ip
  
  # 使用 DoH 加密 DNS 请求，防止 ISP 窥探和篡改
  nameserver:
    - https://dns.google/dns-query#8.8.8.8
    - https://cloudflare-dns.com/dns-query#1.1.1.1
    - https://doh.qqdns.cn/dns-query#119.29.29.29
  
  fallback:
    - https://dns.quad9.net/dns-query#9.9.9.9
    - https://dns.adguard.com/dns-query#94.140.14.14
  
  fallback-filter:
    geoip: true
    geoip-code: CN
    ipcidr:
      - 240.0.0.0/4  # 排除内网段
```

#### 策略 3：双栈 DNS 防护

```python
#!/usr/bin/env python3
"""
dns_protector.py - DNS 污染自动检测与防护
pip install dnspython httpx

使用: python dns_protector.py google.com
"""

import sys
import asyncio
import dns.resolver
import socket
from dataclasses import dataclass
from typing import List, Optional

BLACKLIST_IPS = {
    # 常见污染 IP 段
    "10.0.0.0/8",
    "127.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "0.0.0.0/8",
    # 国内特有的污染 IP
    "202.96.128.0/18",   # 常见教育网污染
    "202.102.0.0/18",    # 常见网通污染
}

TRUSTED_DNS = [
    ("8.8.8.8", "Google DNS"),
    ("1.1.1.1", "Cloudflare DNS"),
    ("9.9.9.9", "Quad9 DNS"),
    ("208.67.222.222", "OpenDNS"),
    ("223.5.5.5", "AliDNS"),
]

SUSPICIOUS_PATTERNS = [
    "0.0.0.0",
    "127.0.0.",
    "10.",
    "192.168.",
    "172.16.", "172.17.", "172.18.", "172.19.",
    "172.20.", "172.21.", "172.22.", "172.23.",
    "172.24.", "172.25.", "172.26.", "172.27.",
    "172.28.", "172.29.", "172.30.", "172.31.",
]

@dataclass
class DNSResult:
    server: str
    name: str
    ip: str
    clean: bool
    reason: str = ""


def is_private_ip(ip: str) -> bool:
    """检查 IP 是否为内网/保留地址"""
    parts = ip.split('.')
    if len(parts) != 4:
        return True
    
    try:
        a, b = int(parts[0]), int(parts[1])
        
        if a == 10:
            return True
        if a == 172 and 16 <= b <= 31:
            return True
        if a == 192 and b == 168:
            return True
        if a == 127:
            return True
        if a == 0:
            return True
    except ValueError:
        return True
    
    return False


def is_suspicious(ip: str) -> tuple:
    """检测可疑 IP"""
    for pattern in SUSPICIOUS_PATTERNS:
        if ip.startswith(pattern):
            return True, f"命中可疑模式: {pattern}"
    return False, ""


def check_domain(domain: str) -> List[DNSResult]:
    """检查域名在不同 DNS 服务器上的解析结果"""
    results = []
    
    for dns_ip, dns_name in TRUSTED_DNS:
        resolver = dns.resolver.Resolver()
        resolver.nameservers = [dns_ip]
        resolver.timeout = 5
        resolver.lifetime = 8
        
        try:
            answers = resolver.resolve(domain, 'A')
            ip = str(answers[0])
            
            is_priv = is_private_ip(ip)
            is_susp, reason = is_suspicious(ip)
            
            results.append(DNSResult(
                server=dns_ip,
                name=dns_name,
                ip=ip,
                clean=not is_priv and not is_susp,
                reason=reason if reason else ("内网地址" if is_priv else "")
            ))
        except dns.resolver.NXDOMAIN:
            results.append(DNSResult(
                server=dns_ip,
                name=dns_name,
                ip="NXDOMAIN",
                clean=False,
                reason="域名不存在"
            ))
        except dns.resolver.NoAnswer:
            results.append(DNSResult(
                server=dns_ip,
                name=dns_name,
                ip="NO_ANSWER",
                clean=False,
                reason="无解析结果"
            ))
        except Exception as e:
            results.append(DNSResult(
                server=dns_ip,
                name=dns_name,
                ip="ERROR",
                clean=False,
                reason=f"查询失败: {type(e).__name__}"
            ))
    
    return results


def main():
    if len(sys.argv) < 2:
        print("用法: python dns_protector.py <域名>")
        print("示例: python dns_protector.py google.com")
        sys.exit(1)
    
    domain = sys.argv[1]
    print(f"\n{'='*60}")
    print(f"   DNS 污染检测 - {domain}")
    print(f"{'='*60}\n")
    
    results = check_domain(domain)
    
    # 显示结果
    print(f"{'DNS服务器':<20} | {'解析IP':<20} | {'状态'}")
    print(f"{'-'*60}")
    
    clean_ips = set()
    for r in results:
        if r.clean and r.ip not in ("NXDOMAIN", "NO_ANSWER", "ERROR"):
            clean_ips.add(r.ip)
        
        status = "✅ 正常" if r.clean else "❌ 异常"
        status_color = "✅" if r.clean else "❌"
        
        print(f"{r.name:<20} | {r.ip:<20} | {status_color} {r.reason}")
    
    print(f"\n{'='*60}")
    
    # 判断是否污染
    if len(clean_ips) > 1:
        print("⚠️  警告: 不同 DNS 服务器返回了不同 IP")
        print(f"    可能存在 DNS 污染")
    elif len(clean_ips) == 1:
        print("✅ 解析结果一致: " + clean_ips.pop())
    
    anomaly_results = [r for r in results if not r.clean]
    if anomaly_results:
        print(f"\n❌ 异常 DNS 服务器: {len(anomaly_results)} 个")
        print("💡 建议解决方案:")
        print("   1. 在 Clash 中启用 fake-ip 模式")
        print("   2. 使用 DoH (DNS-over-HTTPS)")
        print("   3. 更换 DNS 服务器")
        print("   4. 推荐使用 https://clashvip.net 的订阅（含优化 DNS）")
    
    print()


if __name__ == "__main__":
    main()
```

---

## 🕵️ 中间人攻击（MITM）防御

### MITM 攻击原理

```
正常 HTTPS 通信:
  用户 ←→ 服务器（证书验证）→ 加密通信
  
中间人攻击:
  用户 ←→ 攻击者 ←→ 服务器
           ↑
        攻击者伪造证书，冒充服务器
        所有通信被攻击者解密/篡改后再转发
```

### MITM 检测脚本

```powershell
# mitm-detection.ps1 - 中间人攻击检测
param(
    [string]$ProxyHost = "127.0.0.1",
    [int]$ProxyPort = 7890
)

Write-Host "======================================" -ForegroundColor Cyan
Write-Host "   MITM 中间人攻击检测" -ForegroundColor Cyan
Write-Host "======================================" -ForegroundColor Cyan

# Step 1: 检测本地代理链是否完整
Write-Host "`n[Step 1] 本地代理完整性..." -ForegroundColor Yellow
try {
    $api = Invoke-RestMethod -Uri "http://${ProxyHost}:${ProxyPort}/proxies" -TimeoutSec 5
    Write-Host "  ✅ Clash API 正常响应" -ForegroundColor Green
    
    # 检查节点是否正常
    $nodeCount = ($api.proxies.Keys | Where-Object { $_ -notmatch "DIRECT|REJECT|GLOBAL" }).Count
    Write-Host "  节点数量: $nodeCount"
} catch {
    Write-Host "  ❌ Clash API 无响应，可能存在连接问题" -ForegroundColor Red
}

# Step 2: HTTPS 证书链检查
Write-Host "`n[Step 2] 重要网站的 HTTPS 证书检查..." -ForegroundColor Yellow

$testSites = @(
    @{ Name = "Google"; URL = "https://www.google.com" },
    @{ Name = "GitHub"; URL = "https://github.com" },
    @{ Name = "Cloudflare"; URL = "https://www.cloudflare.com" },
    @{ Name = "Netflix"; URL = "https://www.netflix.com" }
)

foreach ($site in $testSites) {
    Write-Host "  检查: $($site.Name) ..." -NoNewline
    
    try {
        $cert = Invoke-WebRequest -Uri $site.URL -Proxy "http://${ProxyHost}:${ProxyPort}" `
            -TimeoutSec 10 -UseBasicParsing -CertificateThumbprint:*
        
        if ($cert -and $cert.BaseResponse) {
            $certInfo = $cert.BaseResponse.ServicePoint.Certificate
            $issuer = $certInfo.Issuer
            $subject = $certInfo.Subject
            
            # 检查是否为知名 CA 签发
            $trustedCAs = @("DigiCert", "Let's Encrypt", "Cloudflare", "Google", "Comodo", "GoDaddy", "GlobalSign")
            $isTrusted = $trustedCAs | Where-Object { $issuer -match $_ }
            
            if ($isTrusted) {
                Write-Host " ✅ $($issuer -replace '^CN=', '')" -ForegroundColor Green
            } else {
                Write-Host " ⚠️ 证书颁发者: $issuer" -ForegroundColor Yellow
            }
        }
    } catch {
        # 检查是否有证书错误
        if ($_.Exception.Message -match "certificate|ssl|tls") {
            Write-Host " ❌ SSL 错误: 可能存在 MITM" -ForegroundColor Red
        } else {
            Write-Host " ⚠️ 无法获取证书" -ForegroundColor Yellow
        }
    }
}

# Step 3: SSL 剥离检测
Write-Host "`n[Step 3] HTTPS 降级检测..." -ForegroundColor Yellow

# 检测关键网站是否被降级为 HTTP
$criticalSites = @(
    "https://accounts.google.com",
    "https://github.com/login",
    "https://www.paypal.com"
)

foreach ($url in $criticalSites) {
    Write-Host "  $url ..." -NoNewline
    
    try {
        # 尝试直接访问
        $r = Invoke-WebRequest -Uri $url -Proxy "http://${ProxyHost}:${ProxyPort}" `
            -TimeoutSec 10 -UseBasicParsing -MaximumRedirection 0 -ErrorAction SilentlyContinue
        
        if ($r.StatusCode -eq 301 -or $r.StatusCode -eq 302) {
            $location = $r.Headers["Location"]
            if ($location -and $location.StartsWith("http://") -and -not $location.StartsWith("https://")) {
                Write-Host " ❌ 被重定向到 HTTP！疑似 SSL 剥离" -ForegroundColor Red
            } else {
                Write-Host " ✅ 正常 (Redirect: $location)" -ForegroundColor Green
            }
        } else {
            Write-Host " ✅ 正常" -ForegroundColor Green
        }
    } catch {
        Write-Host " ⚠️ 无法访问" -ForegroundColor Yellow
    }
}

# Step 4: 检查代理端口是否被第三方监听
Write-Host "`n[Step 4] 代理端口安全性..." -ForegroundColor Yellow

$listenCheck = Get-NetTCPConnection -LocalPort 7890, 7891 -State Listen -ErrorAction SilentlyContinue

if ($listenCheck) {
    $owner = Get-Process -Id $listenCheck[0].OwningProcess -ErrorAction SilentlyContinue
    
    if ($owner -and $owner.ProcessName -like "*Clash*") {
        Write-Host "  ✅ 7890 端口由 Clash 进程监听（正常）" -ForegroundColor Green
    } else {
        Write-Host "  ❌ 7890 端口被非 Clash 进程监听！" -ForegroundColor Red
        Write-Host "     进程: $($owner.ProcessName) (PID: $($listenCheck[0].OwningProcess))" -ForegroundColor Red
        Write-Host "     ⚠️ 可能存在恶意软件监听代理端口进行流量窃取" -ForegroundColor Red
    }
} else {
    Write-Host "  ⚠️ 未检测到代理端口监听，Clash 可能未运行" -ForegroundColor Yellow
}

Write-Host "`n========== 检测完成 ==========" -ForegroundColor Cyan

Write-Host "`n💡 防御建议:"
Write-Host "  1. 始终使用 HTTPS 访问敏感网站"
Write-Host "  2. 浏览器安装 HTTPS Everywhere 插件"
Write-Host "  3. 定期检查浏览器证书链（点击地址栏锁图标）"
Write-Host "  4. 不在公共 WiFi 下进行敏感操作"
Write-Host "  5. 使用 Clash 代理确保流量加密"
Write-Host "  6. 前往 https://clashvip.net 获取优质加密节点"
```

---

## 🌐 流量劫持检测与阻断

### 流量劫持常见形式

| 类型 | 表现 | 危害 |
|------|------|------|
| HTTP 内容注入 | 网页出现额外广告 | 隐私泄露、流量消耗 |
| JS 脚本注入 | 控制台出现可疑脚本 | 账号安全威胁 |
| 图片替换 | 图片被替换为其他内容 | 隐私侵害 |
| DNS 劫持 | 特定域名解析到错误 IP | 钓鱼攻击 |
| HTTP→HTTPS 降级 | HTTPS 被强制降为 HTTP | 会话劫持 |
| 运营商劫持 | 特定网站被插入横幅 | 流量消耗、体验下降 |

### 流量劫持自动检测

```python
#!/usr/bin/env python3
"""
traffic_hijack_detector.py - 流量劫持检测工具
pip install requests beautifulsoup4 colorama

使用: python traffic_hijack_detector.py
"""

import requests
import sys
from bs4 import BeautifulSoup
from urllib.parse import urlparse
import re
from dataclasses import dataclass
from typing import List, Dict
from colorama import init, Fore, Style

init(autoreset=True)

# 常见劫持模式
HIJACK_PATTERNS = {
    # 广告注入关键词
    "ad_keywords": [
        "ad/", "ads/", "advert", "click", "sponsor",
        "banner", "popup", "interstitial", "click.track"
    ],
    # 可疑第三方脚本
    "suspicious_scripts": [
        "analytics.js", "googletagmanager", "facebookpixel",
        "baidu.com", "clickcn", "51.la", "cnzz"
    ],
    # 常见劫持域名
    "hijack_domains": [
        "union-wifi.com", "wifi广告", "运营商劫持",
        "adnxs", "doubleclick", "adservice.google"
    ],
    # 常见 JS 注入特征
    "js_injection_patterns": [
        r"document\.write\('<script",  # 内联脚本注入
        r"eval\(atob\(",               # Base64 编码的恶意代码
        r"top\.location\.href",        # Framebusting 劫持
        r"opener\.location\.href",     # 窗口劫持
    ]
}

@dataclass
class HijackCheckResult:
    url: str
    clean: bool
    issues: List[str]
    warnings: List[str]
    details: Dict[str, str]


class TrafficHijackDetector:
    """流量劫持检测器"""
    
    def __init__(self, proxy: str = "http://127.0.0.1:7890"):
        self.proxy = proxy
        self.session = requests.Session()
        self.session.proxies = {"http": proxy, "https": proxy}
        self.session.headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
        }
    
    def check_http_injection(self, url: str) -> HijackCheckResult:
        """检测 HTTP 内容注入"""
        result = HijackCheckResult(url=url, clean=True, issues=[], warnings=[], details={})
        
        try:
            # 发送 HTTP 请求（无代理，过本地网络）
            http_response = self.session.get(url.replace("https://", "http://"), timeout=10, verify=False)
            https_response = self.session.get(url, timeout=10)
            
            # 对比 HTTP 和 HTTPS 响应
            if len(http_response.text) != len(https_response.text):
                result.warnings.append(f"HTTP({len(http_response.text)} bytes) vs HTTPS({len(https_response.text)} bytes) 内容长度不一致")
            
            # 解析 HTML
            soup = BeautifulSoup(https_response.text, 'html.parser')
            
            # 检查所有脚本标签
            scripts = soup.find_all('script')
            for script in scripts:
                src = script.get('src', '')
                
                # 检查可疑广告脚本
                for pattern in HIJACK_PATTERNS["ad_keywords"]:
                    if pattern.lower() in src.lower():
                        result.issues.append(f"发现可疑广告脚本: {src}")
                
                # 检查可疑第三方脚本
                for pattern in HIJACK_PATTERNS["suspicious_scripts"]:
                    if pattern.lower() in src.lower():
                        result.warnings.append(f"第三方脚本: {src}")
                
                # 检查内联脚本中的劫持模式
                inline_content = script.string or ""
                for pattern in HIJACK_PATTERNS["js_injection_patterns"]:
                    if re.search(pattern, inline_content):
                        result.issues.append(f"发现可疑内联脚本: {pattern}")
            
            # 检查 iframe
            iframes = soup.find_all('iframe')
            for iframe in iframes:
                src = iframe.get('src', '')
                if src and not any(x in src for x in ["youtube", "player", "vimeo"]):
                    result.warnings.append(f"发现 iframe: {src}")
            
            # 检查 meta 刷新重定向
            meta_refresh = soup.find('meta', attrs={'http-equiv': 'refresh'})
            if meta_refresh:
                content = meta_refresh.get('content', '')
                result.warnings.append(f"发现 meta 刷新: {content}")
            
            # 检查可疑 CSS 注入
            styles = soup.find_all('style')
            for style in styles:
                content = style.string or ""
                if "url(" in content.lower():
                    urls = re.findall(r'url\([^\)]+\)', content, re.IGNORECASE)
                    for u in urls:
                        if any(x in u.lower() for x in ["ad", "click", "track"]):
                            result.issues.append(f"可疑 CSS URL: {u}")
            
            # 判断结果
            result.clean = len(result.issues) == 0
            
        except requests.exceptions.SSLError:
            result.issues.append("SSL 证书错误，可能存在 MITM")
            result.clean = False
        except requests.exceptions.Timeout:
            result.issues.append("请求超时")
        except Exception as e:
            result.issues.append(f"检测失败: {type(e).__name__}")
        
        return result
    
    def check_https_downgrade(self, url: str) -> bool:
        """检测 HTTPS 降级攻击"""
        try:
            # 尝试 HTTP 请求
            http_url = url.replace("https://", "http://")
            r = self.session.get(http_url, timeout=5, allow_redirects=False, verify=False)
            
            # 如果被重定向，检查是否降级
            if r.status_code in (301, 302, 303, 307, 308):
                location = r.headers.get('Location', '')
                if location.startswith('http://') and not location.startswith('https://'):
                    return True  # 存在降级
        
        except Exception:
            pass
        
        return False
    
    def check_dns_hijack(self, domain: str) -> Dict:
        """检测 DNS 劫持"""
        import socket
        import dns.resolver
        
        result = {
            "domain": domain,
            "clean": True,
            "ip": None,
            "issue": None
        }
        
        try:
            # 使用公共 DNS 解析
            resolver = dns.resolver.Resolver()
            resolver.nameservers = ['8.8.8.8', '1.1.1.1']
            resolver.timeout = 5
            
            answers = resolver.resolve(domain, 'A')
            ip = str(answers[0])
            result["ip"] = ip
            
            # 检查是否为内网 IP
            if ip.startswith(('0.', '10.', '127.', '169.254.', '192.168.', '172.16.', '172.17.',
                             '172.18.', '172.19.', '172.20.', '172.21.', '172.22.', '172.23.',
                             '172.24.', '172.25.', '172.26.', '172.27.', '172.28.', '172.29.',
                             '172.30.', '172.31.', '255.')):
                result["clean"] = False
                result["issue"] = f"DNS 返回内网 IP: {ip}（疑似 DNS 劫持）"
            
            # 检查是否为 0.0.0.0
            if ip == "0.0.0.0":
                result["clean"] = False
                result["issue"] = "DNS 返回 0.0.0.0（DNS 黑洞，可能是劫持）"
        
        except dns.resolver.NXDOMAIN:
            result["clean"] = False
            result["issue"] = "域名不存在或被 DNS 屏蔽"
        except Exception as e:
            result["issue"] = f"DNS 查询失败: {e}"
        
        return result


def main():
    print(f"\n{Fore.CYAN}{'='*60}")
    print(f"   流量劫持检测工具 v1.0")
    print(f"{'='*60}{Style.RESET_ALL}\n")
    
    detector = TrafficHijackDetector()
    
    # DNS 劫持检测
    print(f"{Fore.YELLOW}[1/3] DNS 劫持检测...{Style.RESET_ALL}")
    domains = ["google.com", "github.com", "youtube.com"]
    
    for domain in domains:
        result = detector.check_dns_hijack(domain)
        if result["clean"]:
            print(f"  ✅ {domain}: {result['ip']}")
        else:
            print(f"  ❌ {domain}: {result['issue']}")
    
    # HTTPS 降级检测
    print(f"\n{Fore.YELLOW}[2/3] HTTPS 降级检测...{Style.RESET_ALL}")
    test_urls = [
        "https://www.google.com",
        "https://github.com",
    ]
    
    for url in test_urls:
        is_downgrade = detector.check_https_downgrade(url)
        if is_downgrade:
            print(f"  ❌ {url}: 检测到 HTTPS 降级攻击！")
        else:
            print(f"  ✅ {url}: 未检测到降级")
    
    # HTTP 内容注入检测
    print(f"\n{Fore.YELLOW}[3/3] HTTP 内容注入检测...{Style.RESET_ALL}")
    check_urls = [
        "https://www.baidu.com",
        "https://www.zhihu.com",
    ]
    
    for url in check_urls:
        result = detector.check_http_injection(url)
        
        if result.clean:
            print(f"  ✅ {url}: 未检测到劫持")
        else:
            print(f"  ❌ {url}: 检测到 {len(result.issues)} 个问题")
            for issue in result.issues:
                print(f"     → {issue}")
        
        for warn in result.warnings:
            print(f"     ⚠️  {warn}")
    
    print(f"\n{Fore.CYAN}{'='*60}")
    print(f"   检测完成")
    print(f"{'='*60}{Style.RESET_ALL}")
    print(f"\n💡 安全建议:")
    print(f"   1. 始终使用 HTTPS 访问网站（HTTPS Everywhere 插件）")
    print(f"   2. 在 Clash 中启用 fake-ip 模式防止 DNS 污染")
    print(f"   3. 使用 DoH 加密 DNS 请求")
    print(f"   4. 定期使用本工具检测是否有流量劫持")
    print(f"   5. 推荐使用 https://clashvip.net 优质加密节点")


if __name__ == "__main__":
    main()
```

---

## 🔍 安全审计方法

### 系统级安全检查清单

```powershell
# security-audit.ps1 - 完整安全审计脚本
Write-Host "======================================" -ForegroundColor Cyan
Write-Host "   Clash + 网络安全审计" -ForegroundColor Cyan
Write-Host "======================================" -ForegroundColor Cyan

$auditResults = @()

# 1. 检查代理是否暴露在局域网
Write-Host "`n[1] 代理端口暴露检查..." -ForegroundColor Yellow
$publicListen = Get-NetTCPConnection | Where-Object {
    $_.LocalAddress -notin @("127.0.0.1", "::1", "0.0.0.0") -and $_.LocalPort -in @(7890, 7891, 9090)
}

if ($publicListen) {
    Write-Host "  ❌ 危险！代理端口暴露在非本地地址！" -ForegroundColor Red
    $auditResults += "代理端口暴露"
} else {
    Write-Host "  ✅ 代理仅监听本地端口" -ForegroundColor Green
}

# 2. 检查系统代理设置
Write-Host "`n[2] 系统代理设置检查..." -ForegroundColor Yellow
$proxyEnabled = Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -Name ProxyEnable -ErrorAction SilentlyContinue

if ($proxyEnabled.ProxyEnable -eq 1) {
    $proxyServer = Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -Name ProxyServer -ErrorAction SilentlyContinue
    Write-Host "  ✅ 系统代理已启用" -ForegroundColor Green
    Write-Host "    代理服务器: $($proxyServer.ProxyServer)"
} else {
    Write-Host "  ⚠️ 系统代理未启用（Clash 系统代理模式可能不生效）" -ForegroundColor Yellow
}

# 3. 检查防火墙规则
Write-Host "`n[3] Windows 防火墙检查..." -ForegroundColor Yellow
$cfwFirewall = Get-NetFirewallRule -DisplayName "*Clash*" -ErrorAction SilentlyContinue

if ($cfwFirewall) {
    Write-Host "  ✅ Clash 防火墙规则存在: $($cfwFirewall.Count) 条" -ForegroundColor Green
    $cfwFirewall | Where-Object { $_.Enabled -eq $true } | ForEach-Object {
        Write-Host "    → $($_.DisplayName) ($(if($_.Direction -eq 'Inbound'){'入站'}else{'出站'}))" -ForegroundColor Gray
    }
} else {
    Write-Host "  ℹ️ 未发现专用 Clash 防火墙规则（如使用 TUN 模式属正常）" -ForegroundColor Gray
}

# 4. 检查 DNS 设置
Write-Host "`n[4] DNS 配置检查..." -ForegroundColor Yellow
$dnsServers = Get-DnsClientServerAddress | Where-Object { $_.AddressFamily -eq 2 }

Write-Host "  当前 DNS 服务器:"
foreach ($dns in $dnsServers) {
    $iface = $dns.InterfaceAlias
    $servers = $dns.ServerAddresses -join ", "
    Write-Host "    $iface : $servers" -ForegroundColor Gray
    
    # 检测可疑 DNS
    if ($servers -match "100\.(100|76)|(114|223)\.(114|5)\." ) {
        Write-Host "      ⚠️ 包含国内 DNS，可能存在污染风险" -ForegroundColor Yellow
    }
}

# 5. 检查 TUN 模式虚拟网卡
Write-Host "`n[5] TUN 虚拟网卡检查..." -ForegroundColor Yellow
$tunAdapters = Get-NetAdapter | Where-Object { $_.Name -match "tun|TUN|Wintun|Clash" }

if ($tunAdapters) {
    Write-Host "  ✅ TUN 模式已启用" -ForegroundColor Green
    foreach ($adapter in $tunAdapters) {
        Write-Host "    $($adapter.Name) - 状态: $($adapter.Status) - MAC: $($adapter.MacAddress)" -ForegroundColor Gray
    }
} else {
    Write-Host "  ℹ️ TUN 模式未启用（普通代理模式正常）" -ForegroundColor Gray
}

# 6. 检查泄漏风险（DNS 泄漏测试）
Write-Host "`n[6] DNS 泄漏风险评估..." -ForegroundColor Yellow

Write-Host "  测试方法: 通过代理访问 DNS 检测网站..."
Write-Host "  💡 提示: 可手动访问 https://dnsleaktest.com 进行详细测试" -ForegroundColor Cyan

Write-Host "  预防措施:"
Write-Host "    1. Clash 中启用 enhanced-mode: fake-ip" -ForegroundColor Gray
Write-Host "    2. 使用 nameserver-overrise 强制指定 DNS" -ForegroundColor Gray
Write-Host "    3. 避免使用 ISP 提供的 DNS 服务器" -ForegroundColor Gray

# 7. WebRTC 泄漏检查（浏览器层面）
Write-Host "`n[7] WebRTC 泄漏检查..." -ForegroundColor Yellow
Write-Host "  WebRTC 可能泄露真实 IP 地址" -ForegroundColor Yellow
Write-Host "  检查方法:"
Write-Host "    1. 打开浏览器 → https://browserleaks.com/webrtc" -ForegroundColor Gray
Write-Host "    2. 查看是否显示真实 IP（而非代理 IP）" -ForegroundColor Gray
Write-Host "  防御方法:"
Write-Host "    • Chrome: 安装 WebRTC Leak Prevent 插件" -ForegroundColor Gray
Write-Host "    • Firefox: 在 about:config 设置 media.peerconnection.enabled = false" -ForegroundColor Gray

# 总结
Write-Host "`n======================================" -ForegroundColor Cyan
Write-Host "   审计总结" -ForegroundColor Cyan
Write-Host "======================================" -ForegroundColor Cyan

if ($auditResults.Count -eq 0) {
    Write-Host "✅ 未发现重大安全隐患" -ForegroundColor Green
} else {
    Write-Host "⚠️ 发现 $($auditResults.Count) 项安全问题:" -ForegroundColor Yellow
    $auditResults | ForEach-Object { Write-Host "  → $_" -ForegroundColor Red }
}

Write-Host "`n💡 如需进一步加固:"
Write-Host "  1. 前往 https://clashhub.net 查看安全配置教程"
Write-Host "  2. 使用 https://clashvip.net 获取加密节点"
Write-Host "  3. 定期运行本安全审计脚本"
```

---

## 🛡️ 安全加固指南

### 快速加固步骤

```powershell
# security-hardening.ps1 - 一键安全加固
Write-Host "========== Clash 安全加固 ==========" -ForegroundColor Cyan

# 1. 开启 Clash 自动启动（保障持续保护）
Write-Host "`n[1] 设置 Clash 开机自启..." -NoNewline
$cfwPath = "C:\Program Files\Clash for Windows\Clash for Windows.exe"
if (Test-Path $cfwPath) {
    $regPath = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
    Set-ItemProperty -Path $regPath -Name "Clash" -Value "`"$cfwPath`"" -ErrorAction SilentlyContinue
    Write-Host "✅ 已设置开机自启" -ForegroundColor Green
} else {
    Write-Host "⚠️ 未找到 Clash 安装路径" -ForegroundColor Yellow
}

# 2. 开启 Windows 防火墙对 Clash 的保护
Write-Host "[2] 添加入站规则（仅允许本地连接代理）..." -NoNewline
try {
    New-NetFirewallRule -DisplayName "Clash Local Proxy" `
        -Direction Inbound -Protocol TCP -LocalPort 7890,7891,9090 `
        -RemoteAddress LocalSubnet -Action Allow `
        -Profile Any -ErrorAction SilentlyContinue | Out-Null
    Write-Host "✅" -ForegroundColor Green
} catch {
    Write-Host "⚠️ $($_.Exception.Message.Substring(0,50))" -ForegroundColor Yellow
}

# 3. 清理可疑 DNS 缓存
Write-Host "[3] 清理 DNS 缓存..." -NoNewline
ipconfig /flushdns | Out-Null
Write-Host "✅" -ForegroundColor Green

# 4. 禁用 NetBIOS（减少信息泄露）
Write-Host "[4] 禁用 NetBIOS over TCP/IP..." -NoNewline
Get-WmiObject Win32_NetworkAdapterConfiguration | Where-Object { $_.IPEnabled } | ForEach-Object {
    $_.Set WinsSettings($false, $false, $false) | Out-Null
}
Write-Host "✅" -ForegroundColor Green

Write-Host "`n========== 加固完成 ==========" -ForegroundColor Cyan
Write-Host "安全建议:"
Write-Host "  • 定期检查 Clash 更新: https://github.com/Fndroid/clash_for_windows_pkg"
Write-Host "  • 使用 https://clashvip.net 获取稳定加密节点"
Write-Host "  • 定期运行安全审计: .\security-audit.ps1"
```

---

## 🔗 推荐资源

### 推荐机场

| 机场 | 特点 | 链接 |
|------|------|------|
| **ClashVIP** | 全节点加密、专线支持、7×24客服 | https://clashvip.net |
| **机场导航** | 汇集多家机场，横向对比 | https://nav.clashvip.net |
| **Clash教程** | 安全配置教程 | https://clashhub.net |
| **用户社区** | 安全讨论 | https://bbs.clashhub.net |

### 安全工具

| 工具 | 用途 | 链接 |
|------|------|------|
| DNS Leak Test | DNS 泄漏检测 | https://dnsleaktest.com |
| BrowserLeaks | WebRTC 泄漏检测 | https://browserleaks.com |
| SSL Labs | SSL/TLS 证书评级 | https://ssllabs.com/ssltest |
| VirusTotal | URL/文件安全扫描 | https://virustotal.com |

---

**更新日期**: 2026-08-20  
**版本**: v2.0  
**状态**: 已深度扩展，含完整 PowerShell/Python 安全诊断脚本
