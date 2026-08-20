# 🛡️ 2026年节点精选 · 安全威胁防护专项指南

> ⚠️ **免责声明**: 本文档仅供技术学习与安全研究使用。所有节点资源来自公开互联网，请遵守当地法律法规，作者不对任何滥用行为承担责任。

---

## 📌 目录导航

- [一、基础认知与免责声明](#一基础认知与免责声明)
- [二、安全威胁防护六大维度](#二安全威胁防护六大维度)
  - [DNS污染防护](#dns污染防护)
  - [中间人攻击防御](#中间人攻击防御)
  - [流量劫持检测](#流量劫持检测)
  - [安全审计方法](#安全审计方法)
  - [漏洞扫描工具](#漏洞扫描工具)
  - [安全加固指南](#安全加固指南)
- [三、综合诊断脚本](#三综合诊断脚本)
- [四、推荐工具链](#四推荐工具链)
- [五、推广资源](#五推广资源)
- [六、常见问题速查](#六常见问题速查)
- [七、法律声明](#七法律声明)

---

## 一、基础认知与免责声明

| 项目 | 说明 |
|------|------|
| 维护周期 | 每7-15天更新节点池 |
| 节点覆盖 | 香港/台湾/新加坡/美国/日本/韩国/欧洲 |
| 协议支持 | Shadowsocks / V2Ray (Vmess+TLS) / Trojan / Hysteria2 / WireGuard |
| 延迟区间 | <100ms（香港/台湾） / 100-200ms（日本/新加坡） / >200ms（美国/欧洲） |
| 可用率 | >95%（优质节点） / 80-95%（普通节点） / <80%（备用节点） |

### 🔑 快速导航链接

> 🌐 [ClashVIP 官网](https://clashvip.net) · 高速稳定 · 全协议支持 · 24h在线客服
>
> 🌐 [VPSVIP 官网](https://vpsvip.net) · 独享带宽 · 原生IP · 自建节点首选
>
> 🌐 [nav.clashvip.net](https://nav.clashvip.net) · 节点导航 · 订阅管理 · 使用教程
>
> 🌐 [clashvip.net](https://clashvip.net) · 专业节点 · 高速线路 · 持续维护
>
> 🌐 [clashhub.net](https://clashhub.net) · 社区资源 · 节点分享 · 技术交流
>
> 🌐 [bbs.clashhub.net](https://bbs.clashhub.net) · 论坛社区 · 使用讨论 · 疑难解答
>
> 🌐 [clash-for-windows.net](https://clash-for-windows.net) · CFW下载 · 官方原版 · 版本更新
>
> 🌐 [vpsvip.net](https://vpsvip.net) · VPS推荐 · 独立IP · 高性能服务器

---

## 二、安全威胁防护六大维度

### DNS污染防护

DNS（域名系统）是互联网的第一道入口。当你的DNS查询被篡改或劫持时，即使访问的是正确的域名，也可能被引导至恶意的IP地址。DNS污染防护是整个安全体系的第一层屏障。

#### 2.1.1 DNS泄露的概念与危害

**DNS泄露（DNS Leak）** 是指在使用了代理或VPN的情况下，本应通过加密隧道发出的DNS查询请求，由于系统或软件配置不当，实际通过本地ISP的DNS服务器发出。这直接导致：

- **隐私暴露**：ISP可以记录你访问的每一个域名
- **流量关联**：攻击者可以将你的浏览行为与真实IP关联
- **地理定位泄露**：DNS服务器所在地可能暴露你的真实位置
- **绕过审查失败**：即使代理了HTTP流量，DNS泄露会使审查系统通过DNS日志还原你的访问意图

**典型泄露场景**：Clash的TUN模式未正确配置时，DNS查询可能绕过隧道；或者系统使用了ISP提供的DNS而非远程DNS服务器。

#### 2.1.2 DNS泄露检测方法

**方法一：使用在线检测平台（推荐）**

访问以下任意平台，观察返回的DNS服务器IP是否与你的代理出口IP一致：

| 检测平台 | 地址 | 特点 |
|----------|------|------|
|ipleak.net|[https://ipleak.net](https://ipleak.net)|界面清晰，实时显示IP和DNS|
|dnleak.com|[https://dnleak.com](https://dnleak.com)|深度检测，支持IPv6泄露|
|dnsleaktest.com|[https://dnsleaktest.com](https://dnsleaktest.com)|命令行友好，提供API|
| BrowserLeaks |[https://browserleaks.com/dns](https://browserleaks.com/dns)|综合安全检测，含WebRTC检测|

**方法二：使用PowerShell本地检测**

```
# 查看当前实际使用的DNS服务器
nslookup github.com
# 对比返回的DNS服务器IP与代理出口IP是否一致
```

**方法三：通过Clash日志分析**

在Clash控制台观察DNS查询记录，确认所有域名解析请求都经过远程DNS而非本地ISP。

#### 2.1.3 DoH/DoT安全配置

**DoH（DNS over HTTPS）**：将DNS查询封装在HTTPS请求中，流量外观与普通Web流量无异，无法被网络层面识别和阻断。

**DoT（DNS over TLS）**：使用TLS加密TCP 853端口的DNS通信，比DoH更早出现，兼容性稍差但更省流量。

**推荐安全DNS服务（按推荐程度排序）**：

| DNS服务 | 地址 | 类型 | 特点 |
|---------|------|------|------|
| Cloudflare 1.1.1.1 | `https://1.1.1.1/dns-query` | DoH | 全球最快，无日志政策 |
| Google Public DNS | `https://dns.google/dns-query` | DoH | 可靠性极高，支持EDNS |
| Quad9 | `https://dns.quad9.net/dns-query` | DoH | 安全导向，自动拦截恶意域名 |
| AdGuard DNS | `https://dns.adguard.com/dns-query` | DoH | 去广告+安全过滤双合一 |
| NextDNS | `https://dns.nextdns.io` | DoH | 可自定义过滤规则 |

**Clash配置示例（YAML）**：

```yaml
dns:
  enable: true
  listen: 0.0.0.0:53
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  nameserver:
    - https://1.1.1.1/dns-query
    - https://dns.google/dns-query
  fallback:
    - tls://1.1.1.1
    - tls://dns.google
  fallback-filter:
    geoip: true
    geoip-code: CN
```

**关键配置说明**：
- `enhanced-mode: fake-ip`：返回伪造IP，避免真实DNS查询泄露
- `nameserver`：主DNS，优先使用加密DNS
- `fallback`：备用DNS，当主DNS不可用时启用
- `fallback-filter`：过滤规则，geoip匹配时使用fallback

#### 2.1.4 防止DNS污染的高级策略

**策略一：禁用系统DNS自动分配**

在Windows上打开网络连接属性 → IPv4 → 手动指定DNS为可信服务器（如1.1.1.1），避免系统自动获取ISP的污染DNS。

**策略二：使用TUN模式强化DNS隔离**

Clash的TUN模式可接管系统层流量，配合`auto-route`和`auto-detect-interface`确保所有DNS请求走隧道：

```yaml
tun:
  enable: true
  stack: system
  auto-route: true
  auto-detect-interface: true
  dns-hijack:
    - 0.0.0.0:53
    - tcp://0.0.0.0:53
```

**策略三：hosts文件辅助解析**

对于已知的污染域名，在本地hosts文件中直接指定IP，绕过DNS查询：

```bash
# Windows: C:\Windows\System32\drivers\etc\hosts
# Linux/Mac: /etc/hosts
151.101.1.140 github.com
142.250.80.46 www.google.com
```

---

### 中间人攻击防御

**中间人攻击（Man-in-the-Middle, MITM）** 是指攻击者秘密拦截并可能篡改通信双方之间传输的数据。在代理使用场景中，MITM攻击主要发生在：代理服务器与目标服务器之间的连接被第三方截获，或代理客户端与代理服务器之间的连接被劫持。

#### 2.2.1 证书验证的重要性

TLS/SSL证书是防止MITM的核心机制。当你的代理客户端与目标服务器建立HTTPS连接时，服务器会提供由受信任CA签发的证书。正确验证证书可以确保：

- **身份确认**：证书中的域名与实际访问的域名匹配
- **颁发者信任**：证书链追溯至根CA，根CA在系统信任列表中
- **时效校验**：证书未过期，且未被吊销

**危险信号识别**：
- 浏览器弹出"证书无效"警告时，**永远不要点击"继续访问"**
- 代理节点延迟突然异常增大（可能遭遇流量劫持）
- 某些HTTPS网站突然无法访问但HTTP版本正常

#### 2.2.2 加密通道检测工具

**使用Qualys SSL Labs检测目标服务器的SSL配置质量**：

访问 [https://www.ssllabs.com/ssltest/](https://www.ssllabs.com/ssltest/)，输入目标域名，获取详细的SSL评级报告，关注以下指标：

| 评分项 | 优秀 | 良好 | 危险 |
|--------|------|------|------|
| 证书有效性 | A+ | A-B | C以下 |
| 协议版本 | TLS 1.3 | TLS 1.2 | TLS 1.1及以下 |
| 密钥交换 | 255bit+ | 128-255bit | <128bit |
| 证书透明度 | 是 | 部分 | 否 |

**使用`testssl.sh`进行本地检测（Bash/Linux）**：

```bash
#!/usr/bin/env bash
# testssl_basic.sh - 基础SSL/TLS检测脚本
TARGET="${1:-example.com}"
echo "===== SSL/TLS 安全检测: $TARGET ====="
echo ""

# 检测支持的TLS版本
echo ">>> TLS版本支持检测"
echo -n "  TLS 1.3: "
if echo | openssl s_client -connect "$TARGET:443" -tls1_3 </dev/null 2>&1 | grep -q "Protocol.*TLS"; then echo "✅ 支持"; else echo "❌ 不支持"; fi

echo -n "  TLS 1.2: "
if echo | openssl s_client -connect "$TARGET:443" -tls1_2 </dev/null 2>&1 | grep -q "Protocol.*TLS"; then echo "✅ 支持"; else echo "❌ 不支持"; fi

echo -n "  TLS 1.1: "
if echo | openssl s_client -connect "$TARGET:443" -tls1_1 </dev/null 2>&1 | grep -q "Protocol.*TLS"; then echo "⚠️ 支持（不安全）"; else echo "✅ 不支持"; fi

echo -n "  TLS 1.0: "
if echo | openssl s_client -connect "$TARGET:443" -tls1_0 </dev/null 2>&1 | grep -q "Protocol.*TLS"; then echo "⚠️ 支持（不安全）"; else echo "✅ 不支持"; fi

# 检测证书信息
echo ""
echo ">>> 证书信息"
openssl s_client -connect "$TARGET:443" -servername "$TARGET" </dev/null 2>&1 | \
  openssl x509 -noout -subject -issuer -dates 2>/dev/null | \
  sed 's/^/  /'

# 检测证书链完整性
echo ""
echo ">>> 证书链检测"
CHAIN=$(openssl s_client -connect "$TARGET:443" -showcerts 2>/dev/null)
CHAIN_COUNT=$(echo "$CHAIN" | grep -c "BEGIN CERTIFICATE" || true)
echo "  证书数量: $CHAIN_COUNT"
if [ "$CHAIN_COUNT" -ge 2 ]; then
    echo "  链式结构: ✅ 完整"
else
    echo "  链式结构: ⚠️ 可能不完整"
fi

# 检测加密套件
echo ""
echo ">>> 强加密套件检测"
CIPHERS=$(echo | openssl s_client -connect "$TARGET:443" -tls1_3 2>/dev/null)
if echo "$CIPHERS" | grep -q "Encryption"; then
    echo "  TLS 1.3加密: ✅ 正常"
else
    echo "  TLS 1.3加密: ❌ 可能异常"
fi

# 检测HTTP安全头部
echo ""
echo ">>> HTTP安全头部检测"
HEADERS=$(curl -sI -k "https://$TARGET" 2>/dev/null)
echo "$HEADERS" | grep -i "strict-transport-security" >/dev/null && echo "  HSTS: ✅ 启用" || echo "  HSTS: ❌ 未启用"
echo "$HEADERS" | grep -i "x-content-type-options" >/dev/null && echo "  X-Content-Type-Options: ✅ 启用" || echo "  X-Content-Type-Options: ❌ 未启用"
echo "$HEADERS" | grep -i "x-frame-options" >/dev/null && echo "  X-Frame-Options: ✅ 启用" || echo "  X-Frame-Options: ❌ 未启用"

echo ""
echo "===== 检测完成 ====="
```

#### 2.2.3 异常连接识别

当代理节点被劫持时，可能出现以下异常：

| 异常现象 | 可能原因 | 应对措施 |
|----------|----------|----------|
| 访问HTTPS网站被拦截 | 证书被替换，遭遇MITM | 立即停用该节点 |
| 节点延迟突然上升10倍以上 | 流量被导向第三方 | 检查路由跟踪 |
| 访问某些网站需要验证码 | 出口IP被标记 | 切换节点 |
| DNS解析结果异常 | DNS污染 | 启用DoH/DoT |
| SSL握手失败 | 证书链被篡改 | 检查节点证书 |

**使用Wireshark分析异常连接**：

```powershell
# Windows PowerShell - 捕获可疑DNS和TLS握手流量（需要Wireshark/tshark安装）
$today = Get-Date -Format "yyyyMMdd_HHmmss"
$outputFile = "$env:TEMP\netanalysis_$today.pcap"

Write-Host "===== 网络流量分析捕获 =====" -ForegroundColor Cyan
Write-Host "将分析 $env:TEMP\netanalysis_$today.pcap"
Write-Host "按 Ctrl+C 停止捕获..."
Write-Host ""

# 使用netsh捕获基础流量（无需Wireshark）
$session = New-Object System.Net.Sockets.TcpClient
$traceFile = "$env:TEMP\dns_trace_$today.etl"

# 启动网络跟踪
Start-Process powershell -ArgumentList "-Command", "netsh trace start scenario=internetconnectivity capture=yes maxsize=100 maxrollover=3 tracefile=$traceFile" -NoNewWindow -Wait

Write-Host "跟踪已保存至: $traceFile" -ForegroundColor Green
Write-Host "使用 netsh trace convert output=%TEMP%\netanalysis_$today.cab 转换为可读格式"
```

---

### 流量劫持检测

流量劫持是指在数据传输路径上，攻击者通过技术手段拦截、监控或篡改合法通信流量。除了DNS污染和MITM攻击，常见的劫持手段还包括：HTTP301/302重定向、页面内容注入、TCP连接复位等。

#### 2.3.1 流量监控与基线建立

**建立正常流量基线**是检测劫持的第一步。在稳定环境下，使用代理正常访问多个目标网站，记录正常的数据包大小、连接时间和响应模式：

```powershell
# NetworkBaseline.ps1 - 建立网络流量基线
# 运行此脚本3-5次，记录稳定值作为基线

$ErrorActionPreference = "SilentlyContinue"
$results = @()
$targets = @(
    @{Name="Google"; URL="https://www.google.com"; ExpectedSize=50000},
    @{Name="GitHub"; URL="https://api.github.com"; ExpectedSize=2000},
    @{Name="Cloudflare"; URL="https://www.cloudflare.com"; ExpectedSize=30000}
)

Write-Host "========================================" -ForegroundColor Cyan
Write-Host "  网络流量基线建立工具 v1.0" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "[提示] 建议在正常代理环境下运行3-5次，记录稳定值" -ForegroundColor Yellow
Write-Host ""

foreach ($target in $targets) {
    Write-Host ">>> 检测目标: $($target.Name)" -ForegroundColor Green
    $testResult = @{
        Name = $target.Name
        URL = $target.URL
        Timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        StatusCode = $null
        ContentLength = $null
        ResponseTime = $null
        TLSVersion = $null
        SSLCertValid = $null
        SSLCertCN = $null
        SSLCertIssuer = $null
        RedirectCount = $null
        IsHTTPS = $null
        ContentType = $null
        ServerHeader = $null
    }

    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        $resp = Invoke-WebRequest -Uri $target.URL -MaximumRedirection 10 -TimeoutSec 15 -UseBasicParsing
        $sw.Stop()
        $testResult.StatusCode = $resp.StatusCode
        $testResult.ContentLength = $resp.Content.Length
        $testResult.ResponseTime = $sw.ElapsedMilliseconds
        $testResult.TLSVersion = $resp.Headers["Strict-Transport-Security"]
        $testResult.IsHTTPS = $resp.BaseResponse.RequestMessage.RequestUri.Scheme -eq "https"
        $testResult.ContentType = $resp.Headers["Content-Type"]
        $testResult.ServerHeader = $resp.Headers["Server"]
        $testResult.SSLCertCN = $resp.BaseResponse.ServicePoint.Certificate?.Subject
        $testResult.SSLCertIssuer = $resp.BaseResponse.ServicePoint.Certificate?.Issuer
        $testResult.SSLCertValid = $resp.BaseResponse.ServicePoint.Certificate?.GetExpirationDateString()

        $sizeDiff = [Math]::Abs($testResult.ContentLength - $target.ExpectedSize)
        if ($sizeDiff -gt ($target.ExpectedSize * 0.5)) {
            Write-Host "  ⚠️ 内容大小异常: $($testResult.ContentLength) (期望: $($target.ExpectedSize))" -ForegroundColor Yellow
        } else {
            Write-Host "  ✅ 内容大小正常: $($testResult.ContentLength) bytes" -ForegroundColor Green
        }
        Write-Host "  响应时间: $($testResult.ResponseTime) ms"
        Write-Host "  状态码: $($testResult.StatusCode)"
        Write-Host "  TLS/HTTPS: $($testResult.IsHTTPS)"
        if ($testResult.SSLCertCN) {
            Write-Host "  证书CN: $($testResult.SSLCertCN)" -ForegroundColor Gray
        }
        if ($testResult.ServerHeader) {
            Write-Host "  Server: $($testResult.ServerHeader)" -ForegroundColor Gray
        }
    } catch {
        $sw.Stop()
        Write-Host "  ❌ 请求失败: $($_.Exception.Message)" -ForegroundColor Red
        $testResult.StatusCode = "ERROR: $($_.Exception.Message)"
    }
    Write-Host ""
    $results += [PSCustomObject]$testResult
}

# 保存基线数据
$baselineFile = "$env:USERPROFILE\Documents\network_baseline_$(Get-Date -Format 'yyyyMMdd').json"
$results | ConvertTo-Json -Depth 10 | Out-File -FilePath $baselineFile -Encoding UTF8
Write-Host "✅ 基线数据已保存: $baselineFile" -ForegroundColor Green

# 对比历史基线
$existing = Get-ChildItem "$env:USERPROFILE\Documents\network_baseline_*.json" | Sort-Object LastWriteTime -Descending | Select-Object -First 1
if ($existing -and $existing.FullName -ne $baselineFile) {
    Write-Host ""
    Write-Host ">>> 与上次基线对比:" -ForegroundColor Cyan
    $prev = Get-Content $existing.FullName -Raw | ConvertFrom-Json
    for ($i = 0; $i -lt $results.Count; $i++) {
        $curr = $results[$i]
        $prevItem = $prev[$i]
        if ($curr.ResponseTime -ne $null -and $prevItem.ResponseTime -ne $null) {
            $diff = $curr.ResponseTime - $prevItem.ResponseTime
            $sign = if ($diff -gt 0) { "+" } else { "" }
            Write-Host "  $($curr.Name) 响应时间变化: $sign${diff}ms" -ForegroundColor $(if ([Math]::Abs($diff) -gt 100) { "Yellow" } else { "Green" })
        }
    }
}

Write-Host ""
Write-Host "========================================" -ForegroundColor Cyan
Write-Host "  建议：发现异常时对比多个历史基线" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
```

#### 2.3.2 异常流量分析

**劫持模式识别表**：

| 劫持类型 | 特征 | 检测方法 |
|----------|------|----------|
| HTTP重定向劫持 | 301/302到陌生域名 | 检查`curl -I`重定向链 |
| 内容注入 | HTML中出现异常script | 搜索`<script>`外部链接 |
| TCP RST攻击 | 连接被强制断开 | 观察Wireshark中的RST标志 |
| DNS缓存投毒 | 解析结果固定为污染IP | 多次解析同一域名对比结果 |
| SSL剥离 | HTTPS被降级为HTTP | 检查是否强制重定向到HTTP |

**使用`curl`深度检测HTTP劫持**：

```bash
#!/usr/bin/env bash
# http_hijack_detect.sh - HTTP/HTTPS劫持检测脚本
TARGET="${1:-https://www.google.com}"
echo "===== HTTP/HTTPS 劫持检测: $TARGET ====="

echo ""
echo ">>> 1. HTTP响应码检测"
HTTP_CODE=$(curl -s -o /dev/null -w "%{http_code}" -L "$TARGET" 2>/dev/null)
echo "    最终HTTP状态码: $HTTP_CODE"
if [[ "$HTTP_CODE" =~ ^(301|302|307|308)$ ]]; then
    echo "    ⚠️ 检测到重定向，请检查目标URL"
fi

echo ""
echo ">>> 2. 重定向链检测"
REDIRECTS=$(curl -s -o /dev/null -w "%{url_effective}" -L "$TARGET" 2>/dev/null)
echo "    原始URL: $TARGET"
echo "    最终URL: $REDIRECTS"
if [[ "$REDIRECTS" != "$TARGET" ]]; then
    if [[ "$REDIRECTS" =~ (baidu|360|sogou|sm\.cn) ]]; then
        echo "    🔴 严重警告：可能被搜索引擎劫持"
    elif [[ "$REDIRECTS" =~ ^(http://) ]]; then
        echo "    🔴 严重警告：HTTPS被降级为HTTP"
    else
        echo "    ⚠️ 检测到重定向，请核实是否为正常跳转"
    fi
else
    echo "    ✅ 无异常重定向"
fi

echo ""
echo ">>> 3. 响应头安全检测"
HEADERS=$(curl -sI -L "$TARGET" 2>/dev/null)
echo "$HEADERS" | grep -i "strict-transport-security" >/dev/null && echo "    HSTS: ✅" || echo "    HSTS: ❌ 未启用"
echo "$HEADERS" | grep -i "x-frame-options" >/dev/null && echo "    X-Frame-Options: ✅" || echo "    X-Frame-Options: ❌ 未启用"
echo "$HEADERS" | grep -i "content-security-policy" >/dev/null && echo "    CSP: ✅" || echo "    CSP: ❌ 未启用"
echo "$HEADERS" | grep -i "x-content-type-options" >/dev/null && echo "    X-Content-Type-Options: ✅" || echo "    X-Content-Type-Options: ❌ 未启用"

echo ""
echo ">>> 4. SSL/TLS证书链验证"
SSL_INFO=$(echo | openssl s_client -connect "$(echo $TARGET | sed 's|https://||' | cut -d/ -f1):443" -servername "$(echo $TARGET | sed 's|https://||' | cut -d/ -f1)" 2>/dev/null)
if echo "$SSL_INFO" | grep -q "Verify return code: 0 (ok)"; then
    echo "    证书验证: ✅ 通过"
else
    echo "    证书验证: ❌ 失败"
fi
CERT_CN=$(echo "$SSL_INFO" | openssl x509 -noout -subject 2>/dev/null | grep -oP '(?<=subject=).*' || echo "")
echo "    证书主体: ${CERT_CN:-(无法获取)}"

echo ""
echo ">>> 5. 内容完整性抽样检测"
SAMPLE=$(curl -sL "$TARGET" 2>/dev/null | head -c 500)
if echo "$SAMPLE" | grep -qi "eval\|document\.write\|innerHTML"; then
    echo "    ⚠️ 检测到动态内容注入相关代码片段"
fi
if echo "$SAMPLE" | grep -qi "<script[^>]*src=.*\.(js|php|asp)"; then
    SCRIPTS=$(echo "$SAMPLE" | grep -oP '(?<=<script[^>]*src=["'\''])[^"'\'']+' | head -3)
    echo "    加载的外链脚本: $SCRIPTS"
fi

echo ""
echo "===== 检测完成 ====="
```

---

### 安全审计方法

安全审计是对系统、网络、配置和操作行为进行系统性检查的过程。在代理使用场景中，安全审计主要涵盖四个维度：日志审计、行为审计、配置审计和权限审计。

#### 2.4.1 日志审计

**日志是安全事件追溯的第一手资料**。Clash本身提供详细的连接日志，但默认配置下日志可能未开启或级别不够。推荐开启DEBUG级别日志用于安全审计：

```yaml
# Clash配置中启用详细日志（仅安全审计时开启，日常使用建议INFO）
log-level: debug
# 日志输出到文件，便于后续分析
# 部分Clash分支支持
```

**Windows日志分析要点**：

| 日志来源 | 查看方式 | 关注内容 |
|----------|----------|----------|
| Clash控制台 | 实时查看 | 异常连接、证书错误 |
| Windows事件查看器 | `eventvwr.msc` | 安全审核失败的网络登录 |
| PowerShell网络日志 | `Get-NetTCPConnection` | 陌生端口和进程 |
| 系统日志 | `Get-EventLog` | 认证失败、安全策略变更 |

**PowerShell日志审计脚本**：

```powershell
# SecurityAudit.ps1 - 综合安全审计脚本
param(
    [int]$LookbackHours = 24,
    [switch]$ExportCSV
)

$ErrorActionPreference = "SilentlyContinue"
$reportTime = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
$exportDir = "$env:USERPROFILE\Documents\SecurityAudit"
if (!(Test-Path $exportDir)) { New-Item -ItemType Directory -Path $exportDir -Force | Out-Null }

Write-Host "=============================================" -ForegroundColor Cyan
Write-Host "  综合安全审计报告" -ForegroundColor Cyan
Write-Host "  审计时间: $reportTime" -ForegroundColor Cyan
Write-Host "  回溯范围: 最近 $LookbackHours 小时" -ForegroundColor Cyan
Write-Host "=============================================" -ForegroundColor Cyan
Write-Host ""

# ========== 1. 网络连接审计 ==========
Write-Host ">>> [1/6] 网络连接审计" -ForegroundColor Yellow
$since = (Get-Date).AddHours(-$LookbackHours)
$conns = Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | 
    Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, OwningProcess,
                  @{N='ProcessName';E={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName}},
                  CreationTime | 
    Where-Object { $_.CreationTime -gt $since }

$foreignConns = $conns | Where-Object { 
    $_.RemoteAddress -notmatch '^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|127\.|::1|fe80|fc00|fd00|::)' -and
    $_.RemoteAddress -notmatch '^(255\.|224\.|239\.)'
}

Write-Host "  总活跃连接: $($conns.Count)"
Write-Host "  外部连接数: $($foreignConns.Count)"

if ($foreignConns.Count -gt 0) {
    $uniqueIps = ($foreignConns | Select-Object -ExpandProperty RemoteAddress -Unique).Count
    Write-Host "  独立外部IP数: $uniqueIps" -ForegroundColor Cyan
    
    # 检测可疑端口
    $suspiciousPorts = @(21, 22, 23, 3389, 5900)
    $suspiciousConns = $foreignConns | Where-Object { $_.RemotePort -in $suspiciousPorts }
    if ($suspiciousConns.Count -gt 0) {
        Write-Host "  🔴 警告: 检测到 $($suspiciousConns.Count) 个可疑端口连接（SSH/RDP等）" -ForegroundColor Red
        $suspiciousConns | Format-Table -AutoSize
    }
    
    # 统计连接数最高的外部IP
    $topIps = $foreignConns | Group-Object RemoteAddress | Sort-Object Count -Descending | Select-Object -First 5
    Write-Host "  连接最多的外部IP:"
    $topIps | ForEach-Object { Write-Host "    $($_.Name): $($_.Count)次" }
}

# ========== 2. DNS查询审计 ==========
Write-Host ""
Write-Host ">>> [2/6] DNS查询审计" -ForegroundColor Yellow
$dnsCache = Get-DnsClientCache -ErrorAction SilentlyContinue | Select-Object Entry, RecordType, Data, TimeToLive
Write-Host "  本地DNS缓存条目数: $($dnsCache.Count)"

# 检测近期大量DNS查询（可能的隧道或泄露）
$dnsCounts = $dnsCache | Group-Object Entry | Where-Object { $_.Count -gt 10 }
if ($dnsCounts) {
    Write-Host "  ⚠️ 检测到高频查询域名:" -ForegroundColor Yellow
    $dnsCounts | Select-Object -First 5 | ForEach-Object { Write-Host "    $($_.Name): $($_.Count)次" }
}

# ========== 3. 进程安全审计 ==========
Write-Host ""
Write-Host ">>> [3/6] 进程安全审计" -ForegroundColor Yellow
$procs = Get-Process | Select-Object Name, Id, Path, Company, FileVersion, StartTime
$procsWithPath = $procs | Where-Object { $_.Path -ne $null }
Write-Host "  运行进程总数: $($procs.Count)"
Write-Host "  有路径进程数: $($procsWithPath.Count)"

# 检测无签名或签名可疑的进程
$unsignedProcs = $procsWithPath | Where-Object { 
    $path = $_.Path
    if ($path) {
        $sig = Get-AuthenticodeSignature $path -ErrorAction SilentlyContinue
        $sig.Status -ne "Valid"
    }
}
if ($unsignedProcs) {
    Write-Host "  ⚠️ 未签名或签名无效的进程: $($unsignedProcs.Count)" -ForegroundColor Yellow
    $unsignedProcs | Select-Object Name, Path | Format-Table -AutoSize
}

# ========== 4. 防火墙规则审计 ==========
Write-Host ""
Write-Host ">>> [4/6] 防火墙规则审计" -ForegroundColor Yellow
$fwRules = Get-NetFirewallRule -Enabled True -Direction Inbound -ErrorAction SilentlyContinue | 
    Select-Object Name, DisplayName, Profile, Action, Direction
$allowInbound = $fwRules | Where-Object { $_.Action -eq "Allow" -and $_.Direction -eq "Inbound" }
Write-Host "  已启用规则总数: $($fwRules.Count)"
Write-Host "  允许入站规则数: $($allowInbound.Count)"

$openPorts = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
    Select-Object LocalAddress, LocalPort, OwningProcess,
                  @{N='ProcessName';E={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName}}
Write-Host "  监听端口数: $($openPorts.Count)"

# ========== 5. 代理配置审计 ==========
Write-Host ""
Write-Host ">>> [5/6] 代理配置审计" -ForegroundColor Yellow
$env:http_proxy = [Environment]::GetEnvironmentVariable("http_proxy","User")
$env:https_proxy = [Environment]::GetEnvironmentVariable("https_proxy","User")
$env:no_proxy = [Environment]::GetEnvironmentVariable("no_proxy","User")
Write-Host "  HTTP_PROXY: $($env:http_proxy -or '(未设置)')"
Write-Host "  HTTPS_PROXY: $($env:https_proxy -or '(未设置)')"
Write-Host "  NO_PROXY: $($env:no_proxy -or '(未设置)')"

# 检测Clash配置中的不安全设置
$clashConfigPaths = @(
    "$env:USERPROFILE\.config\clash\config.yaml",
    "$env:USERPROFILE\AppData\Local\Programs\Clash for Windows\config.yaml",
    "$env:USERPROFILE\Downloads\config.yaml"
)
foreach ($path in $clashConfigPaths) {
    if (Test-Path $path) {
        Write-Host "  找到Clash配置: $path" -ForegroundColor Green
        $config = Get-Content $path -Raw -ErrorAction SilentlyContinue
        if ($config -match 'allow-lan:\s*true') {
            Write-Host "    ⚠️ 警告: allow-lan 已启用（可能暴露本地代理）" -ForegroundColor Yellow
        }
        if ($config -match 'external-controller:\s*0\.0\.0\.0') {
            Write-Host "    🔴 严重: 外部控制器监听在0.0.0.0（可能被外部访问）" -ForegroundColor Red
        }
        if ($config -match 'secret:\s*"[^"]' -and $config -match 'secret:\s*""') {
            Write-Host "    🔴 严重: secret未设置（控制面板无认证保护）" -ForegroundColor Red
        }
    }
}

# ========== 6. 用户账户审计 ==========
Write-Host ""
Write-Host ">>> [6/6] 用户账户审计" -ForegroundColor Yellow
$accounts = Get-LocalUser | Select-Object Name, Enabled, LastLogon, Description
$enabledAccounts = $accounts | Where-Object { $_.Enabled }
Write-Host "  本地账户总数: $($accounts.Count)"
Write-Host "  已启用账户: $($enabledAccounts.Count)"

$adminGroup = Get-LocalGroupMember -Group "Administrators" -ErrorAction SilentlyContinue
Write-Host "  管理员组成员: $($adminGroup.Count)"
$adminGroup | ForEach-Object { Write-Host "    $($_.Name) ($($_.ObjectClass))" }

# ========== 导出报告 ==========
Write-Host ""
Write-Host ">>> 生成审计报告" -ForegroundColor Yellow
$reportFile = "$exportDir\audit_report_$(Get-Date -Format 'yyyyMMdd_HHmmss').txt"
$reportContent = @"
综合安全审计报告
生成时间: $reportTime
回溯范围: 最近 $LookbackHours 小时
===============================================
1. 网络连接审计
   总连接: $($conns.Count) | 外部连接: $($foreignConns.Count)
2. DNS缓存审计
   缓存条目: $($dnsCache.Count)
3. 进程审计
   总进程: $($procs.Count) | 未签名: $($unsignedProcs.Count)
4. 防火墙审计
   启用规则: $($fwRules.Count) | 允许入站: $($allowInbound.Count)
5. 代理配置审计
   HTTP_PROXY: $($env:http_proxy)
   HTTPS_PROXY: $($env:https_proxy)
6. 账户审计
   本地账户: $($accounts.Count) | 管理员: $($adminGroup.Count)
===============================================
"@
$reportContent | Out-File -FilePath $reportFile -Encoding UTF8
Write-Host "✅ 报告已保存: $reportFile" -ForegroundColor Green

if ($ExportCSV) {
    $csvFile = "$exportDir\connections_$(Get-Date -Format 'yyyyMMdd_HHmmss').csv"
    $foreignConns | Export-Csv -Path $csvFile -NoTypeInformation -Encoding UTF8
    Write-Host "✅ 连接数据已导出: $csvFile" -ForegroundColor Green
}

Write-Host ""
Write-Host "=============================================" -ForegroundColor Cyan
Write-Host "  审计完成。如有红色警告，请立即处理！" -ForegroundColor Red
Write-Host "=============================================" -ForegroundColor Cyan
```

#### 2.4.2 配置审计要点

| 检查项 | 安全标准 | 风险等级 |
|--------|----------|----------|
| `allow-lan` | 必须为`false`或仅绑定`127.0.0.1` | 🔴 严重 |
| `external-controller` | 必须绑定`127.0.0.1`，设置强密码 | 🔴 严重 |
| `secret` | 必须设置，且不低于16位随机字符 | 🔴 严重 |
| `tls.insecure` | 必须为`false` | 🔴 严重 |
| DNS模式 | 推荐`fake-ip`模式 | 🟡 中等 |
| `ipv6` | 如无特殊需求，建议关闭 | 🟡 中等 |
| 日志级别 | 生产环境使用`info`或`warning` | 🟡 中等 |
| 节点加密 | 优先使用Vmess+TLS或Trojan | 🟢 低 |

---

### 漏洞扫描工具

漏洞扫描是主动发现系统安全隐患的重要手段。本节介绍在代理使用场景中最实用的几类扫描工具和方法。

#### 2.5.1 端口扫描

**Nmap**是最权威的开源端口扫描工具。使用它检测代理服务器或内网设备上的开放端口：

```bash
# 基础端口扫描（检测常见代理端口）
nmap -sV -p 22,80,443,1080,7890,8080,8443,9090,7892,2053,2082,2086,2096,3389,5900 target_ip

# 全端口扫描（1-65535）
nmap -p- -T4 target_ip

# 操作系统检测 + 版本检测
nmap -A -O target_ip

# 检测UDP端口（DNS、VPN常用）
nmap -sU -p 53,1194,500,4500 target_ip
```

**常见代理/网络服务默认端口参考表**：

| 服务 | 端口 | 说明 |
|------|------|------|
| HTTP Proxy | 1080, 3128, 8080 | 传统HTTP代理 |
| SOCKS5 | 1080, 10808 | SOCKS代理 |
| Clash | 7890, 7892, 9090 | Clash默认端口 |
| V2Ray | 10086, 37192 | V2Ray默认端口 |
| Shadowsocks | 8388, 8389 | SS默认端口 |
| OpenVPN | 1194, 443 | VPN端口 |
| WireGuard | 51820 | WireGuard默认 |
| HTTPS | 443, 8443 | 加密Web服务 |
| SSH | 22 | 远程管理 |

#### 2.5.2 弱密码检测

**hydra**是强大的弱密码破解工具，但仅用于授权的安全测试。使用时必须获得目标系统的合法授权。

```bash
# 检测SSH弱密码（需授权）
hydra -l admin -P /usr/share/wordlists/rockyou.txt ssh://target_ip -t 4

# 检测常见管理后台弱口令
hydra -l admin -P /usr/share/wordlists/rockyou.txt http-get://target_ip:8080/manager -t 4

# 针对代理端口的认证检测
hydra -l "" -P /usr/share/wordlists/rockyou.txt proxy://target_ip -m "http-proxy" -t 10
```

#### 2.5.3 配置漏洞扫描

**OWASP ZAP**和**Nikto**是常用的Web安全扫描工具。对于自建代理节点：

```bash
# Nikto - Web服务器漏洞扫描
nikto -h https://target_ip -port 443 - ssl

# 检测代理管理界面的安全性
nikto -h http://target_ip:9090 - Tunings 1  # 排除滑稽的测试
```

**Clash配置文件自动化审计**：

```powershell
# ClashConfigAudit.ps1 - Clash配置漏洞自动化审计
param(
    [string]$ConfigPath = "$env:USERPROFILE\.config\clash\config.yaml"
)

Write-Host "===== Clash 配置安全审计工具 =====" -ForegroundColor Cyan
if (!(Test-Path $ConfigPath)) {
    Write-Host "❌ 配置文件未找到: $ConfigPath" -ForegroundColor Red
    Write-Host "请指定正确的配置文件路径，或将配置文件放置于默认位置" -ForegroundColor Yellow
    return
}

Write-Host "正在审计: $ConfigPath" -ForegroundColor Green
Write-Host ""

$yaml = Get-Content $ConfigPath -Raw -Encoding UTF8
$vulns = @()

# 检测项 1: allow-lan
if ($yaml -match 'allow-lan:\s*true\b') {
    $vulns += [PSCustomObject]@{
        Level = "🔴 严重"
        Category = "网络安全"
        Item = "allow-lan 启用"
        Detail = "允许局域网设备访问你的代理，存在被未授权访问风险"
        Recommendation = "设置为 allow-lan: false 或 bind-address: 127.0.0.1"
    }
} else {
    Write-Host "✅ allow-lan 未启用或已正确限制" -ForegroundColor Green
}

# 检测项 2: external-controller
if ($yaml -match 'external-controller:\s*[^#\r\n]*0\.0\.0\.0') {
    $vulns += [PSCustomObject]@{
        Level = "🔴 严重"
        Category = "访问控制"
        Item = "外部控制器监听0.0.0.0"
        Detail = "控制API在所有网络接口监听，可能被外部网络访问"
        Recommendation = "改为 127.0.0.1:9090 或配置防火墙限制"
    }
}
if ($yaml -notmatch 'external-controller:\s*[^#]*secret:') {
    $vulns += [PSCustomObject]@{
        Level = "🔴 严重"
        Category = "认证安全"
        Item = "secret 未设置"
        Detail = "Clash控制面板无需认证即可访问，攻击者可完全控制代理"
        Recommendation = "添加 secret: <至少16位随机字符> 并重启Clash"
    }
} else {
    $secretMatch = [regex]::Match($yaml, 'secret:\s*["\x27]?([^"\'"\r\n#]+)["\x27]?')
    if ($secretMatch.Success -and $secretMatch.Groups[1].Value.Length -lt 16) {
        $vulns += [PSCustomObject]@{
            Level = "🟡 中等"
            Category = "认证安全"
            Item = "secret 强度不足"
            Detail = "secret长度不足16位，建议使用更长的随机字符串"
            Recommendation = "使用至少16位的随机字符作为secret"
        }
    }
    Write-Host "✅ secret 已正确配置" -ForegroundColor Green
}

# 检测项 3: 不安全的DNS配置
if ($yaml -match 'nameserver:\s*\[\s*[^]]*\b8\.8\.8\.8\b') {
    if ($yaml -notmatch 'fallback:' -and $yaml -notmatch 'fallback-filter:') {
        $vulns += [PSCustomObject]@{
            Level = "🟡 中等"
            Category = "DNS安全"
            Item = "DNS缺少fallback机制"
            Detail = "仅使用Google DNS，当DNS被污染时无备用方案"
            Recommendation = "添加fallback和fallback-filter配置"
        }
    }
}

# 检测项 4: tls.insecure
if ($yaml -match 'tls:\s*insecure:\s*true') {
    $vulns += [PSCustomObject]@{
        Level = "🔴 严重"
        Category = "TLS安全"
        Item = "tls.insecure 启用"
        Detail = "跳过TLS证书验证，易受MITM攻击"
        Recommendation = "设置为 tls.insecure: false"
    }
}

# 检测项 5: 节点配置安全性（Vmess配置）
if ($yaml -match 'type:\s*vmess') {
    $vulns += [PSCustomObject]@{
        Level = "🟡 中等"
        Category = "协议安全"
        Item = "使用Vmess协议"
        Detail = "Vmess协议已被广泛研究，建议逐步迁移至Reality等更安全的协议"
        Recommendation = "考虑将Vmess节点迁移至Reality/VLESS+Vision协议"
    }
}

# 检测项 6: IPv6泄露风险
if ($yaml -notmatch 'ipv6:\s*false') {
    $vulns += [PSCustomObject]@{
        Level = "🟢 信息"
        Category = "隐私保护"
        Item = "IPv6未明确关闭"
        Detail = "IPv6流量可能绕过代理设置，造成IPv6泄露"
        Recommendation = "在配置中添加 ipv6: false 以防止IPv6泄露"
    }
}

# 输出结果
Write-Host ""
if ($vulns.Count -eq 0) {
    Write-Host "✅ 未发现明显配置漏洞" -ForegroundColor Green
} else {
    Write-Host "===== 审计结果: 发现 $($vulns.Count) 个问题 =====" -ForegroundColor $(if ($vulns | Where-Object { $_.Level -eq "🔴 严重" }) { "Red" } else { "Yellow" })
    Write-Host ""
    $vulns | Format-Table -Property Level, Item, Recommendation -AutoSize
    Write-Host "详细分析："
    $vulns | ForEach-Object {
        Write-Host ""
        Write-Host "  [$($_.Level)] $($_.Item)" -ForegroundColor $(if ($_.Level -eq "🔴 严重") { "Red" } elseif ($_.Level -eq "🟡 中等") { "Yellow" } else { "Green" })
        Write-Host "    类别: $($_.Category)"
        Write-Host "    问题: $($_.Detail)"
        Write-Host "    建议: $($_.Recommendation)"
    }
}

# 生成加固建议
Write-Host ""
Write-Host "===== 一键加固建议 =====" -ForegroundColor Cyan
$hardening = @"
# 在 config.yaml 的合适位置添加/修改以下配置：

dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  nameserver:
    - https://1.1.1.1/dns-query
    - https://dns.google/dns-query
  fallback:
    - tls://1.1.1.1
    - tls://dns.google
  fallback-filter:
    geoip: true
    geoip-code: CN
  default-nameserver:
    - https://1.1.1.1/dns-query
  ipv6: false  # 防止IPv6泄露

# external-controller 必须绑定本地地址并设置密码
external-controller: 127.0.0.1:9090
secret: '这里替换为至少16位的随机字符串'

# 如需限制LAN访问
allow-lan: false
bind-address: "*"
"@
Write-Host $hardening -ForegroundColor Gray
Write-Host ""
Write-Host "===== 审计完成 =====" -ForegroundColor Cyan
```

---

### 安全加固指南

安全加固是将系统配置调整至最安全状态的过程。以下从加密算法、安全协议、访问控制三个核心维度提供详细的加固方案。

#### 2.6.1 加密算法升级

**禁用弱加密算法，启用前向加密（PFS）**

前向加密（Perfect Forward Secrecy）确保即使长期密钥泄露，历史通信仍然安全。优先选择支持PFS的加密套件：

| 优先级 | 加密套件 | 说明 |
|--------|----------|------|
| ✅ 最高 | TLS_AES_256_GCM_SHA384 | TLS 1.3标准，AES-256+SHA-384 |
| ✅ 高 | TLS_CHACHA20_POLY1305_SHA256 | TLS 1.3，移动端优先 |
| ⚠️ 中等 | ECDHE-RSA-AES256-GCM-SHA384 | TLS 1.2，支持PFS |
| ❌ 禁用 | RC4, DES, 3DES, MD5 | 已被破解的弱算法 |
| ❌ 禁用 | TLS 1.0, TLS 1.1 | 已废弃，存在协议漏洞 |

**节点协议安全性对比**：

| 协议 | 安全性 | 速度 | 抗审查 | 推荐场景 |
|------|--------|------|--------|----------|
| Reality/VLESS | ⭐⭐⭐⭐⭐ | ⭐⭐⭐⭐⭐ | 极强 | 最推荐，抗封锁首选 |
| Trojan | ⭐⭐⭐⭐ | ⭐⭐⭐⭐ | 强 | 兼容性好，HTTPS伪装 |
| WireGuard | ⭐⭐⭐⭐⭐ | ⭐⭐⭐⭐⭐ | 中等 | 直连，高速 |
| V2Ray (Vmess+TLS) | ⭐⭐⭐ | ⭐⭐⭐ | 中等 | 过渡方案 |
| Shadowsocks (AEAD) | ⭐⭐⭐ | ⭐⭐⭐⭐ | 中等 | 备选 |

#### 2.6.2 安全协议配置

**Clash Meta中Reality协议配置示例**：

```yaml
proxies:
  - name: "Reality节点"
    type: vmess
    server: your-server.com
    port: 443
    uuid: your-uuid-here
    alterId: 0
    cipher: auto
    network: tcp
    tls: true
    udp: true
    # Reality配置（Clash Meta）
    servername: "www.microsoft.com"  # 伪装目标
    reality-opts:
      public-key: "your-public-key"
      short-id: "your-short-id"
    client-fingerprint: chrome  # 模拟Chrome浏览器指纹

proxy-groups:
  - name: "PROXY"
    type: select
    proxies:
      - Reality节点
      - DIRECT
```

**WireGuard安全配置**：

```ini
[Interface]
PrivateKey = <your-private-key>  # 本地私钥，妥善保管
Address = 10.0.0.2/32
DNS = 1.1.1.1
MTU = 1420

[Peer]
PublicKey = <server-public-key>  # 服务器公钥
AllowedIPs = 0.0.0.0/0, ::/0   # 全流量代理
Endpoint = your-server.com:51820
PersistentKeepalive = 25         # 保持连接，防止NAT超时
```

#### 2.6.3 访问控制策略

**分级访问控制矩阵**：

| 控制层面 | 安全措施 | 实施方法 |
|----------|----------|----------|
| 网络层 | 防火墙白名单 | 仅允许指定IP访问管理端口 |
| 应用层 | API认证 | 所有管理接口设置强secret |
| 传输层 | TLS加密 | 所有流量强制HTTPS/TLS |
| 系统层 | 最小权限 | Clash进程使用普通用户权限运行 |
| 日志层 | 审计日志 | 记录所有管理操作和异常连接 |

**iptables防火墙加固（Linux服务器端）**：

```bash
#!/usr/bin/env bash
# firewall_hardening.sh - Linux服务器防火墙加固

# 清除现有规则
iptables -F
iptables -X
iptables -t nat -F

# 设置默认策略
iptables -P INPUT DROP
iptables -P FORWARD DROP
iptables -P OUTPUT ACCEPT

# 允许本地回环
iptables -A INPUT -i lo -j ACCEPT

# 允许已建立连接
iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT

# 仅允许SSH（限制来源IP）
iptables -A INPUT -p tcp --dport 22 -s YOUR_TRUSTED_IP/32 -j ACCEPT

# 允许代理端口（Clash默认7890，仅本地访问）
iptables -A INPUT -p tcp --dport 7890 -s 127.0.0.1 -j ACCEPT
iptables -A INPUT -p udp --dport 7890 -s 127.0.0.1 -j ACCEPT

# 允许Clash控制API（仅本地）
iptables -A INPUT -p tcp --dport 9090 -s 127.0.0.1 -j ACCEPT

# 允许必要入站（按需）
iptables -A INPUT -p tcp --dport 443 -j ACCEPT   # HTTPS
iptables -A INPUT -p tcp --dport 80 -j ACCEPT     # HTTP
iptables -A INPUT -p udp --dport 51820 -j ACCEPT  # WireGuard

# 记录被丢弃的包（审计）
iptables -A INPUT -m limit --limit 5/min -j LOG --log-prefix "IPTables-DROP: " --log-level 4

# 保存规则
if [ -f /etc/debian_version ]; then
    iptables-save > /etc/iptables/rules.v4
elif [ -f /etc/redhat-release ]; then
    service iptables save
fi

echo "✅ 防火墙规则已加固"
```

---

## 三、综合诊断脚本

### 3.1 一键综合安全诊断

```powershell
# FullSecurityDiagnostic.ps1 - 完整安全诊断工具
param(
    [switch]$Quick,
    [switch]$Deep,
    [string]$OutputPath = "$env:USERPROFILE\Desktop\SecurityDiag"
)

$ErrorActionPreference = "SilentlyContinue"
$startTime = Get-Date

# 颜色定义
function Write-Section($title) {
    Write-Host ""
    Write-Host ("=" * 60) -ForegroundColor Cyan
    Write-Host "  $title" -ForegroundColor Cyan
    Write-Host ("=" * 60) -ForegroundColor Cyan
}

function Write-Subsection($title) {
    Write-Host ""
    Write-Host ("- " * 20) -ForegroundColor Gray
    Write-Host "  $title" -ForegroundColor Yellow
}

function Test-Port($host,$port,$desc) {
    $tcp = New-Object System.Net.Sockets.TcpClient
    $connect = $tcp.BeginConnect($host,$port,$null,$null)
    $wait = $connect.AsyncWaitHandle.WaitOne(1000,$false)
    $result = @{
        Host = $host
        Port = $port
        Description = $desc
        Open = $wait -and $tcp.Connected
        Error = $null
    }
    if (!$wait) { $result.Error = "连接超时" }
    try { $tcp.EndConnect($connect) } catch { if (!$result.Error) { $result.Error = $_.Exception.Message } }
    $tcp.Close()
    return [PSCustomObject]$result
}

# ========== 创建输出目录 ==========
if (!(Test-Path $OutputPath)) { New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null }
$reportFile = "$OutputPath\diagnostic_$(Get-Date -Format 'yyyyMMdd_HHmmss').txt"
$logFile = "$OutputPath\diagnostic_$(Get-Date -Format 'yyyyMMdd_HHmmss').log"
$log = @()

function Add-Log($msg) {
    $log += "$((Get-Date).ToString('HH:mm:ss')) $msg"
    Write-Host $msg
}

# ========== 诊断开始 ==========
Write-Host ""
Write-Host ("#" * 60) -ForegroundColor Magenta
Write-Host "  🔐 综合安全诊断工具 v2.0" -ForegroundColor Magenta
Write-Host "  $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" -ForegroundColor Magenta
Write-Host ("#" * 60) -ForegroundColor Magenta

Add-Log ""
Add-Log ">>> 第1步：基础系统信息收集"
$sysInfo = @{
    ComputerName = $env:COMPUTERNAME
    UserName = $env:USERNAME
    OS = (Get-CimInstance Win32_OperatingSystem).Caption
    OSBuild = (Get-CimInstance Win32_OperatingSystem).BuildNumber
    PowerShellVersion = $PSVersionTable.PSVersion.ToString()
    CLICount = (Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue).Count
}
$sysInfo.GetEnumerator() | ForEach-Object { Add-Log "  $($_.Key): $($_.Value)" }

Add-Log ""
Add-Log ">>> 第2步：网络连接态势感知"
$allConns = Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue
$foreignConns = $allConns | Where-Object { 
    $_.RemoteAddress -notmatch '^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|127\.|::1|fe80)' -and
    $_.RemoteAddress -notmatch '^255' 
}
Add-Log "  活跃连接总数: $($allConns.Count)"
Add-Log "  外部连接数: $($foreignConns.Count)"

# ========== 第3步：代理配置检查 ==========
Add-Log ""
Add-Log ">>> 第3步：代理配置深度扫描"
$proxySettings = [System.Net.WebProxy]::GetDefaultProxy()
$envProxy = [Environment]::GetEnvironmentVariable("http_proxy","Process")
$envHttpsProxy = [Environment]::GetEnvironmentVariable("https_proxy","Process")
Add-Log "  系统代理: $($proxySettings.Address)"
Add-Log "  HTTP_PROXY环境变量: $($envProxy -or '(未设置)')"
Add-Log "  HTTPS_PROXY环境变量: $($envHttpsProxy -or '(未设置)')"

# Clash进程检查
$clashProcs = Get-Process | Where-Object { $_.Name -match 'clash| Clash|Clash' } -ErrorAction SilentlyContinue
Add-Log "  Clash进程数: $($clashProcs.Count)"
if ($clashProcs) {
    $clashProcs | ForEach-Object { Add-Log "    PID=$($_.Id) Name=$($_.ProcessName) Mem=$([Math]::Round($_.WorkingSet64/1MB,1))MB" }
}

# ========== 第4步：DNS泄露测试 ==========
Add-Log ""
Add-Log ">>> 第4步：DNS泄露检测"
$dnsTest = @(
    @{Domain="github.com"; ExpectedIP="140.82"},
    @{Domain="cloudflare.com"; ExpectedIP="104.16"},
    @{Domain="google.com"; ExpectedIP="142.250"}
)
foreach ($test in $dnsTest) {
    $result = Resolve-DnsName $test.Domain -Type A -ErrorAction SilentlyContinue | Select-Object -First 1
    $resolved = $result | Select-Object -ExpandProperty IPAddress -ErrorAction SilentlyContinue
    $matched = if ($resolved -and $resolved.StartsWith($test.ExpectedIP)) { "✅" } else { "⚠️" }
    Add-Log "  $matched $($test.Domain) -> $resolved (期望: $($test.ExpectedIP)*)"
}

# ========== 第5步：端口安全扫描 ==========
Add-Log ""
Add-Log ">>> 第5步：关键端口安全扫描"
$ports = @(
    @{Port=22; Name="SSH"; Risk="高危"},
    @{Port=23; Name="Telnet"; Risk="极高危"},
    @{Port=3389; Name="RDP"; Risk="高危"},
    @{Port=445; Name="SMB"; Risk="高危"},
    @{Port=1433; Name="MSSQL"; Risk="高危"},
    @{Port=3306; Name="MySQL"; Risk="高危"},
    @{Port=5432; Name="PostgreSQL"; Risk="高危"},
    @{Port=6379; Name="Redis"; Risk="高危"},
    @{Port=27017; Name="MongoDB"; Risk="高危"},
    @{Port=1080; Name="SOCKS"; Risk="中危"},
    @{Port=7890; Name="Clash"; Risk="低危"},
    @{Port=9090; Name="ClashAPI"; Risk="中危"}
)
$portResults = @()
foreach ($p in $ports) {
    $r = Test-Port "127.0.0.1" $p.Port "$($p.Name)本地端口"
    if ($r.Open) {
        Add-Log "  🔴 [$($p.Risk)] $($p.Name) 端口 $($p.Port) 开放于本地"
        $portResults += $r
    }
}
if ($portResults.Count -eq 0) {
    Add-Log "  ✅ 未检测到高危本地端口开放"
}

# ========== 第6步：证书链验证 ==========
Add-Log ""
Add-Log ">>> 第6步：关键网站证书链验证"
$testSites = @("github.com", "cloudflare.com", "google.com", "apple.com")
foreach ($site in $testSites) {
    try {
        $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]([System.Net.Security.SslStream]::new(
            ([System.Net.Sockets.TcpClient]::new($site, 443)).GetStream()
        ).SslCertificate)
        $daysLeft = ([DateTime]$cert.NotAfter - (Get-Date)).Days
        $status = if ($daysLeft -gt 30) { "✅" } elseif ($daysLeft -gt 0) { "⚠️" } else { "🔴" }
        Add-Log "  $status $site - 到期: $($cert.NotAfter.ToString('yyyy-MM-dd')) ($daysLeft天)"
    } catch {
        Add-Log "  ❌ $site - 证书检查失败: $($_.Exception.Message.Substring(0, [Math]::Min(50, $_.Exception.Message.Length)))"
    }
}

# ========== 第7步：系统安全基线检查 ==========
Add-Log ""
Add-Log ">>> 第7步：系统安全基线"
# Windows Defender状态
try {
    $defenderStatus = Get-MpComputerStatus -ErrorAction Stop
    $realTime = if ($defenderStatus.RealTimeProtectionEnabled) { "✅ 启用" } else { "⚠️ 未启用" }
    Add-Log "  Windows Defender实时保护: $realTime"
} catch {
    Add-Log "  Windows Defender: ⚠️ 无法获取状态"
}

# 防火墙状态
$fwProfiles = Get-NetFirewallProfile
foreach ($profile in $fwProfiles) {
    $status = if ($profile.Enabled) { "✅" } else { "⚠️" }
    Add-Log "  $($profile.Name)防火墙: $status"
}

# UAC状态
$uac = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -ErrorAction SilentlyContinue
$uacStatus = if ($uac.EnableLUA -eq 1) { "✅ 启用" } else { "⚠️ 未启用" }
Add-Log "  UAC: $uacStatus"

# ========== 第8步：代理速度测试 ==========
Add-Log ""
Add-Log ">>> 第8步：代理速度基准测试"
$speedTests = @(
    @{Name="Cloudflare"; URL="https://cloudflare.com/cdn-cgi/trace"},
    @{Name="Google"; URL="https://www.google.com"},
    @{Name="GitHub"; URL="https://api.github.com/zen"}
)
foreach ($test in $speedTests) {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        $null = Invoke-WebRequest -Uri $test.URL -TimeoutSec 10 -UseBasicParsing -ErrorAction Stop
        $sw.Stop()
        $ms = $sw.ElapsedMilliseconds
        $perf = if ($ms -lt 200) { "✅ 优秀" } elseif ($ms -lt 500) { "🟡 良好" } else { "⚠️ 较慢" }
        Add-Log "  $perf $($test.Name) 延迟: ${ms}ms"
    } catch {
        $sw.Stop()
        Add-Log "  ❌ $($test.Name) 请求失败"
    }
}

# ========== 生成诊断报告 ==========
$elapsed = (Get-Date) - $startTime
Add-Log ""
Add-Log "===== 诊断完成 ====="
Add-Log "用时: $($elapsed.TotalSeconds.ToString('F1'))秒"
Add-Log "报告: $reportFile"

# 保存报告
$log | Out-File -FilePath $reportFile -Encoding UTF8
Add-Log "✅ 报告已保存"

# 风险评分
$risks = @()
if ($foreignConns.Count -gt 50) { $risks += "高连接数" }
if ($portResults | Where-Object { $_.Port -in @(22,3389,445,1433,3306) }) { $risks += "高危端口开放" }
if (!$envHttpsProxy) { $risks += "未配置HTTPS代理" }

Write-Host ""
if ($risks.Count -eq 0) {
    Write-Host "✅ 综合评估: 安全状态良好" -ForegroundColor Green
} else {
    Write-Host "⚠️ 综合评估: 发现 $($risks.Count) 项风险" -ForegroundColor Yellow
    $risks | ForEach-Object { Write-Host "  - $_" -ForegroundColor Yellow }
}
```

---

## 四、推荐工具链

### 4.1 必备安全工具

| 工具 | 用途 | 平台 | 获取 |
|------|------|------|------|
| Clash for Windows | 主代理客户端 | Windows | [官网下载](https://clash-for-windows.net) |
| ClashX Pro | macOS代理客户端 | macOS | App Store |
| Clash for Android | 安卓代理客户端 | Android | Google Play / F-Droid |
| Stash | iOS代理客户端 | iOS | App Store |
| OpenClash | OpenWrt代理 | OpenWrt | GitHub |
| Wireshark | 网络协议分析 | 全平台 | wireshark.org |
| Nmap | 端口扫描 | 全平台 | nmap.org |
| 1.1.1.1 | DNS客户端 | 全平台 | cloudflare.com/1.1.1.1 |

### 4.2 DNS安全工具

| 工具 | 功能 | 链接 |
|------|------|------|
| 1.1.1.1 App | DNS加密+快速连接 | [官网](https://1.1.1.1) |
| NextDNS | 可定制DNS过滤 | [官网](https://nextdns.io) |
| AdGuard DNS | 去广告+安全DNS | [官网](https://adguard.com/adguard-dns) |
| Quad9 | 安全导向DNS | [官网](https://quad9.net) |

---

## 五、推广资源

### 🔗 VIP会员服务

> 🌐 **[ClashVIP](https://clashvip.net)** — 专业节点服务商
>
> 高速稳定 · 全协议支持 · 24h在线客服 · 节点持续维护
>
> 节点特色：Netflex / Disney+ / HBO / YouTube Premium 解锁
>
> 流量规格：100-200Mbps · 50-150MB · >200MB

| 套餐类型 | 流量 | 价格 | 特色 |
|----------|------|------|------|
| 月付基础 | 50GB | ¥20/月 | 普通线路 |
| 月付高级 | 150GB | ¥40/月 | 高级线路 |
| 月付尊享 | 500GB | ¥80/月 | 尊享专线 |
| 季付优惠 | 150GB/月 | ¥100/季 | 高级线路 |

> 💡 **ClashVIP** — 不限速 · 不限设备 · 原生IP · 支持Trojan/VLESS Reality协议

> 🌐 **[nav.clashvip.net](https://nav.clashvip.net)** — 节点导航 · 订阅管理 · 实用教程

> 🌐 **[VPSVIP](https://vpsvip.net)** — 独享带宽 · 原生IP · 高性能VPS推荐

---

### 🌐 社区与文档

> 🌐 **[clashhub.net](https://clashhub.net)** — 社区资源 · 节点分享 · 技术交流

> 🌐 **[bbs.clashhub.net](https://bbs.clashhub.net)** — 论坛社区 · 使用讨论 · 疑难解答

> 🌐 **[clash-for-windows.net](https://clash-for-windows.net)** — CFW官方下载 · 版本更新

---

### 📱 客户端下载

| 客户端 | 平台 | 下载地址 |
|--------|------|----------|
| Clash for Windows | Windows | [clash-for-windows.net](https://clash-for-windows.net) |
| ClashX | macOS | App Store |
| Clash for Android | Android | Google Play / APK下载 |
| Stash | iOS (Surge/Shadowrocket格式) | App Store |
| OpenClash | OpenWrt路由器 | GitHub |

---

## 六、常见问题速查

### Q1: 节点延迟正常但无法打开网页？
**排查步骤**：
1. 检查是否DNS泄露 → 访问 [ipleak.net](https://ipleak.net) 检测
2. 检查`allow-lan`设置 → 确认未暴露在公网
3. 尝试切换DNS为`https://1.1.1.1/dns-query`
4. 重启Clash并清除日志

### Q2: 代理连接后速度很慢？
**优化方案**：
1. 切换至延迟更低的节点
2. 启用`enhanced-mode: fake-ip`
3. 检查是否开启了IPv6（建议关闭）
4. 调整MTU值：`clash mtu: 1500`
5. 尝试不同的`interface-name`

### Q3: 如何判断节点是否被污染？
**检测方法**：
1. 使用`nslookup`对比本地和远程DNS解析结果
2. 观察Clash日志中的异常TLS握手错误
3. 使用Wireshark抓包分析TLS握手过程
4. 对比访问同一网站不同节点的结果一致性

### Q4: Clash配置中的secret是什么？
**说明**：`secret`是Clash控制面板的访问密码，用于保护`external-controller`API接口不被未授权访问。强烈建议设置至少16位的随机字符。

### Q5: 如何彻底关闭代理的所有网络泄露？
**加固步骤**：
1. 启用TUN模式（`tun.enable: true`）
2. 设置`auto-route: true`和`auto-detect-interface: true`
3. 配置`dns-hijack`拦截所有DNS请求
4. 启用`ipv6: false`
5. 使用`fake-ip`模式处理DNS查询
6. 定期运行本指南中的安全诊断脚本

---

## 七、法律声明

```
┌─────────────────────────────────────────────────────┐
│                                                     │
│  ⚠️  重要法律声明                                     │
│                                                     │
│  本文档仅供技术学习与安全研究参考使用。                    │
│  请勿将本项目内容用于任何违法活动。                        │
│  使用者需遵守当地法律法规，自行承担全部风险。                │
│  本项目维护者不对任何滥用行为承担法律责任。                  │
│                                                     │
│  最后更新: 2026-08-20                                │
│                                                     │
└─────────────────────────────────────────────────────┘
```

---

*本文档由安全研究团队维护 · 参考来源：IETF RFC、OWASP、CISA、Cloudflare Research*
