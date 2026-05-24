# 高性能 DNS 服务器

基于 Rust + Tokio 实现的高性能 DNS 服务器，支持 UDP/TCP 查询、递归解析、LRU 缓存和 Prometheus 监控。

## 功能特性

- **多协议支持**: 同时支持 UDP 和 TCP DNS 查询
- **DNS over HTTPS (DoH)**: 支持通过 HTTPS 发送 DNS 查询，增强隐私保护
- **递归查询**: 自动转发到上游 DNS 服务器进行递归解析
- **LRU 缓存**: 高效的 LRU 缓存机制，提升查询性能
- **Prometheus 监控**: 内置 HTTP 接口，暴露查询延迟、缓存命中率等指标
- **命令行工具**: 提供完整的 CLI 工具用于管理服务器和查询状态
- **配置文件**: 支持 TOML 配置文件自定义各项参数
- **安全验证**: DNS 响应验证机制，防止缓存污染

## 项目结构

```
.
├── crates/
│   ├── dns-protocol/    # DNS 协议解析库
│   ├── dns-server/      # 核心 DNS 服务器
│   └── dns-cli/         # 命令行管理工具
├── config.toml          # 配置文件
└── Cargo.toml           # 工作区配置
```

## 快速开始

### 编译

```bash
# 编译所有组件
cargo build --release

# 或者分别编译
cargo build --release -p dns-server
cargo build --release -p dns-cli
```

### 启动 DNS 服务器

```bash
# 使用默认配置启动（需要管理员权限监听 53 端口）
cargo run --release -p dns-server

# 或使用自定义配置
cargo run --release -p dns-server -- --config config.toml
```

### 命令行工具使用

```bash
# 查看服务器状态
cargo run --release -p dns-cli -- status

# 查询缓存统计
cargo run --release -p dns-cli -- cache-stats

# 执行 DNS 查询
cargo run --release -p dns-cli -- query example.com --type A

# 查看 Prometheus 指标
cargo run --release -p dns-cli -- metrics

# 启动服务器
cargo run --release -p dns-cli -- start --config config.toml
```

## 配置说明

`config.toml` 配置项说明：

```toml
# DNS 服务器监听地址
listen_addr = "0.0.0.0:53"

# Prometheus 指标服务地址
metrics_addr = "127.0.0.1:9153"

# 上游 DNS 服务器列表
upstream_dns = [
    "8.8.8.8:53",    # Google DNS
    "8.8.4.4:53",    # Google DNS
    "1.1.1.1:53",    # Cloudflare DNS
]

# LRU 缓存大小（条目数）
cache_size = 10000
```

## 监控指标

访问 `http://localhost:9153/metrics` 查看 Prometheus 格式指标：

- `dns_queries_total`: 总查询数
- `dns_queries_udp_total`: UDP 查询数
- `dns_queries_tcp_total`: TCP 查询数
- `dns_cache_hits_total`: 缓存命中次数
- `dns_cache_misses_total`: 缓存未命中次数
- `dns_query_duration_seconds`: 查询延迟直方图
- `dns_upstream_queries_total`: 上游查询次数
- `dns_upstream_errors_total`: 上游查询错误次数
- `dns_cache_size`: 当前缓存条目数

Prometheus 配置示例：

```yaml
scrape_configs:
  - job_name: 'dns-server'
    static_configs:
      - targets: ['localhost:9153']
```

## 性能优化

- **异步 IO**: 使用 Tokio 异步运行时处理并发连接
- **LRU 缓存**: 基于 lru  crate 实现高效缓存策略
- **零拷贝**: 协议解析过程中尽可能减少内存拷贝
- **并发处理**: 每个请求独立协程处理，高并发场景下性能优异

## 支持的 DNS 记录类型

- A (IPv4 地址)
- AAAA (IPv6 地址)
- CNAME (规范名称)
- NS (域名服务器)
- MX (邮件交换)
- TXT (文本)
- PTR (指针)
- SOA (起始授权)
- SRV (服务定位)

## 测试

```bash
# 使用 dig 测试 UDP 查询
dig @127.0.0.1 example.com

# 使用 dig 测试 TCP 查询
dig @127.0.0.1 example.com +tcp

# 使用 nslookup 测试
nslookup example.com 127.0.0.1
```

## 许可证

MIT
