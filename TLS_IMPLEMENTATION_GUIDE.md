# SecureChat TLS实现指南

## 概述
本指南描述了如何将SecureChat从普通TCP通信升级为TLS加密通信，使用dolphinenc.me域名的SSL证书。

## 实现的功能

### 服务器端 (server.cpp)
1. **SSL/TLS支持**
   - 使用OpenSSL库实现TLS服务器
   - 支持TLS 1.2及以上版本
   - 自动加载Let's Encrypt证书

2. **证书配置**
   - 证书文件路径：`/etc/letsencrypt/live/dolphinenc.me/fullchain.pem`
   - 私钥文件路径：`/etc/letsencrypt/live/dolphinenc.me/privkey.pem`
   - 自动验证私钥与证书匹配

3. **安全连接管理**
   - SSL握手处理
   - 加密数据包收发
   - SSL连接状态监控
   - 优雅的SSL连接清理

### 客户端 (SecureChatClient)
1. **Qt SSL支持**
   - 使用QSslSocket替代QTcpSocket
   - 支持证书验证
   - 自动SSL错误处理

2. **证书验证**
   - 验证服务器证书
   - 主机名验证（dolphinenc.me）
   - 处理Let's Encrypt证书链

3. **连接安全**
   - 强制TLS 1.2+
   - 证书错误处理
   - SSL连接状态显示

## 部署步骤

### 1. 服务器部署（Linux/CentOS）
```bash
# 1. 确保SSL证书存在
sudo ls -la /etc/letsencrypt/live/dolphinenc.me/

# 2. 编译服务器
./compile_server.sh

# 3. 运行服务器（需要root权限访问证书文件）
sudo ./chat_server
```

### 2. 客户端部署（Windows）
```batch
# 1. 编译客户端
cd SecureChatClient
qmake SecureChatClient.pro
mingw32-make

# 2. 运行客户端
./SecureChatClient.exe
```

### 3. 连接配置
- 服务器地址：`dolphinenc.me`
- 端口：`8889`（默认）
- 协议：TLS 1.2+

## 安全特性

### 传输层安全
1. **加密协议**：TLS 1.2/1.3
2. **证书验证**：完整的证书链验证
3. **主机名验证**：防止中间人攻击
4. **密码套件**：使用强加密算法

### 应用层安全
1. **端到端加密**：保持原有的消息加密
2. **身份验证**：RSA/ECDH密钥交换
3. **抗量子加密**：PQXDH协议支持

## 错误处理

### 服务器端错误
- SSL初始化失败：检查证书文件权限
- 证书加载失败：验证证书文件完整性
- SSL握手失败：检查客户端TLS版本

### 客户端错误
- 证书验证失败：检查系统时间和根证书
- 主机名不匹配：确认连接到正确的域名
- SSL连接超时：检查网络连接和防火墙

## 测试验证

### 1. 编译测试
```bash
# Linux服务器
./test_tls_compilation.sh

# Windows客户端
test_tls_compilation.bat
```

### 2. 连接测试
1. 启动服务器并观察SSL初始化日志
2. 启动客户端并连接到dolphinenc.me:8889
3. 验证SSL握手成功消息
4. 测试消息收发功能

### 3. 证书验证测试
```bash
# 使用OpenSSL验证服务器证书
openssl s_client -connect dolphinenc.me:8889 -verify_return_error
```

## 故障排除

### 常见问题
1. **证书权限问题**
   ```bash
   sudo chown root:ssl-cert /etc/letsencrypt/live/dolphinenc.me/*
   sudo chmod 640 /etc/letsencrypt/live/dolphinenc.me/privkey.pem
   ```

2. **防火墙配置**
   ```bash
   sudo firewall-cmd --permanent --add-port=8889/tcp
   sudo firewall-cmd --reload
   ```

3. **证书更新**
   ```bash
   # Let's Encrypt证书自动更新
   sudo certbot renew --dry-run
   ```

## 性能考虑
1. **SSL握手开销**：初始连接时间增加约100-200ms
2. **加密开销**：CPU使用率增加约5-10%
3. **内存使用**：每个连接额外约10KB内存

## 兼容性
- **服务器**：Linux (CentOS 7+), OpenSSL 1.1.1+
- **客户端**：Windows 10+, Qt 5.15+
- **协议**：向后兼容（可配置禁用TLS）

## 安全建议
1. 定期更新SSL证书
2. 监控证书过期时间
3. 定期更新OpenSSL库
4. 启用SSL/TLS日志记录
5. 定期安全审计
