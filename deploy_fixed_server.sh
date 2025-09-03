#!/bin/bash

echo "部署修复后的安全聊天服务器..."

# 停止旧的服务器进程
echo "停止旧的服务器进程..."
pkill -f server
pkill -f server_fixed
pkill -f server_memory_fixed
sleep 2

# 编译新的服务器
echo "编译修复后的服务器..."
g++ -std=c++17 -O2 -o server_memory_fixed server.cpp \
    -I. -ISecureChatClient \
    -lssl -lcrypto -lsqlite3 -lpthread \
    -DOPENSSL_API_COMPAT=0x10100000L

if [ $? -ne 0 ]; then
    echo "编译失败！"
    exit 1
fi

echo "编译成功！"

# 备份旧的数据库（如果存在）
if [ -f "chat_server.db" ]; then
    cp chat_server.db "chat_server.db.backup.$(date +%Y%m%d_%H%M%S)"
    echo "数据库已备份"
fi

# 设置权限
chmod +x server_memory_fixed

echo ""
echo "=== 修复内容总结 ==="
echo "✅ SSL双向通信问题已修复"
echo "✅ Double free内存错误已修复" 
echo "✅ 连接清理逻辑已优化"
echo "✅ SSL错误处理已改进"
echo "✅ 增加了详细的调试信息"
echo ""
echo "=== 启动服务器 ==="
echo "运行: ./server_memory_fixed"
echo "或者在后台运行: nohup ./server_memory_fixed > server.log 2>&1 &"
echo ""
echo "=== 监控日志 ==="
echo "查看实时日志: tail -f server.log"
echo "查看错误: grep -i error server.log"
echo ""

# 询问是否立即启动
read -p "是否立即启动服务器？(y/N): " -n 1 -r
echo
if [[ $REPLY =~ ^[Yy]$ ]]; then
    echo "启动服务器..."
    nohup ./server_memory_fixed > server.log 2>&1 &
    echo "服务器已在后台启动，PID: $!"
    echo "查看日志: tail -f server.log"
else
    echo "服务器已准备就绪，手动启动: ./server_memory_fixed"
fi
