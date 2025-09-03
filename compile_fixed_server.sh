#!/bin/bash

echo "=== 编译修复后的安全聊天服务器 ==="
echo "修复内容:"
echo "1. SSL双向通信问题"
echo "2. 内存双重释放问题" 
echo "3. 连接稳定性问题"
echo ""

# 编译服务器
echo "正在编译服务器..."
g++ -std=c++17 -O2 -g -o server_fixed server.cpp \
    -I. -ISecureChatClient \
    -lssl -lcrypto -lsqlite3 -lpthread \
    -DOPENSSL_API_COMPAT=0x10100000L \
    -fsanitize=address -fno-omit-frame-pointer

if [ $? -eq 0 ]; then
    echo "✅ 服务器编译成功！"
else
    echo "❌ 服务器编译失败！"
    exit 1
fi

echo ""
echo "=== 编译完成 ==="
echo "可执行文件: ./server_fixed"
echo ""
echo "运行服务器: ./server_fixed"
echo ""
echo "修复说明:"
echo "- 使用SafeCleanupSSL统一管理SSL对象清理"
echo "- 添加AddressSanitizer检测内存错误"
echo "- 改进连接状态检测"
echo "- 修复所有SSL重复释放问题"
echo ""
