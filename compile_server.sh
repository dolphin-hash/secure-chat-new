#!/bin/bash

# 编译SecureChat服务器
# 确保包含所有必要的源文件

echo "正在编译SecureChat服务器..."

# 设置编译选项
CXX_FLAGS="-std=c++17 -O2 -Wall -Wextra -pthread"
INCLUDE_DIRS="-I/usr/include/openssl -ISecureChatClient"
LIB_DIRS="-L/usr/lib64 -L/usr/local/lib64"
LIBRARIES="-lssl -lcrypto -lsqlite3 -loqs"

# 源文件列表
SOURCE_FILES="server.cpp \
SecureChatClient/crypto.cpp \
SecureChatClient/secure_login_manager.cpp \
SecureChatClient/secure_memory.cpp \
SecureChatClient/secure_random.cpp \
SecureChatClient/security_audit_logger.cpp \
SecureChatClient/pqcrypto.cpp"

# 输出文件
OUTPUT="chat_server"

# 执行编译
g++ $CXX_FLAGS $INCLUDE_DIRS $SOURCE_FILES $LIB_DIRS $LIBRARIES -o $OUTPUT

if [ $? -eq 0 ]; then
    echo "编译成功！服务器可执行文件：$OUTPUT"
    echo ""
    echo "运行服务器："
    echo "./$OUTPUT"
else
    echo "编译失败！"
    exit 1
fi
