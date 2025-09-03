@echo off
echo 正在编译修复double free问题的服务器代码...

echo.
echo === 编译服务器端 (修复版本) ===
cd /d "%~dp0"
g++ -std=c++17 -O2 -o server_memory_fixed server.cpp ^
    -I. -ISecureChatClient ^
    -lssl -lcrypto -lsqlite3 -lpthread ^
    -DOPENSSL_API_COMPAT=0x10100000L ^
    -fsanitize=address -g

if %ERRORLEVEL% NEQ 0 (
    echo 服务器编译失败！
    pause
    exit /b 1
)

echo 服务器编译成功！

echo.
echo === 修复内容 ===
echo 1. 修复了double free问题 - 避免SSL对象被多次释放
echo 2. 改进了连接清理逻辑 - 心跳检测和HandleClient不会重复清理
echo 3. 增强了SSL错误处理 - 更详细的错误信息
echo 4. 添加了AddressSanitizer以检测内存问题
echo.
echo === 使用说明 ===
echo 1. 先停止旧的服务器进程
echo 2. 运行新的服务器: ./server_memory_fixed
echo 3. 观察是否还有double free错误
echo.
pause
