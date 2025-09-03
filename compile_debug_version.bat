@echo off
echo === 编译调试版本（修复TLS版本问题和连接断开问题）===
echo.

echo 修复内容：
echo 1. TLS版本兼容性问题（服务器和客户端都支持TLS 1.0+）
echo 2. SSL错误处理改进（不会因SSL错误立即断开）
echo 3. 详细的连接调试信息
echo 4. 内存双重释放问题修复
echo.

echo === 编译服务器端 ===
cd /d "%~dp0"
g++ -std=c++17 -O2 -g -o server_debug server.cpp ^
    -I. -ISecureChatClient ^
    -lssl -lcrypto -lsqlite3 -lpthread ^
    -DOPENSSL_API_COMPAT=0x10100000L

if %ERRORLEVEL% NEQ 0 (
    echo 服务器编译失败！
    pause
    exit /b 1
)

echo 服务器编译成功！

echo.
echo === 编译客户端 ===
cd SecureChatClient
qmake SecureChatClient.pro
if %ERRORLEVEL% NEQ 0 (
    echo qmake失败！
    pause
    exit /b 1
)

mingw32-make release
if %ERRORLEVEL% NEQ 0 (
    echo 客户端编译失败！
    pause
    exit /b 1
)

echo 客户端编译成功！

echo.
echo === 编译完成 ===
echo 服务器可执行文件: server_debug.exe
echo 客户端可执行文件: SecureChatClient\release\SecureChatClient.exe
echo.
echo 调试版本特性：
echo - TLS 1.0+ 兼容性支持
echo - 详细的连接状态调试信息
echo - SSL错误容错处理
echo - 内存安全改进
echo.
echo 运行服务器: server_debug.exe
echo 运行客户端: SecureChatClient\release\SecureChatClient.exe
echo.
pause
