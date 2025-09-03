@echo off
echo 正在编译修复后的SSL通信代码...

echo.
echo === 编译服务器端 ===
cd /d "%~dp0"
g++ -std=c++17 -O2 -o server_fixed server.cpp ^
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
echo 服务器可执行文件: server_fixed.exe
echo 客户端可执行文件: SecureChatClient\release\SecureChatClient.exe
echo.
echo 修复说明:
echo 1. 统一了服务器和客户端的TLS版本为1.2+
echo 2. 临时禁用了客户端证书验证以排除证书问题
echo 3. 添加了详细的SSL错误调试信息
echo 4. 改进了SSL连接状态检测
echo.
pause
