TEMPLATE = app
CONFIG += console c++17
CONFIG -= app_bundle
CONFIG -= qt

TARGET = test_dh_sync

SOURCES += \
    test_dh_sync.cpp \
    pqxdh_protocol.cpp \
    crypto.cpp \
    pqcrypto.cpp

HEADERS += \
    pqxdh_protocol.h \
    crypto.h \
    pqcrypto.h

# OpenSSL 库
win32 {
    LIBS += -LC:/msys64/mingw64/lib -lssl -lcrypto -lws2_32
    INCLUDEPATH += C:/msys64/mingw64/include
}

# liboqs 库 (后量子密码学)
LIBS += -LC:/msys64/mingw64/lib -loqs

# 编译器标志
QMAKE_CXXFLAGS += -Wall -Wextra -O2

# 输出目录
DESTDIR = .
