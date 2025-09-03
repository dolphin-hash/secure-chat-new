TEMPLATE = app
CONFIG += console c++17
CONFIG -= app_bundle
CONFIG -= qt

TARGET = test_full_double_ratchet

SOURCES += \
    test_full_double_ratchet.cpp \
    pqxdh_protocol.cpp \
    pqcrypto.cpp \
    safe_hybrid_crypto_adapter.cpp \
    crypto.cpp

HEADERS += \
    pqxdh_protocol.h \
    pqcrypto.h \
    safe_hybrid_crypto_adapter.h \
    crypto.h

# 链接库
LIBS += -lssl -lcrypto -loqs -lws2_32 -lcrypt32 -luser32 -lgdi32 -lcomdlg32 -lole32

# 包含路径
INCLUDEPATH += C:/msys64/mingw64/include

# 库路径
LIBPATH += C:/msys64/mingw64/lib

# 编译器标志
QMAKE_CXXFLAGS += -Wall -Wextra -std=c++17

# Windows特定设置
win32 {
    CONFIG += staticlib
    QMAKE_LFLAGS += -static -static-libgcc -static-libstdc++
}
