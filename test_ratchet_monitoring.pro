QT += core network sql
QT -= gui

CONFIG += c++17 console
CONFIG -= app_bundle

TARGET = test_ratchet_monitoring

SOURCES += \
    test_ratchet_monitoring.cpp \
    chat_client.cpp \
    crypto.cpp \
    pqcrypto.cpp \
    safe_hybrid_crypto_adapter.cpp \
    pqxdh_protocol.cpp \
    secure_memory.cpp \
    security_audit_logger.cpp \
    protocol_manager.cpp \
    performance_optimizer.cpp

HEADERS += \
    chat_client.h \
    crypto.h \
    pqcrypto.h \
    safe_hybrid_crypto_adapter.h \
    pqxdh_protocol.h \
    secure_memory.h \
    security_audit_logger.h \
    protocol_manager.h \
    performance_optimizer.h

# Windows平台库配置
win32 {
    INCLUDEPATH += "C:/msys64/mingw64/include"
    LIBS += -L"C:/msys64/mingw64/lib"
    LIBS += -lssl -lcrypto -loqs -lws2_32 -lcrypt32 -luser32 -lgdi32 -lcomdlg32 -lole32
    QMAKE_LFLAGS += -static
}
