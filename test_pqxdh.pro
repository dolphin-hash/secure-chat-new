QT += core network sql
QT -= gui

CONFIG += c++17 console
CONFIG -= app_bundle

TARGET = test_pqxdh

SOURCES += test_pqxdh.cpp \
           crypto.cpp \
           pqcrypto.cpp \
           pqxdh_protocol.cpp

HEADERS += crypto.h \
           pqcrypto.h \
           pqxdh_protocol.h

# Windows平台链接配置
win32 {
    INCLUDEPATH += "C:/msys64/mingw64/include"
    LIBS += -L"C:/msys64/mingw64/lib"
    LIBS += -lssl \
            -lcrypto \
            -loqs \
            -lws2_32 \
            -lcrypt32 \
            -luser32 \
            -lgdi32 \
            -lcomdlg32 \
            -lole32
    
    # 使用静态链接
    QMAKE_LFLAGS += -static
}

# 默认部署规则
qnx: target.path = /tmp/$${TARGET}/bin
else: unix:!android: target.path = /opt/$${TARGET}/bin
!isEmpty(target.path): INSTALLS += target
