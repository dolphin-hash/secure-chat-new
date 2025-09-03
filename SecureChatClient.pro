#-------------------------------------------------
# 1. Qt 模块 和 C++ 标准 (来自你的原文件，保持不变)
#-------------------------------------------------
QT += core gui widgets network sql multimedia multimediawidgets

CONFIG += c++17

# You can make your code fail to compile if it uses deprecated APIs.
# In order to do so, uncomment the following line.
#DEFINES += QT_DISABLE_DEPRECATED_BEFORE=0x060000

#-------------------------------------------------
# 2. 项目源文件、头文件和UI文件 (来自你的原文件，保持不变)
#-------------------------------------------------
SOURCES += \
    chat_client.cpp \
    chatmessagewidget.cpp \
    crypto.cpp \
    pqcrypto.cpp \
    safe_hybrid_crypto_adapter.cpp \
    pqxdh_protocol.cpp \
    secure_memory.cpp \
    security_audit_logger.cpp \
    protocol_manager.cpp \
    modern_ui_components.cpp \
    multimedia_manager.cpp \
    performance_optimizer.cpp \
    secure_serializer.cpp \
    secure_login_manager.cpp \
    secure_random.cpp \
    secure_string_utils.cpp \
    database_encryption_manager.cpp \
    key_sync_manager.cpp \
    main.cpp \
    mainwindow.cpp

HEADERS += \
    chat_client.h \
    chatmessagewidget.h \
    crypto.h \
    pqcrypto.h \
    safe_hybrid_crypto_adapter.h \
    pqxdh_protocol.h \
    secure_memory.h \
    security_audit_logger.h \
    protocol_manager.h \
    modern_ui_components.h \
    multimedia_manager.h \
    performance_optimizer.h \
    secure_serializer.h \
    safe_buffer_ops.h \
    secure_login_manager.h \
    secure_random.h \
    secure_string_utils.h \
    database_encryption_manager.h \
    mainwindow.h

FORMS += \
    mainwindow.ui

#-------------------------------------------------
# 3. 翻译文件 (来自你的原文件，保持不变)
#-------------------------------------------------
TRANSLATIONS += \
    SecureChatClient_zh_CN.ts
CONFIG += lrelease
CONFIG += embed_translations

#-------------------------------------------------
# 4. 链接外部库 (这是根据你的json文件新增的核心部分)
#-------------------------------------------------
# 下面的配置只在Windows平台生效，这是一种好的做法
win32 {
    # 添加头文件搜索路径 (来自 c_cpp_properties.json)
    # qmake 会自动处理斜杠，所以用'/'是没问题的
    INCLUDEPATH += "C:/msys64/mingw64/include"

    # 添加库文件搜索路径 (这是推荐的做法)
    LIBS += -L"C:/msys64/mingw64/lib"

    # 添加需要链接的具体库文件 (来自 tasks.json 的 -l 参数)
    # 注意：这里的顺序不那么严格，qmake会处理依赖关系
    # LIBS += -lssl \
    LIBS += -lcrypto \
            -loqs \
            -lws2_32 \
            -lcrypt32 \
            -luser32 \
            -lgdi32 \
            -lcomdlg32 \
            -lole32

    # 添加额外的链接器标志 (来自 tasks.json 的 -static 和 -mwindows)
    QMAKE_LFLAGS += -static
    # -mwindows 标志通常qmake会自动为GUI应用添加，但显式写上可以确保行为一致
    QMAKE_LFLAGS += -mwindows
}


#-------------------------------------------------
# 5. 部署规则 (来自你的原文件，保持不变)
#-------------------------------------------------
# Default rules for deployment.
qnx: target.path = /tmp/$${TARGET}/bin
else: unix:!android: target.path = /opt/$${TARGET}/bin
!isEmpty(target.path): INSTALLS += target
