// database_encryption_manager.cpp - 数据库加密管理器实现
#include "database_encryption_manager.h"
#include <QStandardPaths>
#include <QDir>
#include <QFile>
#include <QJsonDocument>
#include <QJsonObject>
#include <QCryptographicHash>
#include <QSqlQuery>
#include <QSqlError>
#include <QDebug>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/kdf.h>
// 文件权限设置所需头文件
#ifdef _WIN32
#include <io.h>         // for _chmod
#include <sys/stat.h>   // for _S_IREAD, _S_IWRITE
#else
#include <sys/stat.h>   // for chmod, S_IRUSR, S_IWUSR
#endif

DatabaseEncryptionManager::DatabaseEncryptionManager()
    : initialized_(false)
    , encryption_key_(nullptr)
{
}

DatabaseEncryptionManager::~DatabaseEncryptionManager()
{
    Cleanup();
}

bool DatabaseEncryptionManager::Initialize(const QString& username, const QString& password)
{
    std::lock_guard<std::mutex> lock(mutex_);
    
    if (initialized_) {
        Cleanup();
    }
    
    username_ = username;
    
    // 尝试加载现有的加密参数
    if (!LoadEncryptionParams()) {
        // 如果没有现有参数，生成新的
        key_salt_ = GenerateRandomSalt(SALT_SIZE);
        if (!SaveEncryptionParams()) {
            qDebug() << "Failed to save encryption parameters";
            return false;
        }
    }
    
    // 派生加密密钥
    if (!DeriveEncryptionKey(username, password)) {
        qDebug() << "Failed to derive encryption key";
        return false;
    }
    
    initialized_ = true;
    return true;
}

void DatabaseEncryptionManager::Cleanup()
{
    std::lock_guard<std::mutex> lock(mutex_);
    
    if (encryption_key_) {
        encryption_key_->clear();
        encryption_key_.reset();
    }
    
    key_salt_.clear();
    username_.clear();
    initialized_ = false;
}

QString DatabaseEncryptionManager::EncryptMessage(const QString& plaintext)
{
    std::lock_guard<std::mutex> lock(mutex_);
    
    if (!initialized_ || !encryption_key_) {
        qDebug() << "Encryption manager not initialized";
        return QString(); // 返回空字符串表示加密失败
    }
    
    if (plaintext.isEmpty()) {
        return plaintext;
    }
    
    // 转换为字节数组
    QByteArray plaintextBytes = plaintext.toUtf8();
    std::vector<uint8_t> plaintextVec(plaintextBytes.begin(), plaintextBytes.end());
    
    // 准备加密
    std::vector<uint8_t> keyVec(encryption_key_->data(), encryption_key_->data() + encryption_key_->size());
    std::vector<uint8_t> ciphertext, iv, tag;
    
    if (!EncryptAESGCM(keyVec, plaintextVec, ciphertext, iv, tag)) {
        qDebug() << "Failed to encrypt message";
        return QString(); // 加密失败返回空字符串
    }
    
    // 组合数据：IV(12) + TAG(16) + CIPHERTEXT
    std::vector<uint8_t> combined;
    combined.reserve(iv.size() + tag.size() + ciphertext.size());
    combined.insert(combined.end(), iv.begin(), iv.end());
    combined.insert(combined.end(), tag.begin(), tag.end());
    combined.insert(combined.end(), ciphertext.begin(), ciphertext.end());
    
    // Base64编码
    return EncodeBase64(combined);
}

QString DatabaseEncryptionManager::DecryptMessage(const QString& ciphertext)
{
    std::lock_guard<std::mutex> lock(mutex_);
    
    if (!initialized_ || !encryption_key_) {
        qDebug() << "Encryption manager not initialized";
        return QString(); // 返回空字符串而不是原文
    }
    
    if (ciphertext.isEmpty()) {
        return ciphertext;
    }
    
    // 检查是否为加密格式（Base64编码的数据通常有特定特征）
    // 如果不是加密格式，可能是旧的明文数据，需要特殊处理
    if (ciphertext.length() < 40) { // 最小加密数据长度检查
        // 对于可能的明文数据，我们需要更严格的验证
        if (IsLegacyPlaintext(ciphertext)) {
            return ciphertext; // 确认是旧的明文数据才返回
        } else {
            qDebug() << "Invalid ciphertext format";
            return QString(); // 无效格式返回空字符串
        }
    }
    
    try {
        // Base64解码
        std::vector<uint8_t> combined = DecodeBase64(ciphertext);
        
        if (combined.size() < IV_SIZE + TAG_SIZE) {
            qDebug() << "Invalid encrypted data size";
            return QString(); // 返回空字符串表示解密失败
        }
        
        // 分离IV、TAG和密文
        std::vector<uint8_t> iv(combined.begin(), combined.begin() + IV_SIZE);
        std::vector<uint8_t> tag(combined.begin() + IV_SIZE, combined.begin() + IV_SIZE + TAG_SIZE);
        std::vector<uint8_t> encryptedData(combined.begin() + IV_SIZE + TAG_SIZE, combined.end());
        
        // 解密
        std::vector<uint8_t> keyVec(encryption_key_->data(), encryption_key_->data() + encryption_key_->size());
        std::vector<uint8_t> plaintext;
        
        if (!DecryptAESGCM(keyVec, encryptedData, iv, tag, plaintext)) {
            qDebug() << "Decryption authentication failed";
            return QString(); // 解密失败返回空字符串
        }
        
        // 转换回QString
        QByteArray plaintextBytes(reinterpret_cast<const char*>(plaintext.data()), plaintext.size());
        return QString::fromUtf8(plaintextBytes);
        
    } catch (...) {
        qDebug() << "Exception during decryption";
        return QString(); // 解密失败返回空字符串
    }
}

bool DatabaseEncryptionManager::IsLegacyPlaintext(const QString& text)
{
    // 检查是否为旧的明文数据的启发式方法
    // 1. 长度检查：明文消息通常比较短
    if (text.length() > 1000) {
        return false; // 太长的数据不太可能是明文消息
    }
    
    // 2. 字符集检查：明文消息通常包含可打印字符
    int printableCount = 0;
    int totalCount = text.length();
    
    for (const QChar& ch : text) {
        if (ch.isPrint() || ch.isSpace()) {
            printableCount++;
        }
    }
    
    // 如果大部分字符都是可打印的，可能是明文
    double printableRatio = static_cast<double>(printableCount) / totalCount;
    
    // 3. Base64检查：如果看起来像Base64但长度不对，可能是明文
    bool looksLikeBase64 = true;
    for (const QChar& ch : text) {
        if (!ch.isLetterOrNumber() && ch != '+' && ch != '/' && ch != '=') {
            looksLikeBase64 = false;
            break;
        }
    }
    
    // 如果看起来像Base64但长度不符合加密数据的最小长度，且可打印字符比例高，认为是明文
    return !looksLikeBase64 && printableRatio > 0.8;
}

bool DatabaseEncryptionManager::MigrateDatabase(QSqlDatabase& database)
{
    if (!initialized_) {
        qDebug() << "Encryption manager not initialized";
        return false;
    }
    
    // qDebug() << "Starting database migration to encrypted format";
    
    // 检查是否已经是加密数据库
    if (IsDatabaseEncrypted(database)) {
        // qDebug() << "Database is already encrypted";
        return true;
    }
    
    // 开始事务
    database.transaction();
    
    try {
        // 读取所有现有消息
        QSqlQuery selectQuery(database);
        selectQuery.prepare("SELECT id, message_id, sender, recipient, message, status, chat_type, chat_target, timestamp FROM messages");
        
        if (!selectQuery.exec()) {
            qDebug() << "Failed to read existing messages:" << selectQuery.lastError().text();
            database.rollback();
            return false;
        }
        
        // 创建临时表存储加密数据
        QSqlQuery createTempQuery(database);
        QString createTempTableQuery = R"(
            CREATE TABLE messages_encrypted_temp (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                message_id TEXT UNIQUE NOT NULL,
                sender TEXT NOT NULL,
                recipient TEXT NOT NULL,
                message TEXT NOT NULL,
                status TEXT NOT NULL,
                chat_type TEXT DEFAULT 'group',
                chat_target TEXT DEFAULT '',
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                is_encrypted INTEGER DEFAULT 1
            )
        )";
        
        if (!createTempQuery.exec(createTempTableQuery)) {
            qDebug() << "Failed to create temporary table:" << createTempQuery.lastError().text();
            database.rollback();
            return false;
        }
        
        // 加密并插入数据到临时表
        QSqlQuery insertQuery(database);
        insertQuery.prepare("INSERT INTO messages_encrypted_temp (message_id, sender, recipient, message, status, chat_type, chat_target, timestamp, is_encrypted) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)");
        
        int migratedCount = 0;
        while (selectQuery.next()) {
            QString messageId = selectQuery.value("message_id").toString();
            QString sender = selectQuery.value("sender").toString();
            QString recipient = selectQuery.value("recipient").toString();
            QString message = selectQuery.value("message").toString();
            QString status = selectQuery.value("status").toString();
            QString chatType = selectQuery.value("chat_type").toString();
            QString chatTarget = selectQuery.value("chat_target").toString();
            QString timestamp = selectQuery.value("timestamp").toString();
            
            // 加密消息内容
            QString encryptedMessage = EncryptMessage(message);
            
            insertQuery.bindValue(0, messageId);
            insertQuery.bindValue(1, sender);
            insertQuery.bindValue(2, recipient);
            insertQuery.bindValue(3, encryptedMessage);
            insertQuery.bindValue(4, status);
            insertQuery.bindValue(5, chatType);
            insertQuery.bindValue(6, chatTarget);
            insertQuery.bindValue(7, timestamp);
            
            if (!insertQuery.exec()) {
                qDebug() << "Failed to insert encrypted message:" << insertQuery.lastError().text();
                database.rollback();
                return false;
            }
            
            migratedCount++;
        }
        
        // 删除原表
        QSqlQuery dropQuery(database);
        if (!dropQuery.exec("DROP TABLE messages")) {
            qDebug() << "Failed to drop original table:" << dropQuery.lastError().text();
            database.rollback();
            return false;
        }
        
        // 重命名临时表
        QSqlQuery renameQuery(database);
        if (!renameQuery.exec("ALTER TABLE messages_encrypted_temp RENAME TO messages")) {
            qDebug() << "Failed to rename temporary table:" << renameQuery.lastError().text();
            database.rollback();
            return false;
        }
        
        // 提交事务
        database.commit();
        
        // qDebug() << "Successfully migrated" << migratedCount << "messages to encrypted format";
        return true;
        
    } catch (...) {
        database.rollback();
        qDebug() << "Exception during database migration";
        return false;
    }
}

bool DatabaseEncryptionManager::IsDatabaseEncrypted(QSqlDatabase& database)
{
    QSqlQuery query(database);
    
    // 检查是否存在is_encrypted字段
    query.exec("PRAGMA table_info(messages)");
    
    bool hasEncryptedFlag = false;
    while (query.next()) {
        QString columnName = query.value(1).toString();
        if (columnName == "is_encrypted") {
            hasEncryptedFlag = true;
            break;
        }
    }
    
    return hasEncryptedFlag;
}

bool DatabaseEncryptionManager::CreateEncryptedTables(QSqlDatabase& database)
{
    QSqlQuery query(database);
    QString createTableQuery = R"(
        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            message_id TEXT UNIQUE NOT NULL,
            sender TEXT NOT NULL,
            recipient TEXT NOT NULL,
            message TEXT NOT NULL,
            status TEXT NOT NULL,
            chat_type TEXT DEFAULT 'group',
            chat_target TEXT DEFAULT '',
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            is_encrypted INTEGER DEFAULT 1
        )
    )";
    
    if (!query.exec(createTableQuery)) {
        qDebug() << "Failed to create encrypted messages table:" << query.lastError().text();
        return false;
    }
    
    return true;
}

bool DatabaseEncryptionManager::DeriveEncryptionKey(const QString& username, const QString& password)
{
    // 组合用户名和密码作为输入
    std::string input = username.toStdString() + ":" + password.toStdString();
    
    std::vector<uint8_t> derivedKey(KEY_SIZE);
    
    if (!DeriveKeyPBKDF2(input, key_salt_, PBKDF2_ITERATIONS, derivedKey)) {
        return false;
    }
    
    // 存储到安全内存
    encryption_key_ = std::make_unique<SecureString>();
    encryption_key_->resize(KEY_SIZE);
    std::memcpy(encryption_key_->data(), derivedKey.data(), KEY_SIZE);
    
    // 安全清零临时数据
    OPENSSL_cleanse(derivedKey.data(), derivedKey.size());
    
    return true;
}

std::vector<uint8_t> DatabaseEncryptionManager::GenerateRandomSalt(size_t length)
{
    std::vector<uint8_t> salt(length);
    if (RAND_bytes(salt.data(), length) != 1) {
        qDebug() << "Failed to generate random salt";
        return std::vector<uint8_t>();
    }
    return salt;
}

bool DatabaseEncryptionManager::DeriveKeyPBKDF2(const std::string& password,
                                               const std::vector<uint8_t>& salt,
                                               int iterations,
                                               std::vector<uint8_t>& derivedKey)
{
    return PKCS5_PBKDF2_HMAC(
        password.c_str(),
        password.length(),
        salt.data(),
        salt.size(),
        iterations,
        EVP_sha256(),
        derivedKey.size(),
        derivedKey.data()) == 1;
}

bool DatabaseEncryptionManager::EncryptAESGCM(const std::vector<uint8_t>& key,
                                             const std::vector<uint8_t>& plaintext,
                                             std::vector<uint8_t>& ciphertext,
                                             std::vector<uint8_t>& iv,
                                             std::vector<uint8_t>& tag)
{
    // 生成随机IV
    iv.resize(IV_SIZE);
    if (RAND_bytes(iv.data(), IV_SIZE) != 1) {
        return false;
    }
    
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;
    
    // 初始化加密
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, key.data(), iv.data()) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return false;
    }
    
    ciphertext.resize(plaintext.size());
    int len;
    
    // 加密数据
    if (EVP_EncryptUpdate(ctx, ciphertext.data(), &len, plaintext.data(), plaintext.size()) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return false;
    }
    
    // 完成加密
    int final_len;
    if (EVP_EncryptFinal_ex(ctx, ciphertext.data() + len, &final_len) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return false;
    }
    
    ciphertext.resize(len + final_len);
    
    // 获取认证标签
    tag.resize(TAG_SIZE);
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, TAG_SIZE, tag.data()) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return false;
    }
    
    EVP_CIPHER_CTX_free(ctx);
    return true;
}

bool DatabaseEncryptionManager::DecryptAESGCM(const std::vector<uint8_t>& key,
                                             const std::vector<uint8_t>& ciphertext,
                                             const std::vector<uint8_t>& iv,
                                             const std::vector<uint8_t>& tag,
                                             std::vector<uint8_t>& plaintext)
{
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;
    
    // 初始化解密
    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, key.data(), iv.data()) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return false;
    }
    
    plaintext.resize(ciphertext.size());
    int len;
    
    // 解密数据
    if (EVP_DecryptUpdate(ctx, plaintext.data(), &len, ciphertext.data(), ciphertext.size()) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return false;
    }
    
    // 设置认证标签
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, TAG_SIZE, const_cast<uint8_t*>(tag.data())) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return false;
    }
    
    // 完成解密并验证
    int final_len;
    if (EVP_DecryptFinal_ex(ctx, plaintext.data() + len, &final_len) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return false;
    }
    
    plaintext.resize(len + final_len);
    
    EVP_CIPHER_CTX_free(ctx);
    return true;
}

QString DatabaseEncryptionManager::EncodeBase64(const std::vector<uint8_t>& data)
{
    QByteArray byteArray(reinterpret_cast<const char*>(data.data()), data.size());
    return byteArray.toBase64();
}

std::vector<uint8_t> DatabaseEncryptionManager::DecodeBase64(const QString& encoded)
{
    QByteArray byteArray = QByteArray::fromBase64(encoded.toUtf8());
    return std::vector<uint8_t>(byteArray.begin(), byteArray.end());
}

QString DatabaseEncryptionManager::GetKeyStorePath() const
{
    QString configPath = QStandardPaths::writableLocation(QStandardPaths::AppConfigLocation);
    QDir dir(configPath);
    if (!dir.exists()) {
        dir.mkpath(".");
    }
    return configPath + "/db_encryption_params.json";
}

bool DatabaseEncryptionManager::SaveEncryptionParams()
{
    QString filePath = GetKeyStorePath();
    
    QJsonObject params;
    params["username"] = username_;
    params["salt"] = EncodeBase64(key_salt_);
    params["version"] = 1;
    
    QJsonDocument doc(params);
    
    QFile file(filePath);
    if (!file.open(QIODevice::WriteOnly)) {
        qDebug() << "Failed to open encryption params file for writing:" << filePath;
        return false;
    }
    
    file.write(doc.toJson());
    file.close();
    
    // 🔒 设置数据库加密参数文件的安全权限：仅所有者可读写 (600)
#ifdef _WIN32
    // Windows: 使用 _chmod 设置文件权限  
    _chmod(filePath.toLocal8Bit().constData(), _S_IREAD | _S_IWRITE);
#else
    // Unix/Linux: 使用 chmod 设置文件权限为 600 (仅所有者可读写)
    chmod(filePath.toLocal8Bit().constData(), S_IRUSR | S_IWUSR);
#endif
    
    return true;
}

bool DatabaseEncryptionManager::LoadEncryptionParams()
{
    QString filePath = GetKeyStorePath();
    
    QFile file(filePath);
    if (!file.open(QIODevice::ReadOnly)) {
        // qDebug() << "Encryption params file not found, will create new:" << filePath;
        return false;
    }
    
    QByteArray data = file.readAll();
    QJsonDocument doc = QJsonDocument::fromJson(data);
    
    if (!doc.isObject()) {
        qDebug() << "Invalid encryption params file format";
        return false;
    }
    
    QJsonObject params = doc.object();
    
    if (!params.contains("username") || !params.contains("salt")) {
        qDebug() << "Missing required encryption parameters";
        return false;
    }
    
    QString savedUsername = params["username"].toString();
    if (savedUsername != username_) {
        // qDebug() << "Username mismatch, will create new encryption params";
        return false;
    }
    
    QString saltBase64 = params["salt"].toString();
    key_salt_ = DecodeBase64(saltBase64);
    
    if (key_salt_.size() != SALT_SIZE) {
        qDebug() << "Invalid salt size in encryption params";
        return false;
    }
    
    return true;
}
