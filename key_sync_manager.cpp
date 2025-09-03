// key_sync_manager.cpp - 密钥同步功能实现
#include "chat_client.h"
#include "safe_buffer_ops.h"

// =====================================================================
// 密钥同步相关函数实现
// =====================================================================

void ChatClient::sendKeyUpdateRequest()
{
    if (!isConnectedAndReady()) {
        emit systemMessage("<font color='red'>❌ 连接未就绪，无法发送密钥更新请求</font>");
        return;
    }
    
    std::string rsa_pem, ec_pem;
    std::vector<unsigned char> signature;
    
    // 获取当前的公钥
    if (hybrid_crypto_enabled_ && safe_hybrid_crypto_) {
        // 使用混合加密适配器获取公钥
        SafeHybridCryptoAdapter::PublicKeys our_keys;
        if (safe_hybrid_crypto_->GetOurPublicKeys(our_keys)) {
            rsa_pem = our_keys.classical_rsa_pem;
            ec_pem = our_keys.classical_ec_pem;
        } else {
            emit systemMessage("<font color='red'>❌ 获取混合加密公钥失败</font>");
            return;
        }
        
        // 使用混合签名
        std::string data_to_sign = ec_pem + g_my_username + "key_update";
        std::vector<unsigned char> sign_data(data_to_sign.begin(), data_to_sign.end());
        if (!safe_hybrid_crypto_->SignData(sign_data, signature)) {
            emit systemMessage("<font color='red'>❌ 混合签名失败</font>");
            return;
        }
    } else {
        // 使用传统加密
        if (!g_my_rsa_private_key || !g_my_ec_session_key) {
            emit systemMessage("<font color='red'>❌ 密钥不可用，无法发送更新请求</font>");
            return;
        }
        
        rsa_pem = PublicKeyToPEM(g_my_rsa_private_key.get());
        ec_pem = PublicKeyToPEM(g_my_ec_session_key.get());
        
        // 传统签名
        std::string data_to_sign = ec_pem + g_my_username + "key_update";
        std::vector<char> sign_data(data_to_sign.begin(), data_to_sign.end());
        if (!SignData(g_my_rsa_private_key.get(), sign_data, signature)) {
            emit systemMessage("<font color='red'>❌ 传统签名失败</font>");
            return;
        }
    }
    
    // 构造密钥更新请求包
    std::vector<char> update_packet;
    update_packet.push_back(static_cast<char>(MessageType::KEY_UPDATE_REQUEST));
    
    // 添加用户名
    uint8_t name_len = g_my_username.length();
    update_packet.push_back(name_len);
    update_packet.insert(update_packet.end(), g_my_username.begin(), g_my_username.end());
    
    // 添加RSA公钥
    uint16_t rsa_pem_len_n = qToBigEndian(static_cast<quint16>(rsa_pem.length()));
    update_packet.insert(update_packet.end(), (char*)&rsa_pem_len_n, (char*)&rsa_pem_len_n + sizeof(rsa_pem_len_n));
    update_packet.insert(update_packet.end(), rsa_pem.begin(), rsa_pem.end());
    
    // 添加EC公钥
    uint16_t ec_pem_len_n = qToBigEndian(static_cast<quint16>(ec_pem.length()));
    update_packet.insert(update_packet.end(), (char*)&ec_pem_len_n, (char*)&ec_pem_len_n + sizeof(ec_pem_len_n));
    update_packet.insert(update_packet.end(), ec_pem.begin(), ec_pem.end());
    
    // 添加签名
    uint16_t sig_len_n = qToBigEndian(static_cast<quint16>(signature.size()));
    update_packet.insert(update_packet.end(), (char*)&sig_len_n, (char*)&sig_len_n + sizeof(sig_len_n));
    update_packet.insert(update_packet.end(), signature.begin(), signature.end());
    
    // 发送密钥更新请求
    sendPacket({update_packet});
    
    // 启动超时定时器
    m_keyUpdateTimer->start();
    
    emit systemMessage("<font color='blue'>🔑 密钥更新请求已发送，等待服务器确认...</font>");
}

void ChatClient::processKeyUpdateResponse(const char* buffer, int len)
{
    if (len < 1) return;
    
    MessageType responseType = static_cast<MessageType>(buffer[0]);
    
    // 停止超时定时器
    m_keyUpdateTimer->stop();
    
    if (responseType == MessageType::KEY_UPDATE_SUCCESS) {
        m_keyUpdatePending = false;
        emit systemMessage("<font color='green'>✅ 密钥更新成功！新的会话密钥已同步到服务器</font>");
        
        // 密钥更新成功后，服务器会广播新的用户列表
        // 我们不需要额外处理，等待 USER_LIST_UPDATE_PFS 消息即可
        
    } else if (responseType == MessageType::KEY_UPDATE_FAILURE) {
        m_keyUpdatePending = false;
        emit systemMessage("<font color='red'>❌ 密钥更新失败！将在下次重连时重试</font>");
        
        // 标记需要在下次重连时重试
        // 这里可以考虑使用旧密钥或者强制重新生成密钥
    }
}

void ChatClient::onKeyUpdateTimeout()
{
    if (m_keyUpdatePending) {
        emit systemMessage("<font color='orange'>⚠️ 密钥更新请求超时，将在下次重连时重试</font>");
        // 保持 m_keyUpdatePending 为 true，在下次重连时会重试
    }
}




