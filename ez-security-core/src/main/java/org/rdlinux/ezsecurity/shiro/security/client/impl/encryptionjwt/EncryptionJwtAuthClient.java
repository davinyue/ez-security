package org.rdlinux.ezsecurity.shiro.security.client.impl.encryptionjwt;

import org.rdlinux.ezsecurity.shiro.security.client.impl.HeaderParamCookieClient;

/**
 * 加密jwt认证client
 */
public class EncryptionJwtAuthClient extends HeaderParamCookieClient {
    /**
     * @param name           认证类型名称
     * @param paramName      认证凭证参数
     * @param profileCreator 请求方属性解析
     */
    public EncryptionJwtAuthClient(String name, String paramName, EncryptionJwtProfileCreator profileCreator) {
        super(name, paramName, paramName, paramName, profileCreator);
    }


}
