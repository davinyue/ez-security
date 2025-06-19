package org.rdlinux.ezsecurity.shiro.security.client.impl.signaturejwt;

import org.rdlinux.ezsecurity.shiro.security.client.impl.HeaderParamCookieClient;

/**
 * 签名jwt认证client
 */
public class SignatureJwtAuthClient extends HeaderParamCookieClient {
    /**
     * @param name           认证类型名称
     * @param paramName      认证凭证参数
     * @param profileCreator 请求方属性解析
     */
    public SignatureJwtAuthClient(String name, String paramName, SignatureJwtProfileCreator profileCreator) {
        super(name, paramName, paramName, paramName, profileCreator);
    }
}
