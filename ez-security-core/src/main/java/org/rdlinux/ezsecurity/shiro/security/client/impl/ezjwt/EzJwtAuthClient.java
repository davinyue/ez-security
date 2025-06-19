package org.rdlinux.ezsecurity.shiro.security.client.impl.ezjwt;

import org.rdlinux.ezsecurity.shiro.security.client.impl.HeaderParamCookieClient;

/**
 * 加密jwt认证client
 */
public class EzJwtAuthClient extends HeaderParamCookieClient {
    /**
     * @param name           认证类型名称
     * @param paramName      认证凭证参数
     * @param profileCreator 请求方属性解析
     */
    public EzJwtAuthClient(String name, String paramName, EzJwtProfileCreator profileCreator) {
        super(name, paramName, paramName, paramName, profileCreator);
    }
}
