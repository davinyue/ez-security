package org.rdlinux.ezsecurity.shiro.security.client.impl.ezjwt;

import lombok.Getter;
import lombok.Setter;
import org.rdlinux.ezsecurity.shiro.security.client.impl.HeaderParamCookieClient;
import org.rdlinux.ezsecurity.shiro.security.client.impl.ezoauth2.EzAuthOauth2Client;

import javax.servlet.ServletRequest;

/**
 * 加密jwt认证client
 */
@Getter
@Setter
public class EzAuthJwtAuthClient extends HeaderParamCookieClient {
    private EzAuthOauth2Client ezAuthOauth2Client;

    /**
     * @param name               认证类型名称
     * @param paramName          认证凭证参数
     * @param profileCreator     请求方属性解析
     * @param ezAuthOauth2Client oauth2认证client
     */
    public EzAuthJwtAuthClient(String name, String paramName, EzJwtProfileCreator profileCreator,
                               EzAuthOauth2Client ezAuthOauth2Client) {
        super(name, paramName, paramName, paramName, profileCreator);
        this.ezAuthOauth2Client = ezAuthOauth2Client;
    }

    /**
     * @param name           认证类型名称
     * @param paramName      认证凭证参数
     * @param profileCreator 请求方属性解析
     */
    public EzAuthJwtAuthClient(String name, String paramName, EzJwtProfileCreator profileCreator) {
        super(name, paramName, paramName, paramName, profileCreator);
    }

    @Override
    public String getLoginUrl() {
        if (this.ezAuthOauth2Client != null) {
            return this.ezAuthOauth2Client.getLoginUrl();
        }
        return super.getLoginUrl();
    }

    @Override
    public String getAuthUrl(ServletRequest request) {
        if (this.ezAuthOauth2Client != null) {
            return this.ezAuthOauth2Client.getAuthUrl(request);
        }
        return super.getAuthUrl(request);
    }
}
