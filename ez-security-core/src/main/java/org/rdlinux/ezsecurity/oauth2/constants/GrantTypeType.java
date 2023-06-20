package org.rdlinux.ezsecurity.oauth2.constants;

/**
 * oauth2授权模式
 */
public interface GrantTypeType {
    /**
     * 授权码模式
     */
    String AUTHORIZATION_CODE = "authorization_code";
    /**
     * 隐藏模式
     */
    String IMPLICIT = "TOKEN";
    /**
     * 密码模式
     */
    String PASSWORD = "password";
    /**
     * 客户端凭证模式
     */
    String CLIENT_CREDENTIALS = "client_credentials";
}
