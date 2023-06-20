package org.rdlinux.ezsecurity.oauth2.service;

import org.rdlinux.ezsecurity.oauth2.accesstoken.OAuth2AccessToken;
import org.rdlinux.ezsecurity.oauth2.profile.OauthResource;

import java.util.Map;

public interface Oauth2Service {
    /**
     * 获取clientId
     */
    String getClientId();

    /**
     * 获取clientSecret
     */
    String getClientSecret();

    /**
     * 获取回调地址
     */
    String getRedirectUri();

    /**
     * 获取认证地址
     */
    String getAuthorizationUrl();

    /**
     * 获取认证地址
     *
     * @param customParam 自定义参数
     */
    String getAuthorizationUrl(Map<String, String> customParam);

    /**
     * <p>获取授权模式</p><br/>
     * 授权码模式（authorization-code）(正统方式)(支持refresh token)<br/>
     * 授权码简化模式（implicit）(为web浏览器设计)(不支持refresh token)<br/>
     * Pwd模式（resource owner password credentials） (基本不用)(支持refresh token)<br/>
     * Client模式（client credentials） (为后台api调用设计)(不支持refresh token)<br/>
     * 扩展模式（extension）（自定义模式）<br/>
     */
    String getGrantType();

    /**
     * 获取access token换取地址
     */
    String getAccessTokenEndpoint();

    /**
     * 获取access token
     */
    OAuth2AccessToken getAccessToken(String code);

    /**
     * 获取资源地址
     */
    String getResourceUrl();

    /**
     * 获取资源信息
     */
    OauthResource getOauthResource(OAuth2AccessToken accessToken);
}
