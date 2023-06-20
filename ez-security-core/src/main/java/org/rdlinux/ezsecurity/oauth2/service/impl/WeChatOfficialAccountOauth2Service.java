package org.rdlinux.ezsecurity.oauth2.service.impl;

/**
 * 微信公众号 oauth2 service
 */
public class WeChatOfficialAccountOauth2Service extends WeChatOauth2Service {

    public WeChatOfficialAccountOauth2Service(String clientId, String clientSecret) {
        super(clientId, clientSecret, "https://www.rdlinux.com");
        this.setScope("snsapi_userinfo");
    }
}
