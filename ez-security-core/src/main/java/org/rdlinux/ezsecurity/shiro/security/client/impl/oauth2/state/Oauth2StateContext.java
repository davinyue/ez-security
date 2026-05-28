package org.rdlinux.ezsecurity.shiro.security.client.impl.oauth2.state;

import java.io.Serializable;

/**
 * OAuth2 state上下文
 */
public class Oauth2StateContext implements Serializable {
    private static final long serialVersionUID = -9041979140593893829L;
    private final String state;
    private final String requestUrl;
    private final long expiresAt;

    /**
     * 构造函数
     *
     * @param state      state
     * @param requestUrl 请求地址
     * @param expiresAt  过期时间
     */
    public Oauth2StateContext(String state, String requestUrl, long expiresAt) {
        this.state = state;
        this.requestUrl = requestUrl;
        this.expiresAt = expiresAt;
    }

    /**
     * 获取state
     *
     * @return state
     */
    public String getState() {
        return this.state;
    }

    /**
     * 获取请求地址
     *
     * @return 请求地址
     */
    public String getRequestUrl() {
        return this.requestUrl;
    }

    /**
     * 获取过期时间
     *
     * @return 过期时间
     */
    public long getExpiresAt() {
        return this.expiresAt;
    }

    /**
     * 是否已过期
     *
     * @return 是否已过期
     */
    public boolean isExpired() {
        return System.currentTimeMillis() > this.expiresAt;
    }
}
