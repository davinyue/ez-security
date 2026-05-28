package org.rdlinux.ezsecurity.shiro.security.client.impl.oauth2.state;

import java.util.concurrent.TimeUnit;

/**
 * OAuth2 state存储
 */
public interface Oauth2StateStore {
    /**
     * 保存state上下文
     *
     * @param stateContext state上下文
     * @param timeout      超时时间
     * @param timeUnit     时间单位
     */
    void save(Oauth2StateContext stateContext, long timeout, TimeUnit timeUnit);

    /**
     * 获取state上下文
     *
     * @param state state
     * @return state上下文
     */
    Oauth2StateContext get(String state);

    /**
     * 消费state上下文
     *
     * @param state state
     * @return state上下文
     */
    Oauth2StateContext consume(String state);
}
