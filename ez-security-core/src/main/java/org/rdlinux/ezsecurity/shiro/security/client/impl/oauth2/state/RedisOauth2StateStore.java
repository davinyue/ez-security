package org.rdlinux.ezsecurity.shiro.security.client.impl.oauth2.state;

import java.io.Serializable;
import java.util.concurrent.TimeUnit;

import org.springframework.data.redis.core.RedisTemplate;

/**
 * Redis OAuth2 state存储
 */
public class RedisOauth2StateStore implements Oauth2StateStore {
    private static final String DEFAULT_KEY_PREFIX = "ez-security:oauth2State:";
    private final RedisTemplate<Serializable, Object> redisTemplate;
    private final String keyPrefix;

    /**
     * 构造函数
     *
     * @param redisTemplate Redis模板
     * @param cachePrefix   缓存前缀
     */
    public RedisOauth2StateStore(RedisTemplate<Serializable, Object> redisTemplate, String cachePrefix) {
        this.redisTemplate = redisTemplate;
        if (cachePrefix == null || cachePrefix.isEmpty()) {
            this.keyPrefix = DEFAULT_KEY_PREFIX;
        } else {
            this.keyPrefix = cachePrefix + ":oauth2State:";
        }
    }

    /**
     * 保存state上下文
     *
     * @param stateContext state上下文
     * @param timeout      超时时间
     * @param timeUnit     时间单位
     */
    @SuppressWarnings("null")
    @Override
    public void save(Oauth2StateContext stateContext, long timeout, TimeUnit timeUnit) {
        if (stateContext == null || stateContext.getState() == null) {
            return;
        }
        this.redisTemplate.opsForValue().set(this.key(stateContext.getState()), stateContext, timeout, timeUnit);
    }

    /**
     * 获取state上下文
     *
     * @param state state
     * @return state上下文
     */
    @Override
    public Oauth2StateContext get(String state) {
        if (state == null || state.isEmpty()) {
            return null;
        }
        @SuppressWarnings("null")
        Object value = this.redisTemplate.opsForValue().get(this.key(state));
        if (value instanceof Oauth2StateContext) {
            return (Oauth2StateContext) value;
        }
        return null;
    }

    /**
     * 消费state上下文
     *
     * @param state state
     * @return state上下文
     */
    @SuppressWarnings("null")
    @Override
    public Oauth2StateContext consume(String state) {
        Oauth2StateContext stateContext = this.get(state);
        if (state != null && !state.isEmpty()) {
            this.redisTemplate.delete(this.key(state));
        }
        if (stateContext != null && stateContext.isExpired()) {
            return null;
        }
        return stateContext;
    }

    /**
     * 获取Redis key
     *
     * @param state state
     * @return Redis key
     */
    private String key(String state) {
        return this.keyPrefix + state;
    }
}
