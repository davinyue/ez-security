package org.rdlinux.ezsecurity.shiro.security.session;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;

import java.util.concurrent.TimeUnit;

/**
 * 默认缓存,不能为每个key单独设置过期时间
 */
public class DefaultSessionKeyStore implements SessionKeyStore {
    private Cache<String, String> cache;

    /**
     * 构造函数
     *
     * @param timeout 设置全局过期时间, 单位毫秒
     */
    public DefaultSessionKeyStore(long timeout) {
        this.cache = Caffeine.newBuilder().softValues()
                .initialCapacity(8)
                .maximumSize(100000000)
                .expireAfterWrite(timeout, TimeUnit.MILLISECONDS).build();
    }

    @Override
    public String getSessionIdByKey(String key) {
        return this.cache.getIfPresent(key);
    }

    @Override
    public void addMap(String key, String sessionId, long timeout, TimeUnit timeUnit) {
        this.cache.put(key, sessionId);
        this.cache.put(sessionId, key);
    }


    @Override
    public void deleteMapBySessionId(String sessionId) {
        String key = this.cache.getIfPresent(sessionId);
        if (key != null) {
            this.cache.invalidate(sessionId);
            this.cache.invalidate(key);
        }
    }
}
