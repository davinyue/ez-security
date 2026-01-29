package org.rdlinux.ezsecurity.shiro.security.session;

import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.data.redis.core.ValueOperations;

import java.io.Serializable;
import java.util.concurrent.TimeUnit;

public class RedisSessionKeyStore implements SessionKeyStore {
    private static final String keyMapSessionIdPrefix = "ez-security:keyMapSessionId:";
    private static final String sessionIdMapKeyPrefix = "ez-security:sessionIdMapKey:";
    private final RedisTemplate<Serializable, Object> redisTemplate;

    public RedisSessionKeyStore(RedisTemplate<Serializable, Object> redisTemplate) {
        this.redisTemplate = redisTemplate;
    }

    @Override
    public String getSessionIdByKey(String key) {
        if (key == null) {
            return null;
        }
        Object value = this.redisTemplate.opsForValue().get(RedisSessionKeyStore.keyMapSessionIdPrefix + key);
        return value == null ? null : value.toString();
    }

    @Override
    public void addMap(String key, String sessionId, long timeout, TimeUnit timeUnit) {
        if (key == null) {
            return;
        }
        ValueOperations<Serializable, Object> opv = this.redisTemplate.opsForValue();
        opv.set(RedisSessionKeyStore.keyMapSessionIdPrefix + key, sessionId, timeout, timeUnit);
        opv.set(RedisSessionKeyStore.sessionIdMapKeyPrefix + sessionId, key, timeout, timeUnit);
    }


    @Override
    public void deleteMapBySessionId(String sessionId) {
        String key = (String) this.redisTemplate.opsForValue().get(
                RedisSessionKeyStore.sessionIdMapKeyPrefix + sessionId);
        if (key != null) {
            this.redisTemplate.delete(RedisSessionKeyStore.sessionIdMapKeyPrefix + sessionId);
            this.redisTemplate.delete(RedisSessionKeyStore.keyMapSessionIdPrefix + key);
        }
    }
}
