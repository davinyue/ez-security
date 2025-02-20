package org.rdlinux.ezsecurity.shiro.redis.cache;

import org.apache.shiro.cache.Cache;
import org.apache.shiro.cache.CacheException;
import org.apache.shiro.cache.CacheManager;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.redis.core.RedisTemplate;

import java.io.Serializable;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;

public class ShiroRedisCacheManager implements CacheManager {

    private static final Logger logger = LoggerFactory.getLogger(ShiroRedisCacheManager.class);

    private final ConcurrentMap<String, Cache<Serializable, Serializable>> caches = new ConcurrentHashMap<>();
    /**
     * 缓存超时时间, 单位毫秒
     */
    private final long cacheTimeout;
    /**
     * redis操作类
     */
    private final RedisTemplate<Serializable, Object> redisTemplate;

    public ShiroRedisCacheManager(RedisTemplate<Serializable, Object> redisTemplate) {
        this(redisTemplate, 0);
    }

    public ShiroRedisCacheManager(RedisTemplate<Serializable, Object> redisTemplate, long cacheTimeout) {
        this.redisTemplate = redisTemplate;
        this.cacheTimeout = cacheTimeout;
    }

    /**
     * 根据缓存名字获取一个Cache
     */
    @SuppressWarnings("unchecked")
    @Override
    public Cache<Serializable, Serializable> getCache(String name) throws CacheException {
        ShiroRedisCacheManager.logger.debug("获取名称为: " + name + " 的RedisCache实例");
        Cache<Serializable, Serializable> c = this.caches.get(name);
        if (c == null) {
            c = new ShiroRedisCache(this.redisTemplate, name, this.cacheTimeout);
            this.caches.put(name, c);
        }
        return c;
    }
}