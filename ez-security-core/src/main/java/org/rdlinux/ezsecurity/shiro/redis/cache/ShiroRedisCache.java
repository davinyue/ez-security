package org.rdlinux.ezsecurity.shiro.redis.cache;

import org.apache.shiro.cache.Cache;
import org.apache.shiro.cache.CacheException;
import org.rdlinux.ezsecurity.utils.Assert;
import org.rdlinux.ezsecurity.utils.RedisUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.redis.core.RedisTemplate;

import java.io.Serializable;
import java.util.Collection;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.TimeUnit;

public class ShiroRedisCache implements Cache<Serializable, Serializable> {
    private static final Logger logger = LoggerFactory.getLogger(ShiroRedisCache.class);
    /**
     * key前缀
     */
    private String keyPrefix = "ez-security:cache:";
    /**
     * redis操作类
     */
    private final RedisTemplate<Serializable, Object> redisTemplate;

    /**
     * 缓存超时时间, 单位毫秒
     */
    private final long timeout;

    /**
     * @param redisTemplate redis缓存
     * @param name          缓存名称
     * @param timeout       内存缓存超时时间, 单位毫秒
     */
    public ShiroRedisCache(RedisTemplate<Serializable, Object> redisTemplate, final String name, final long timeout) {
        Assert.notNull(redisTemplate, "redisTemplate can't be null");
        this.redisTemplate = redisTemplate;
        this.keyPrefix = this.keyPrefix + name + ":";
        if (ShiroRedisCache.logger.isTraceEnabled()) {
            ShiroRedisCache.logger.trace("create shiro redis cache, keyPrefix is '{}'", this.keyPrefix);
        }
        this.timeout = timeout;
    }

    /**
     * 根据Key获取缓存中的值
     */
    @Override
    public Serializable get(Serializable key) throws CacheException {
        if (key == null) {
            return null;
        }
        key = this.keyAddPrefix(key);
        try {
            return (Serializable) this.redisTemplate.opsForValue().get(key);
        } catch (final Throwable t) {
            throw new CacheException(t);
        }
    }

    /**
     * 往缓存中放入key-value，返回缓存中之前的值
     */
    @Override
    public Serializable put(Serializable key, final Serializable value) throws CacheException {
        key = this.keyAddPrefix(key);
        this.redisTemplate.opsForValue().set(key, value, this.timeout, TimeUnit.MILLISECONDS);
        return value;
    }

    /**
     * 移除缓存中key对应的值，返回该值
     */
    @Override
    public Serializable remove(Serializable key) throws CacheException {
        key = this.keyAddPrefix(key);
        try {
            final Serializable value = (Serializable) this.redisTemplate.opsForValue().get(key);
            this.redisTemplate.delete(key);
            return value;
        } catch (final Throwable t) {
            throw new CacheException(t);
        }
    }

    /**
     * 清空整个缓存
     */
    @Override
    public void clear() throws CacheException {
        try {
            Set<Serializable> keys = RedisUtils.scan(this.redisTemplate, this.keyPrefix + "*");
            if (!keys.isEmpty()) {
                this.redisTemplate.delete(keys);
            }
        } catch (final Throwable t) {
            throw new CacheException(t);
        }
    }

    /**
     * 返回缓存大小
     */
    @Override
    public int size() {
        try {
            Set<Serializable> keys = RedisUtils.scan(this.redisTemplate, this.keyPrefix + "*");
            return keys.size();
        } catch (final Throwable t) {
            throw new CacheException(t);
        }
    }

    /**
     * 获取缓存中所有的key
     */
    @Override
    public Set<Serializable> keys() {
        Set<Serializable> ret = new HashSet<>();
        try {
            Set<Serializable> allKeys = RedisUtils.scan(this.redisTemplate, this.keyPrefix + "*");
            for (final Serializable key : allKeys) {
                ret.add(key.toString().substring(this.keyPrefix.length()));
            }
            return ret;
        } catch (final Throwable t) {
            throw new CacheException(t);
        }
    }

    /**
     * 获取缓存中所有的value
     */
    @Override
    public Collection<Serializable> values() {
        try {
            final Collection<Serializable> allvalues = new HashSet<>();
            final Set<Serializable> keys = this.keys();
            for (final Serializable key : keys) {
                allvalues.add(this.get(key));
            }
            return allvalues;
        } catch (final Throwable t) {
            throw new CacheException(t);
        }
    }

    private String keyAddPrefix(final Serializable key) {
        return this.keyPrefix + key;
    }
}