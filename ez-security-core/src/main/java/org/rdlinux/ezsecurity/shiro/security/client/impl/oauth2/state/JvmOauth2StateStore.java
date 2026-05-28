package org.rdlinux.ezsecurity.shiro.security.client.impl.oauth2.state;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.github.benmanes.caffeine.cache.Expiry;
import org.checkerframework.checker.nullness.qual.NonNull;

import java.util.concurrent.TimeUnit;

/**
 * JVM内存OAuth2 state存储
 */
public class JvmOauth2StateStore implements Oauth2StateStore {
    /**
     * 默认最大缓存数量
     */
    private static final long DEFAULT_MAXIMUM_SIZE = 100000;
    private final Cache<String, Oauth2StateContext> stateContextStore;

    /**
     * 构造函数
     */
    public JvmOauth2StateStore() {
        this(DEFAULT_MAXIMUM_SIZE);
    }

    /**
     * 构造函数
     *
     * @param maximumSize 最大缓存数量
     */
    public JvmOauth2StateStore(long maximumSize) {
        this.stateContextStore = Caffeine.newBuilder()
                .maximumSize(maximumSize)
                .expireAfter(new Expiry<String, Oauth2StateContext>() {
                    @Override
                    public long expireAfterCreate(@NonNull String key, @NonNull Oauth2StateContext value, long currentTime) {
                        return JvmOauth2StateStore.this.getTtlNanos(value);
                    }

                    @Override
                    public long expireAfterUpdate(@NonNull String key, @NonNull Oauth2StateContext value, long currentTime,
                                                  long currentDuration) {
                        return JvmOauth2StateStore.this.getTtlNanos(value);
                    }

                    @Override
                    public long expireAfterRead(@NonNull String key, @NonNull Oauth2StateContext value, long currentTime,
                                                long currentDuration) {
                        return currentDuration;
                    }
                })
                .build();
    }

    /**
     * 保存state上下文
     *
     * @param stateContext state上下文
     * @param timeout      超时时间
     * @param timeUnit     时间单位
     */
    @Override
    public void save(Oauth2StateContext stateContext, long timeout, TimeUnit timeUnit) {
        if (stateContext == null || stateContext.getState() == null) {
            return;
        }
        this.stateContextStore.put(stateContext.getState(), stateContext);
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
        return this.stateContextStore.getIfPresent(state);
    }

    /**
     * 消费state上下文
     *
     * @param state state
     * @return state上下文
     */
    @Override
    public Oauth2StateContext consume(String state) {
        if (state == null || state.isEmpty()) {
            return null;
        }
        Oauth2StateContext stateContext = this.stateContextStore.getIfPresent(state);
        this.stateContextStore.invalidate(state);
        return stateContext;
    }

    /**
     * 获取缓存大小估计值
     *
     * @return 缓存大小估计值
     */
    public long estimatedSize() {
        this.stateContextStore.cleanUp();
        return this.stateContextStore.estimatedSize();
    }

    /**
     * 获取缓存剩余存活时间
     *
     * @param stateContext state上下文
     * @return 剩余存活时间纳秒数
     */
    private long getTtlNanos(Oauth2StateContext stateContext) {
        if (stateContext == null) {
            return 0;
        }
        long ttlMillis = stateContext.getExpiresAt() - System.currentTimeMillis();
        if (ttlMillis <= 0) {
            return 0;
        }
        return TimeUnit.MILLISECONDS.toNanos(ttlMillis);
    }
}
