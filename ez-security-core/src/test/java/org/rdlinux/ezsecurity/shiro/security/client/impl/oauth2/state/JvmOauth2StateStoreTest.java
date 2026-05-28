package org.rdlinux.ezsecurity.shiro.security.client.impl.oauth2.state;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.util.concurrent.TimeUnit;

/**
 * JVM内存OAuth2 state存储测试
 */
public class JvmOauth2StateStoreTest {
    /**
     * 读取state时应识别已过期state
     */
    @Test
    public void shouldNotReturnExpiredState() {
        JvmOauth2StateStore stateStore = new JvmOauth2StateStore();
        stateStore.save(new Oauth2StateContext("expired", "/old", System.currentTimeMillis() - 1),
                1, TimeUnit.MILLISECONDS);
        stateStore.save(new Oauth2StateContext("active", "/new", System.currentTimeMillis() + 1000),
                1, TimeUnit.SECONDS);

        Assertions.assertNull(stateStore.get("expired"));
        Assertions.assertNotNull(stateStore.get("active"));
    }

    /**
     * 瞬时大量写入时应限制最大缓存数量
     */
    @Test
    public void shouldLimitStateCountWhenBurstSaving() {
        JvmOauth2StateStore stateStore = new JvmOauth2StateStore(2);

        stateStore.save(new Oauth2StateContext("state1", "/one", System.currentTimeMillis() + 1000),
                1, TimeUnit.SECONDS);
        stateStore.save(new Oauth2StateContext("state2", "/two", System.currentTimeMillis() + 1000),
                1, TimeUnit.SECONDS);
        stateStore.save(new Oauth2StateContext("state3", "/three", System.currentTimeMillis() + 1000),
                1, TimeUnit.SECONDS);

        Assertions.assertTrue(stateStore.estimatedSize() <= 2);
    }
}
