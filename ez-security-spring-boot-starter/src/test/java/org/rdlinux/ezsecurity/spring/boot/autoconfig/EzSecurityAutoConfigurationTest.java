package org.rdlinux.ezsecurity.spring.boot.autoconfig;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.support.DefaultListableBeanFactory;

/**
 * EzSecurity自动配置测试
 */
public class EzSecurityAutoConfigurationTest {
    /**
     * 开启Redis缓存但未提供redisTemplate时应快速失败
     */
    @Test
    public void shouldFailFastWhenRedisCacheEnabledWithoutRedisTemplate() {
        EzSecurityProperties properties = new EzSecurityProperties();
        properties.setEnableRedisCache(true);

        EzSecurityAutoConfiguration autoConfiguration = new EzSecurityAutoConfiguration(properties);
        DefaultListableBeanFactory beanFactory = new DefaultListableBeanFactory();
        beanFactory.registerSingleton("ezSecurityConfigurationAdvice", new EzSecurityConfigurationAdvice() {
        });

        IllegalStateException exception = Assertions.assertThrows(IllegalStateException.class,
                () -> autoConfiguration.setBeanFactory(beanFactory));

        Assertions.assertTrue(exception.getMessage().contains("ez-security.enable-redis-cache requires redisTemplate"));
    }
}
