package org.rdlinux.ezsecurity.spring.boot.autoconfig;

import org.apache.shiro.mgt.SecurityManager;
import org.apache.shiro.subject.Subject;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.rdlinux.ezsecurity.constant.AuthConstant;
import org.rdlinux.ezsecurity.shiro.security.client.AuthClient;
import org.rdlinux.ezsecurity.shiro.security.profile.SubjectProfile;
import org.springframework.beans.factory.support.DefaultListableBeanFactory;

import javax.servlet.ServletRequest;
import java.util.List;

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

    /**
     * 开启URL权限过滤器但未提供PathPermissionProvider时应快速失败
     */
    @Test
    public void shouldFailFastWhenUrlPermissionFilterEnabledWithoutPathPermissionProvider() {
        EzSecurityProperties properties = new EzSecurityProperties();
        properties.setEnableUrlPermissionFilter(true);

        EzSecurityAutoConfiguration autoConfiguration = new EzSecurityAutoConfiguration(properties);
        DefaultListableBeanFactory beanFactory = new DefaultListableBeanFactory();
        beanFactory.registerSingleton("ezSecurityConfigurationAdvice", new TestEzSecurityConfigurationAdvice());
        autoConfiguration.setBeanFactory(beanFactory);
        autoConfiguration.init();
        SecurityManager securityManager = autoConfiguration.shiroSecurityManager(autoConfiguration.securityRealm());

        IllegalStateException exception = Assertions.assertThrows(IllegalStateException.class,
                () -> autoConfiguration.delegatingFilterProxy(securityManager));

        Assertions.assertTrue(exception.getMessage().contains("ez-security.enable-url-permission-filter requires "
                + "PathPermissionProvider"));
    }

    /**
     * 测试用配置建议
     */
    private static class TestEzSecurityConfigurationAdvice implements EzSecurityConfigurationAdvice {
        /**
         * 自定义支持的client
         *
         * @param clients 已存在的client
         * @return 所有支持的client
         */
        @Override
        public List<AuthClient> getClients(List<AuthClient> clients) {
            clients.add(new TestAuthClient());
            return clients;
        }
    }

    /**
     * 测试用认证客户端
     */
    private static class TestAuthClient implements AuthClient {
        /**
         * 初始化
         */
        @Override
        public void init() {
        }

        /**
         * 获取认证类型
         *
         * @return 认证类型
         */
        @Override
        public String getAuthType() {
            return AuthConstant.USER_AUTH_TYPE;
        }

        /**
         * 是否根据认证类型支持请求
         *
         * @param request 请求
         * @return 是否支持
         */
        @Override
        public boolean isSupportByName(ServletRequest request) {
            return false;
        }

        /**
         * 是否根据凭证支持请求
         *
         * @param request 请求
         * @return 是否支持
         */
        @Override
        public boolean isSupportByToken(ServletRequest request) {
            return false;
        }

        /**
         * 获取请求方属性
         *
         * @param request 请求
         * @return 请求方属性
         */
        @Override
        public SubjectProfile getSubjectProfile(ServletRequest request) {
            return null;
        }

        /**
         * 获取登录地址
         *
         * @param request 请求
         * @return 登录地址
         */
        @Override
        public String getAuthUrl(ServletRequest request) {
            return null;
        }

        /**
         * 获取会话ID映射key
         *
         * @param request 请求
         * @return 会话ID映射key
         */
        @Override
        public String getSessionIdKey(ServletRequest request) {
            return null;
        }

        /**
         * 是否惰性认证
         *
         * @return 是否惰性认证
         */
        @Override
        public boolean lazyAuth() {
            return false;
        }

        /**
         * 判断当前subject是否允许访问
         *
         * @param subject subject对象
         * @return 是否允许访问
         */
        @Override
        public boolean isAccessAllowed(Subject subject) {
            return false;
        }

        /**
         * 找不到sessionId时是否启用cookie中的sessionId
         *
         * @return 是否启用
         */
        @Override
        public boolean enableCookieSessionId() {
            return false;
        }
    }
}
