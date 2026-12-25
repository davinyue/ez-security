package org.rdlinux.ezsecurity.spring.boot.autoconfig;

import org.apache.shiro.mgt.SecurityManager;
import org.apache.shiro.subject.Subject;
import org.apache.shiro.web.filter.authc.AnonymousFilter;
import org.apache.shiro.web.filter.mgt.DefaultFilterChainManager;
import org.apache.shiro.web.filter.mgt.NamedFilterList;
import org.apache.shiro.web.filter.mgt.PathMatchingFilterChainResolver;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.rdlinux.ezsecurity.constant.AuthConstant;
import org.rdlinux.ezsecurity.oauth2.service.impl.DefaultOauth2Service;
import org.rdlinux.ezsecurity.shiro.security.client.AuthClient;
import org.rdlinux.ezsecurity.shiro.security.client.impl.oauth2.Oauth2Client;
import org.rdlinux.ezsecurity.shiro.security.client.impl.oauth2.state.RedisOauth2StateStore;
import org.rdlinux.ezsecurity.shiro.security.filter.CorsFilter;
import org.rdlinux.ezsecurity.shiro.security.filter.CunstomRolesAuthorizationFilter;
import org.rdlinux.ezsecurity.shiro.security.filter.CustomFormAuthenticationFilter;
import org.rdlinux.ezsecurity.shiro.security.filter.urlp.PathPermissionInfo;
import org.rdlinux.ezsecurity.shiro.security.filter.urlp.PathPermissionProvider;
import org.rdlinux.ezsecurity.shiro.security.filter.urlp.UrlPermissionFilter;
import org.rdlinux.ezsecurity.shiro.security.profile.SubjectProfile;
import org.rdlinux.ezsecurity.shiro.security.rootfilter.ShiroRootFilter;
import org.springframework.beans.factory.support.DefaultListableBeanFactory;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.data.redis.core.RedisTemplate;

import javax.servlet.Filter;
import javax.servlet.ServletRequest;
import java.io.Serializable;
import java.lang.reflect.Field;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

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
        properties.setRedisCacheEnabled(true);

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
        properties.setUrlPermissionFilterEnabled(true);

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
     * 启用Redis缓存时应为OAuth2客户端配置Redis state存储
     *
     * @throws Exception 反射异常
     */
    @Test
    public void shouldUseRedisOauth2StateStoreWhenRedisCacheEnabled() throws Exception {
        EzSecurityProperties properties = new EzSecurityProperties();
        properties.setRedisCacheEnabled(true);
        Oauth2Client oauth2Client = EzSecurityAutoConfigurationTest.oauth2Client();
        EzSecurityAutoConfiguration autoConfiguration = new EzSecurityAutoConfiguration(properties);
        DefaultListableBeanFactory beanFactory = new DefaultListableBeanFactory();
        beanFactory.registerSingleton("ezSecurityConfigurationAdvice", new TestEzSecurityConfigurationAdvice(
                Collections.singletonList(oauth2Client)));
        EzSecurityAutoConfigurationTest.setField(autoConfiguration, "beanFactory", beanFactory);
        EzSecurityAutoConfigurationTest.setField(autoConfiguration, "redisTemplate", new RedisTemplate<Serializable,
                Object>());

        autoConfiguration.init();

        Assertions.assertTrue(oauth2Client.getOauth2StateStore() instanceof RedisOauth2StateStore);
    }

    /**
     * 开启 URL 权限过滤器时，带 noUrlp 指令的路径应跳过挂载 urlPermissionFilter 且保留原有过滤器
     */
    @Test
    public void shouldSkipUrlPermissionFilterWhenNoUrlpDirectiveConfigured() {
        EzSecurityProperties properties = new EzSecurityProperties();
        properties.setUrlPermissionFilterEnabled(true);
        Map<String, String> definitions = new LinkedHashMap<>();
        definitions.put("/actuator/health", "cors,noUrlp");
        definitions.put("/eureka/**", "authc,roles[\"spring:application\",\"extra\"],noUrlp");
        definitions.put("/only-no-urlp", "noUrlp");
        definitions.put("/login", "anon");
        definitions.put("/explicit", "authc,urlPermissionFilter");
        definitions.put("/admin/**", "authc");
        properties.setFilterChainDefinitions(definitions);

        DefaultFilterChainManager chainManager = EzSecurityAutoConfigurationTest.buildChainManager(properties,
                () -> new PathPermissionInfo().setVersion("v1").setDefs(Collections.emptyList()));

        NamedFilterList healthChain = chainManager.getChain("/actuator/health");
        Assertions.assertEquals(1, healthChain.size());
        Assertions.assertTrue(healthChain.get(0) instanceof CorsFilter);

        NamedFilterList eurekaChain = chainManager.getChain("/eureka/**");
        Assertions.assertEquals(2, eurekaChain.size());
        Assertions.assertTrue(eurekaChain.get(0) instanceof CustomFormAuthenticationFilter);
        Assertions.assertTrue(eurekaChain.get(1) instanceof CunstomRolesAuthorizationFilter);

        NamedFilterList onlyNoUrlpChain = chainManager.getChain("/only-no-urlp");
        Assertions.assertEquals(1, onlyNoUrlpChain.size());
        Assertions.assertTrue(onlyNoUrlpChain.get(0) instanceof AnonymousFilter);

        NamedFilterList loginChain = chainManager.getChain("/login");
        Assertions.assertEquals(1, loginChain.size());
        Assertions.assertTrue(loginChain.get(0) instanceof AnonymousFilter);

        NamedFilterList explicitChain = chainManager.getChain("/explicit");
        Assertions.assertEquals(2, explicitChain.size());
        Assertions.assertTrue(explicitChain.get(0) instanceof CustomFormAuthenticationFilter);
        Assertions.assertTrue(explicitChain.get(1) instanceof UrlPermissionFilter);

        NamedFilterList adminChain = chainManager.getChain("/admin/**");
        Assertions.assertEquals(2, adminChain.size());
        Assertions.assertTrue(adminChain.get(0) instanceof CustomFormAuthenticationFilter);
        Assertions.assertTrue(adminChain.get(1) instanceof UrlPermissionFilter);

        Assertions.assertEquals("cors,noUrlp", properties.getFilterChainDefinitions().get("/actuator/health"));
        Assertions.assertEquals("authc", properties.getFilterChainDefinitions().get("/admin/**"));
    }

    /**
     * 关闭 URL 权限过滤器时，仍应剥离 noUrlp 指令避免 Shiro 启动报未知过滤器异常
     */
    @Test
    public void shouldStripNoUrlpDirectiveWhenUrlPermissionFilterDisabled() {
        EzSecurityProperties properties = new EzSecurityProperties();
        properties.setUrlPermissionFilterEnabled(false);
        Map<String, String> definitions = new LinkedHashMap<>();
        definitions.put("/eureka/**", "authc,roles[\"spring:application\"],noUrlp");
        definitions.put("/only-no-urlp", "noUrlp");
        properties.setFilterChainDefinitions(definitions);

        DefaultFilterChainManager chainManager = EzSecurityAutoConfigurationTest.buildChainManager(properties, null);

        NamedFilterList eurekaChain = chainManager.getChain("/eureka/**");
        Assertions.assertEquals(2, eurekaChain.size());
        Assertions.assertTrue(eurekaChain.get(0) instanceof CustomFormAuthenticationFilter);
        Assertions.assertTrue(eurekaChain.get(1) instanceof CunstomRolesAuthorizationFilter);

        NamedFilterList onlyNoUrlpChain = chainManager.getChain("/only-no-urlp");
        Assertions.assertEquals(1, onlyNoUrlpChain.size());
        Assertions.assertTrue(onlyNoUrlpChain.get(0) instanceof AnonymousFilter);
    }

    /**
     * 构建 Shiro FilterChainManager 供单元测试校验过滤链展开结果
     *
     * @param properties             ez-security 配置
     * @param pathPermissionProvider 可选的路径权限提供者
     * @return 构建完成的 Shiro 过滤链管理器
     */
    @SuppressWarnings("rawtypes")
    private static DefaultFilterChainManager buildChainManager(EzSecurityProperties properties,
                                                               PathPermissionProvider pathPermissionProvider) {
        EzSecurityAutoConfiguration autoConfiguration = new EzSecurityAutoConfiguration(properties);
        DefaultListableBeanFactory beanFactory = new DefaultListableBeanFactory();
        beanFactory.registerSingleton("ezSecurityConfigurationAdvice",
                new TestEzSecurityConfigurationAdvice(null, pathPermissionProvider));
        autoConfiguration.setBeanFactory(beanFactory);
        autoConfiguration.init();
        SecurityManager securityManager = autoConfiguration.shiroSecurityManager(autoConfiguration.securityRealm());
        FilterRegistrationBean registrationBean = autoConfiguration.delegatingFilterProxy(securityManager);
        Filter filter = registrationBean.getFilter();
        Assertions.assertTrue(filter instanceof ShiroRootFilter);
        ShiroRootFilter rootFilter = (ShiroRootFilter) filter;
        PathMatchingFilterChainResolver resolver = (PathMatchingFilterChainResolver) rootFilter.getFilterChainResolver();
        return (DefaultFilterChainManager) resolver.getFilterChainManager();
    }

    /**
     * 测试用配置建议
     */
    private static class TestEzSecurityConfigurationAdvice implements EzSecurityConfigurationAdvice {
        private final List<AuthClient> customClients;
        private final PathPermissionProvider pathPermissionProvider;

        /**
         * 构造函数
         */
        public TestEzSecurityConfigurationAdvice() {
            this(null, null);
        }

        /**
         * 构造函数
         *
         * @param customClients 自定义客户端
         */
        public TestEzSecurityConfigurationAdvice(List<AuthClient> customClients) {
            this(customClients, null);
        }

        /**
         * 构造函数
         *
         * @param customClients          自定义客户端
         * @param pathPermissionProvider 路径权限提供者
         */
        public TestEzSecurityConfigurationAdvice(List<AuthClient> customClients,
                                                 PathPermissionProvider pathPermissionProvider) {
            this.customClients = customClients;
            this.pathPermissionProvider = pathPermissionProvider;
        }

        /**
         * 获取路径权限提供者
         *
         * @return 路径权限提供者
         */
        @Override
        public PathPermissionProvider getPathPermissionProvider() {
            return this.pathPermissionProvider;
        }

        /**
         * 自定义支持的client
         *
         * @param clients 已存在的client
         * @return 所有支持的client
         */
        @Override
        public List<AuthClient> getClients(List<AuthClient> clients) {
            if (this.customClients != null) {
                clients.addAll(this.customClients);
                return clients;
            }
            clients.add(new TestAuthClient());
            return clients;
        }
    }

    /**
     * 创建OAuth2客户端
     *
     * @return OAuth2客户端
     */
    private static Oauth2Client oauth2Client() {
        DefaultOauth2Service oauth2Service = new DefaultOauth2Service();
        oauth2Service.setClientId("client-id");
        oauth2Service.setAuthorizationBaseUrl("https://oauth.example.com/authorize");
        oauth2Service.setRedirectUri("https://app.example.com/callback");
        oauth2Service.setScope("base");
        Oauth2Client oauth2Client = new Oauth2Client(oauth2Service, "/callback", "code");
        oauth2Client.setName(AuthConstant.USER_AUTH_TYPE);
        oauth2Client.setProfileCreator(credentials -> new SubjectProfile("user-1"));
        return oauth2Client;
    }

    /**
     * 设置字段值
     *
     * @param target    目标对象
     * @param fieldName 字段名称
     * @param value     字段值
     * @throws Exception 反射异常
     */
    private static void setField(Object target, String fieldName, Object value) throws Exception {
        Field field = target.getClass().getDeclaredField(fieldName);
        field.setAccessible(true);
        field.set(target, value);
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
