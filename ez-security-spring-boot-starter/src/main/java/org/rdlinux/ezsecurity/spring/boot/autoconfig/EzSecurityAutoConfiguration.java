package org.rdlinux.ezsecurity.spring.boot.autoconfig;

import java.io.Serializable;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.stream.Collectors;

import javax.annotation.PostConstruct;
import javax.servlet.Filter;

import org.apache.shiro.SecurityUtils;
import org.apache.shiro.mgt.DefaultSessionStorageEvaluator;
import org.apache.shiro.mgt.DefaultSubjectDAO;
import org.apache.shiro.mgt.SecurityManager;
import org.apache.shiro.realm.Realm;
import org.apache.shiro.session.mgt.SessionManager;
import org.apache.shiro.spring.security.interceptor.AuthorizationAttributeSourceAdvisor;
import org.apache.shiro.subject.Subject;
import org.apache.shiro.subject.SubjectContext;
import org.apache.shiro.web.mgt.DefaultWebSecurityManager;
import org.apache.shiro.web.mgt.DefaultWebSubjectFactory;
import org.apache.shiro.web.servlet.Cookie;
import org.rdlinux.ezsecurity.constant.AuthConstant;
import org.rdlinux.ezsecurity.shiro.content.EzSecurityContent;
import org.rdlinux.ezsecurity.shiro.holder.ErrorConstantHolder;
import org.rdlinux.ezsecurity.shiro.redis.cache.ShiroRedisCacheManager;
import org.rdlinux.ezsecurity.shiro.security.client.AuthClient;
import org.rdlinux.ezsecurity.shiro.security.client.ClientHolder;
import org.rdlinux.ezsecurity.shiro.security.client.impl.ezjwt.EzAuthJwtAuthClient;
import org.rdlinux.ezsecurity.shiro.security.client.impl.oauth2.Oauth2Client;
import org.rdlinux.ezsecurity.shiro.security.client.impl.oauth2.state.RedisOauth2StateStore;
import org.rdlinux.ezsecurity.shiro.security.filter.CorsFilter;
import org.rdlinux.ezsecurity.shiro.security.filter.CunstomRolesAuthorizationFilter;
import org.rdlinux.ezsecurity.shiro.security.filter.CustomFormAuthenticationFilter;
import org.rdlinux.ezsecurity.shiro.security.filter.CustomPermissionsAuthorizationFilter;
import org.rdlinux.ezsecurity.shiro.security.filter.HeartbeatRequestFilter;
import org.rdlinux.ezsecurity.shiro.security.filter.IsAuthenticationFilter;
import org.rdlinux.ezsecurity.shiro.security.filter.LoginFilter;
import org.rdlinux.ezsecurity.shiro.security.filter.LogoutFilter;
import org.rdlinux.ezsecurity.shiro.security.filter.RedirectionFilter;
import org.rdlinux.ezsecurity.shiro.security.filter.urlp.PathPermissionProvider;
import org.rdlinux.ezsecurity.shiro.security.filter.urlp.UrlPermissionFilter;
import org.rdlinux.ezsecurity.shiro.security.interceptor.CustomAuthorizationAttributeSourceAdvisor;
import org.rdlinux.ezsecurity.shiro.security.realm.SecurityRealm;
import org.rdlinux.ezsecurity.shiro.security.rootfilter.secutirylogic.impl.DefaultSecurityLogic;
import org.rdlinux.ezsecurity.shiro.security.session.DefaultSessionKeyStore;
import org.rdlinux.ezsecurity.shiro.security.session.RedisSessionKeyStore;
import org.rdlinux.ezsecurity.shiro.security.session.SecurityShiroRedisSessionDAO;
import org.rdlinux.ezsecurity.shiro.security.session.SecurityWebSessionManager;
import org.rdlinux.ezsecurity.shiro.security.session.SessionKeyStore;
import org.rdlinux.ezsecurity.shiro.spring.ShiroFilterFactoryBean;
import org.springframework.beans.BeansException;
import org.springframework.beans.factory.BeanFactory;
import org.springframework.beans.factory.BeanFactoryAware;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.redis.connection.RedisConnectionFactory;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.data.redis.serializer.StringRedisSerializer;
import org.springframework.lang.NonNull;

import lombok.extern.slf4j.Slf4j;

@Slf4j
@Configuration
@ConditionalOnClass({ EzSecurityProperties.class })
@EnableConfigurationProperties(EzSecurityProperties.class)
public class EzSecurityAutoConfiguration implements BeanFactoryAware {
    private final EzSecurityProperties ezSecurityProperties;
    private BeanFactory beanFactory;
    private List<AuthClient> clients;
    private RedisTemplate<Serializable, Object> redisTemplate;

    public EzSecurityAutoConfiguration(EzSecurityProperties ezSecurityProperties) {
        this.ezSecurityProperties = ezSecurityProperties;
    }

    private EzSecurityConfigurationAdvice getConfigurationAdvice() {
        try {
            return this.beanFactory.getBean(EzSecurityConfigurationAdvice.class);
        } catch (BeansException e) {
            throw new RuntimeException(e);
        }
    }

    /**
     * 设置Bean工厂
     *
     * @param beanFactory Bean工厂
     */
    @Override
    public void setBeanFactory(@NonNull BeanFactory beanFactory) throws BeansException {
        this.beanFactory = beanFactory;
        this.applyPropertiesCustomizers();
        this.initRedisTemplate();
        this.initEzSecurityContent();
    }

    /**
     * 应用属性自定义器
     */
    private void applyPropertiesCustomizers() {
        ObjectProvider<EzSecurityPropertiesCustomizer> customizerProvider = this.beanFactory
                .getBeanProvider(EzSecurityPropertiesCustomizer.class);
        List<EzSecurityPropertiesCustomizer> customizers = customizerProvider.orderedStream()
                .collect(Collectors.toList());
        for (EzSecurityPropertiesCustomizer customizer : customizers) {
            customizer.customize(this.ezSecurityProperties);
        }
    }

    /**
     * 初始化content
     */
    private void initEzSecurityContent() {
        EzSecurityConfigurationAdvice configurationAdvice = this.getConfigurationAdvice();
        EzSecurityContent.setErrorConstantHolder(new ErrorConstantHolder() {
            @Override
            public int getUnAuthenticated() {
                return EzSecurityAutoConfiguration.this.ezSecurityProperties.getUnAuthenticatedCode();
            }

            @Override
            public int getUnAuthorized() {
                return EzSecurityAutoConfiguration.this.ezSecurityProperties.getUnAuthorizedCode();
            }

            @Override
            public String getErrorMsg(int code) {
                if (code == EzSecurityAutoConfiguration.this.ezSecurityProperties.getUnAuthenticatedCode()) {
                    return configurationAdvice.getUnAuthenticatedMsg();
                }
                if (code == EzSecurityAutoConfiguration.this.ezSecurityProperties.getUnAuthorizedCode()) {
                    return configurationAdvice.getUnAuthorizedMsg();
                } else {
                    return ErrorConstantHolder.super.getErrorMsg(code);
                }
            }
        });
        EzSecurityContent.setResponseRetConvert(configurationAdvice.getResponseRetConvert());
    }

    /**
     * 初始化RedisTemplate
     */
    @SuppressWarnings({ "rawtypes" })
    public void initRedisTemplate() {
        if (!this.ezSecurityProperties.isEnableRedisCache()) {
            return;
        }
        if (!this.beanFactory.containsBean("redisTemplate")) {
            throw new IllegalStateException("ez-security.enable-redis-cache requires redisTemplate Bean");
        }
        RedisTemplate redisTemplate = this.beanFactory.getBean("redisTemplate", RedisTemplate.class);
        RedisConnectionFactory connectionFactory = redisTemplate.getConnectionFactory();
        if (connectionFactory == null) {
            throw new IllegalStateException("ez-security.enable-redis-cache requires redisTemplate connection factory");
        }
        final RedisTemplate<Serializable, Object> template = new RedisTemplate<>();
        template.setConnectionFactory(connectionFactory);
        template.setKeySerializer(new StringRedisSerializer());
        template.setHashKeySerializer(new StringRedisSerializer());
        template.afterPropertiesSet();
        this.redisTemplate = template;
    }

    @PostConstruct
    public void init() {
        this.clients = new LinkedList<>();
        this.clients = this.getConfigurationAdvice().getClients(this.clients);
        this.configureOauth2StateStore(this.clients);
        this.clients.sort(Comparator.comparingInt(AuthClient::getOrder));
    }

    /**
     * 配置OAuth2 state存储
     *
     * @param clients 认证客户端列表
     */
    private void configureOauth2StateStore(List<AuthClient> clients) {
        if (!this.ezSecurityProperties.isEnableRedisCache() || clients == null) {
            return;
        }
        for (AuthClient client : clients) {
            this.configureOauth2StateStore(client);
        }
    }

    /**
     * 配置OAuth2 state存储
     *
     * @param client 认证客户端
     */
    private void configureOauth2StateStore(AuthClient client) {
        if (client instanceof Oauth2Client) {
            ((Oauth2Client) client).setOauth2StateStore(new RedisOauth2StateStore(this.redisTemplate,
                    this.ezSecurityProperties.getCachePrefix()));
            return;
        }
        if (client instanceof EzAuthJwtAuthClient) {
            EzAuthJwtAuthClient ezAuthJwtAuthClient = (EzAuthJwtAuthClient) client;
            if (ezAuthJwtAuthClient.getEzAuthOauth2Client() != null) {
                ezAuthJwtAuthClient.getEzAuthOauth2Client().setOauth2StateStore(
                        new RedisOauth2StateStore(this.redisTemplate, this.ezSecurityProperties.getCachePrefix()));
            }
        }
    }

    /**
     * session key存储器
     */
    @Bean
    public SessionKeyStore sessionKeyStore() {
        if (this.ezSecurityProperties.isEnableRedisCache()) {
            return new RedisSessionKeyStore(this.redisTemplate);
        } else {
            return new DefaultSessionKeyStore(this.ezSecurityProperties.getSessionTimeout() * 1000);
        }
    }

    @Bean
    public SecurityRealm securityRealm() {
        SecurityRealm securityRealm = new SecurityRealm(this.ezSecurityProperties.getCachePrefix());
        securityRealm.setAuthClients(this.clients);
        return securityRealm;
    }

    /**
     * 认证client holder
     */
    @Bean
    public ClientHolder clientHolder() {
        AuthClient defaultAuthClient = null;
        String defaultAuthTypeName = this.ezSecurityProperties.getDefaultAuthType();
        if (defaultAuthTypeName == null || defaultAuthTypeName.isEmpty()) {
            defaultAuthTypeName = AuthConstant.USER_AUTH_TYPE;
        }
        for (AuthClient client : this.clients) {
            if (defaultAuthTypeName.equals(client.getAuthType())) {
                defaultAuthClient = client;
                break;
            }
        }
        return new ClientHolder(defaultAuthClient, this.clients);
    }

    /**
     * shiro会话管理
     */
    @Bean
    public SessionManager shiroSessionManage() {
        SecurityWebSessionManager shiroSessionManage = new SecurityWebSessionManager(this.sessionKeyStore(),
                this.clientHolder());
        shiroSessionManage.setEnableSession(this.ezSecurityProperties.getEnableSession());
        // 设置redisSessionDAO
        if (this.ezSecurityProperties.isEnableRedisCache()) {
            shiroSessionManage.setSessionDAO(new SecurityShiroRedisSessionDAO(this.redisTemplate,
                    this.sessionKeyStore(), this.ezSecurityProperties.getCachePrefix()));
        }
        shiroSessionManage.setGlobalSessionTimeout(this.ezSecurityProperties.getSessionTimeout() * 1000);
        Cookie sessionIdCookie = shiroSessionManage.getSessionIdCookie();
        sessionIdCookie.setName(this.ezSecurityProperties.getSessionIdName());
        sessionIdCookie.setPath("/");
        // 启用session并且使用redis, redis有ttl
        if (this.ezSecurityProperties.getEnableSession() && this.ezSecurityProperties.isEnableRedisCache()) {
            // 关闭检查session是否过期
            shiroSessionManage.setSessionValidationSchedulerEnabled(false);
        }
        // 禁用session
        else if (!this.ezSecurityProperties.getEnableSession()) {
            // 关闭检查session是否过期
            shiroSessionManage.setSessionValidationSchedulerEnabled(false);
        }
        return shiroSessionManage;
    }

    /**
     * shiro securityManager
     */
    @Bean
    public SecurityManager shiroSecurityManager(SecurityRealm securityRealm) {
        DefaultWebSecurityManager securityManager = new DefaultWebSecurityManager();
        List<Realm> realms = new ArrayList<>(3);
        realms.add(securityRealm);
        // 自定义realm
        securityManager.setRealms(realms);
        // 设置shrio会话管理
        securityManager.setSessionManager(this.shiroSessionManage());
        // 设置shrio缓存管理
        if (this.ezSecurityProperties.isEnableRedisCache()) {
            securityManager.setCacheManager(new ShiroRedisCacheManager(this.redisTemplate,
                    this.ezSecurityProperties.getCacheTimeout() * 1000));
        }
        // 设置subject工厂
        securityManager.setSubjectFactory(new DefaultWebSubjectFactory() {
            @Override
            public Subject createSubject(final SubjectContext context) {
                // 是否创建session
                context.setSessionCreationEnabled(EzSecurityAutoConfiguration.this.ezSecurityProperties
                        .getEnableSession());
                return super.createSubject(context);
            }
        });
        SecurityUtils.setSecurityManager(securityManager);
        DefaultSubjectDAO subjectDAO = (DefaultSubjectDAO) securityManager.getSubjectDAO();
        DefaultSessionStorageEvaluator sessionStorageEvaluator = (DefaultSessionStorageEvaluator) subjectDAO
                .getSessionStorageEvaluator();
        // 是否启用session存储
        sessionStorageEvaluator.setSessionStorageEnabled(this.ezSecurityProperties.getEnableSession());
        return securityManager;
    }

    /**
     * 开启Shiro的注解(如@RequiresRoles,@RequiresPermissions),需借助SpringAOP扫描使用Shiro注解的类,并在必要时进行安全逻辑验证
     */
    @Bean
    @ConditionalOnMissingBean
    public AuthorizationAttributeSourceAdvisor authorizationAttributeSourceAdvisor(SecurityManager securityManager) {
        AuthorizationAttributeSourceAdvisor authorizationAttributeSourceAdvisor = new CustomAuthorizationAttributeSourceAdvisor();
        authorizationAttributeSourceAdvisor.setSecurityManager(securityManager);
        return authorizationAttributeSourceAdvisor;
    }

    @SuppressWarnings({ "unchecked", "rawtypes" })
    @Bean
    public FilterRegistrationBean delegatingFilterProxy(SecurityManager securityManager) {
        ShiroFilterFactoryBean shiroFilterFactoryBean = new ShiroFilterFactoryBean();
        shiroFilterFactoryBean.setUnauthorizedUrl(null);
        shiroFilterFactoryBean.setSuccessUrl(null);
        shiroFilterFactoryBean.setExcludePatterns(this.ezSecurityProperties.getRootFilterExcludePatterns());
        // 设置shiro security管理器
        shiroFilterFactoryBean.setSecurityManager(securityManager);
        DefaultSecurityLogic securityLogic = new DefaultSecurityLogic();
        securityLogic.setEnableSession(this.ezSecurityProperties.getEnableSession());
        securityLogic.setClientHolder(this.clientHolder());
        securityLogic.setSessionKeyStore(this.sessionKeyStore());
        shiroFilterFactoryBean.setSecurityLogic(securityLogic);
        // 自定义shiro拦截器
        Map<String, Filter> filters = new HashMap<>();
        // 跨域处理拦截器
        filters.put(CorsFilter.name, new CorsFilter());
        filters.put(HeartbeatRequestFilter.name, new HeartbeatRequestFilter());
        filters.put(RedirectionFilter.name, new RedirectionFilter(this.ezSecurityProperties.getRedirections()));
        LogoutFilter logoutFilter = new LogoutFilter();
        filters.put(LogoutFilter.name, logoutFilter);
        LoginFilter loginFilter = new LoginFilter();
        filters.put(LoginFilter.name, loginFilter);
        filters.put(AuthConstant.DEFAULT_AUTHC_FILTER_NAME, new CustomFormAuthenticationFilter());
        filters.put(AuthConstant.DEFAULT_ROLE_FILTER_NAME, new CunstomRolesAuthorizationFilter());
        filters.put(AuthConstant.DEFAULT_PERMISSION_FILTER_NAME, new CustomPermissionsAuthorizationFilter());
        filters.put(IsAuthenticationFilter.NAME, new IsAuthenticationFilter());
        if (this.ezSecurityProperties.isEnableUrlPermissionFilter()) {
            PathPermissionProvider pathPermissionProvider = this.getConfigurationAdvice().getPathPermissionProvider();
            if (pathPermissionProvider == null) {
                throw new IllegalStateException("ez-security.enable-url-permission-filter requires "
                        + "PathPermissionProvider");
            }
            UrlPermissionFilter urlPermissionFilter = new UrlPermissionFilter(pathPermissionProvider);
            urlPermissionFilter.setExcludePaths(this.ezSecurityProperties.getUrlPermissionFilterExcludePaths());
            filters.put(UrlPermissionFilter.NAME, urlPermissionFilter);
        }
        Map<String, Filter> customFilters = this.getConfigurationAdvice().getFilters();
        if (customFilters != null && !customFilters.isEmpty()) {
            filters.putAll(customFilters);
        }
        shiroFilterFactoryBean.setFilters(filters);
        log.debug("配置拦截器的url:{}", this.ezSecurityProperties.getFilterChainDefinitions());
        shiroFilterFactoryBean.setFilterChainDefinitionMap(this.initFilterChainDefinitions(
                this.ezSecurityProperties.getFilterChainDefinitions()));
        shiroFilterFactoryBean.setExceptionHandler(this.getConfigurationAdvice().getShiroFilterExceptionHandler());
        FilterRegistrationBean filterRegistrationBean = new FilterRegistrationBean();
        filterRegistrationBean.setFilter(Objects.requireNonNull(shiroFilterFactoryBean.getObject()));
        filterRegistrationBean.addUrlPatterns("/*");
        filterRegistrationBean.setName("ezSecurityFilter");
        filterRegistrationBean.setOrder(this.ezSecurityProperties.getRootFilterOrder());
        filterRegistrationBean.setEnabled(true);
        return filterRegistrationBean;
    }

    /**
     * 初始化拦截器链定义
     */
    private Map<String, String> initFilterChainDefinitions(Map<String, String> filterChainDefinitions) {
        if (!this.ezSecurityProperties.isEnableUrlPermissionFilter()) {
            return filterChainDefinitions;
        }
        if (filterChainDefinitions == null) {
            filterChainDefinitions = new HashMap<>();
        }

        if (filterChainDefinitions.isEmpty()) {
            filterChainDefinitions.put("/**", UrlPermissionFilter.NAME);
        } else {
            filterChainDefinitions.replaceAll((path, filterValue) -> {
                if (filterValue.contains("anon")) {
                    return filterValue;
                }
                return filterValue + "," + UrlPermissionFilter.NAME;
            });
        }
        return filterChainDefinitions;
    }

}
