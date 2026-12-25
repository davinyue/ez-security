package org.rdlinux.ezsecurity.spring.boot.autoconfig;

import lombok.extern.slf4j.Slf4j;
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
import org.rdlinux.ezsecurity.shiro.security.filter.*;
import org.rdlinux.ezsecurity.shiro.security.filter.urlp.PathPermissionProvider;
import org.rdlinux.ezsecurity.shiro.security.filter.urlp.UrlPermissionFilter;
import org.rdlinux.ezsecurity.shiro.security.interceptor.CustomAuthorizationAttributeSourceAdvisor;
import org.rdlinux.ezsecurity.shiro.security.realm.SecurityRealm;
import org.rdlinux.ezsecurity.shiro.security.rootfilter.secutirylogic.impl.DefaultSecurityLogic;
import org.rdlinux.ezsecurity.shiro.security.session.*;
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

import javax.annotation.PostConstruct;
import javax.servlet.Filter;
import java.io.Serializable;
import java.util.*;
import java.util.stream.Collectors;

@Slf4j
@Configuration
@ConditionalOnClass({EzSecurityProperties.class})
@EnableConfigurationProperties(EzSecurityProperties.class)
public class EzSecurityAutoConfiguration implements BeanFactoryAware {
    /**
     * 匿名放行过滤器名称
     */
    private static final String ANON_FILTER_NAME = "anon";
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
    @SuppressWarnings({"rawtypes"})
    public void initRedisTemplate() {
        if (!this.ezSecurityProperties.isRedisCacheEnabled()) {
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
        if (!this.ezSecurityProperties.isRedisCacheEnabled() || clients == null) {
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
        if (this.ezSecurityProperties.isRedisCacheEnabled()) {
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
        shiroSessionManage.setEnableSession(this.ezSecurityProperties.getSessionEnabled());
        // 设置redisSessionDAO
        if (this.ezSecurityProperties.isRedisCacheEnabled()) {
            shiroSessionManage.setSessionDAO(new SecurityShiroRedisSessionDAO(this.redisTemplate,
                    this.sessionKeyStore(), this.ezSecurityProperties.getCachePrefix()));
        }
        shiroSessionManage.setGlobalSessionTimeout(this.ezSecurityProperties.getSessionTimeout() * 1000);
        Cookie sessionIdCookie = shiroSessionManage.getSessionIdCookie();
        sessionIdCookie.setName(this.ezSecurityProperties.getSessionIdName());
        sessionIdCookie.setPath("/");
        // 启用session并且使用redis, redis有ttl
        if (this.ezSecurityProperties.getSessionEnabled() && this.ezSecurityProperties.isRedisCacheEnabled()) {
            // 关闭检查session是否过期
            shiroSessionManage.setSessionValidationSchedulerEnabled(false);
        }
        // 禁用session
        else if (!this.ezSecurityProperties.getSessionEnabled()) {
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
        if (this.ezSecurityProperties.isRedisCacheEnabled()) {
            securityManager.setCacheManager(new ShiroRedisCacheManager(this.redisTemplate,
                    this.ezSecurityProperties.getCacheTimeout() * 1000));
        }
        // 设置subject工厂
        securityManager.setSubjectFactory(new DefaultWebSubjectFactory() {
            @Override
            public Subject createSubject(final SubjectContext context) {
                // 是否创建session
                context.setSessionCreationEnabled(EzSecurityAutoConfiguration.this.ezSecurityProperties
                        .getSessionEnabled());
                return super.createSubject(context);
            }
        });
        SecurityUtils.setSecurityManager(securityManager);
        DefaultSubjectDAO subjectDAO = (DefaultSubjectDAO) securityManager.getSubjectDAO();
        DefaultSessionStorageEvaluator sessionStorageEvaluator = (DefaultSessionStorageEvaluator) subjectDAO
                .getSessionStorageEvaluator();
        // 是否启用session存储
        sessionStorageEvaluator.setSessionStorageEnabled(this.ezSecurityProperties.getSessionEnabled());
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

    @SuppressWarnings({"unchecked", "rawtypes"})
    @Bean
    public FilterRegistrationBean delegatingFilterProxy(SecurityManager securityManager) {
        ShiroFilterFactoryBean shiroFilterFactoryBean = new ShiroFilterFactoryBean();
        shiroFilterFactoryBean.setUnauthorizedUrl(null);
        shiroFilterFactoryBean.setSuccessUrl(null);
        shiroFilterFactoryBean.setExcludePatterns(this.ezSecurityProperties.getRootFilterExcludePatterns());
        // 设置shiro security管理器
        shiroFilterFactoryBean.setSecurityManager(securityManager);
        DefaultSecurityLogic securityLogic = new DefaultSecurityLogic();
        securityLogic.setEnableSession(this.ezSecurityProperties.getSessionEnabled());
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
        if (this.ezSecurityProperties.isUrlPermissionFilterEnabled()) {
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
     * 初始化拦截器链定义，统一处理 {@code noUrlp} 排除指令与 {@code urlPermissionFilter} 自动追加
     *
     * @param filterChainDefinitions 原始过滤器链定义
     * @return 处理后的过滤器链定义
     */
    private Map<String, String> initFilterChainDefinitions(Map<String, String> filterChainDefinitions) {
        boolean urlPermissionEnabled = this.ezSecurityProperties.isUrlPermissionFilterEnabled();
        if (filterChainDefinitions == null || filterChainDefinitions.isEmpty()) {
            Map<String, String> result = new LinkedHashMap<>();
            if (urlPermissionEnabled) {
                result.put("/**", UrlPermissionFilter.NAME);
            }
            return result;
        }
        Map<String, String> result = new LinkedHashMap<>(filterChainDefinitions.size());
        for (Map.Entry<String, String> entry : filterChainDefinitions.entrySet()) {
            result.put(entry.getKey(), this.resolveFilterChainDefinition(entry.getValue(), urlPermissionEnabled));
        }
        return result;
    }

    /**
     * 解析单条路径的过滤器链定义，剥离 {@code noUrlp} 指令并按需追加 {@code urlPermissionFilter}
     *
     * @param filterValue          原始过滤器链表达式
     * @param urlPermissionEnabled 是否启用 URL 权限过滤器
     * @return 规范化后的过滤器链表达式
     */
    private String resolveFilterChainDefinition(String filterValue, boolean urlPermissionEnabled) {
        List<String> tokens = this.splitFilterTokens(filterValue);
        List<String> keptTokens = new ArrayList<>(tokens.size() + 1);
        boolean excludeUrlPermission = false;
        boolean hasAnon = false;
        boolean hasUrlPermissionFilter = false;
        for (String token : tokens) {
            String filterName = this.extractFilterName(token);
            if (UrlPermissionFilter.EXCLUDE_DIRECTIVE.equals(filterName)) {
                excludeUrlPermission = true;
                continue;
            }
            if (ANON_FILTER_NAME.equals(filterName)) {
                hasAnon = true;
            } else if (UrlPermissionFilter.NAME.equals(filterName)) {
                hasUrlPermissionFilter = true;
            }
            keptTokens.add(token);
        }
        if (urlPermissionEnabled && !excludeUrlPermission && !hasAnon && !hasUrlPermissionFilter) {
            keptTokens.add(UrlPermissionFilter.NAME);
        }
        if (keptTokens.isEmpty()) {
            return ANON_FILTER_NAME;
        }
        return String.join(",", keptTokens);
    }

    /**
     * 按顶层逗号拆分过滤器链表达式，忽略中括号及引号内部逗号
     *
     * @param filterValue 过滤器链表达式
     * @return 拆分并去除首尾空白后的过滤器项列表
     */
    private List<String> splitFilterTokens(String filterValue) {
        List<String> tokens = new ArrayList<>();
        if (filterValue == null || filterValue.trim().isEmpty()) {
            return tokens;
        }
        StringBuilder current = new StringBuilder();
        int bracketDepth = 0;
        boolean inSingleQuote = false;
        boolean inDoubleQuote = false;
        boolean escaped = false;
        for (int i = 0; i < filterValue.length(); i++) {
            char ch = filterValue.charAt(i);
            if (escaped) {
                current.append(ch);
                escaped = false;
                continue;
            }
            if (ch == '\\' && (inSingleQuote || inDoubleQuote)) {
                current.append(ch);
                escaped = true;
                continue;
            }
            if (ch == '\'' && !inDoubleQuote) {
                inSingleQuote = !inSingleQuote;
                current.append(ch);
                continue;
            }
            if (ch == '"' && !inSingleQuote) {
                inDoubleQuote = !inDoubleQuote;
                current.append(ch);
                continue;
            }
            if (!inSingleQuote && !inDoubleQuote) {
                if (ch == '[') {
                    bracketDepth++;
                } else if (ch == ']' && bracketDepth > 0) {
                    bracketDepth--;
                } else if (ch == ',' && bracketDepth == 0) {
                    String token = current.toString().trim();
                    if (!token.isEmpty()) {
                        tokens.add(token);
                    }
                    current.setLength(0);
                    continue;
                }
            }
            current.append(ch);
        }
        String lastToken = current.toString().trim();
        if (!lastToken.isEmpty()) {
            tokens.add(lastToken);
        }
        return tokens;
    }

    /**
     * 提取单个过滤器项的名称（去除可选的 {@code [...]} 配置参数）
     *
     * @param token 单个过滤器项
     * @return 过滤器名称
     */
    private String extractFilterName(String token) {
        int bracketIndex = token.indexOf('[');
        if (bracketIndex >= 0) {
            return token.substring(0, bracketIndex).trim();
        }
        return token.trim();
    }

}
