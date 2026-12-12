package org.rdlinux.ezsecurity.spring.boot.autoconfig;

import lombok.Getter;
import lombok.Setter;
import org.rdlinux.ezsecurity.constant.AuthConstant;
import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.List;
import java.util.Map;
import java.util.Set;

@Getter
@Setter
@ConfigurationProperties(prefix = "ez-security")
public class EzSecurityProperties {
    /**
     * url路径需要的过滤器, 注意应该使用LinkedHashMap进行赋值来保证路径的匹配顺序, 当一个路径匹配到一个规则时, 后续的规则不再匹配
     */
    private Map<String, String> filterChainDefinitions;
    /**
     * 会话过期时间,单位秒
     */
    private long sessionTimeout = 60 * 60 * 2;
    /**
     * 用户授权信息缓存过期时间,单位秒
     */
    private long cacheTimeout = 120;
    /**
     * 是否启用session
     */
    private Boolean sessionEnabled = false;
    /**
     * 启用redis缓存shiro信息,可实现分布式session共享
     */
    private boolean redisCacheEnabled = false;
    /**
     * 重定向配置,需要配置重定向拦截器（redirection）,否则不生效
     */
    private Map<String, String> redirections;
    /**
     * 自定义缓存前缀
     */
    private String cachePrefix;
    /**
     * 默认认证类型
     */
    private String defaultAuthType;
    /**
     * 未认证错误码
     */
    private int unAuthenticatedCode = 1203;
    /**
     * 未授权错误码
     */
    private int unAuthorizedCode = 1403;
    /**
     * shiro根拦截器排除路径列表,支持 Ant 风格路径模式
     */
    private Set<String> rootFilterExcludePatterns;
    /**
     * shiro根拦截器执行顺序,
     * TraceWebServletAutoConfiguration配置traceWebFilter时,
     * 指定了该filter的默认顺序为TraceHttpAutoConfiguration.TRACING_FILTER_ORDER,
     * 它的值为Integer.MIN_VALUE + 5， 此处配置为Integer.MIN_VALUE + 6是为了让链路追踪拦截器
     * 在shiro拦截器的前面执行, 方便初始化链路追踪信息
     */
    private int rootFilterOrder = Integer.MIN_VALUE + 6;
    /**
     * 会话id cookie名称
     */
    public String sessionIdName = AuthConstant.SESSION_ID_COOKIE_NAME;
    /**
     * 启用url权限拦截器
     */
    private boolean urlPermissionFilterEnabled = false;
    /**
     * url权限拦截器排除路径列表, 支持 Nginx 风格路径规则
     */
    private List<String> urlPermissionFilterExcludePaths;
}
