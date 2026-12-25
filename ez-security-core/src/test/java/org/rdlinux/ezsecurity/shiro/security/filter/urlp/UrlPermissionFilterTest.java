package org.rdlinux.ezsecurity.shiro.security.filter.urlp;

import com.github.benmanes.caffeine.cache.Cache;
import org.apache.shiro.subject.Subject;
import org.apache.shiro.util.ThreadContext;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.rdlinux.ErrorCodeException;
import org.rdlinux.ezsecurity.shiro.content.EzSecurityContent;

import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;
import javax.servlet.http.HttpServletRequest;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.lang.reflect.Proxy;
import java.util.Collections;

/**
 * URL权限拦截器测试
 */
public class UrlPermissionFilterTest {
    /**
     * 首次加载规则失败时应拒绝请求
     */
    @Test
    public void shouldRejectRequestWhenInitialRulesLoadFails() {
        TestUrlPermissionFilter filter = new TestUrlPermissionFilter(() -> {
            throw new IllegalStateException("load failed");
        });

        IllegalStateException exception = Assertions.assertThrows(IllegalStateException.class,
                () -> filter.preHandle(UrlPermissionFilterTest.request("/secure"),
                        UrlPermissionFilterTest.response()));

        Assertions.assertTrue(exception.getMessage().contains("Failed to initialize UrlPermissionFilter rules"));
    }

    /**
     * 已有规则时刷新失败应继续使用旧规则
     */
    @Test
    public void shouldKeepExistingRulesWhenRefreshFails() {
        SwitchablePathPermissionProvider provider = new SwitchablePathPermissionProvider();
        TestUrlPermissionFilter filter = new TestUrlPermissionFilter(provider);
        filter.init();

        provider.setFail(true);

        Assertions.assertDoesNotThrow(filter::refreshDefs);
        Assertions.assertTrue(filter.preHandle(UrlPermissionFilterTest.request("/secure"),
                UrlPermissionFilterTest.response()));
    }

    /**
     * 命中本地排除路径时应在远端规则初始化前直接放行
     */
    @Test
    public void shouldAllowLocalExcludedPathBeforeRemoteRulesInitialized() {
        TestUrlPermissionFilter filter = new TestUrlPermissionFilter(() -> {
            throw new IllegalStateException("load failed");
        });
        filter.setExcludePaths(Collections.singletonList("^~ /api/public/"));

        Assertions.assertTrue(filter.preHandle(UrlPermissionFilterTest.request("/api/public/ping"),
                UrlPermissionFilterTest.response()));
    }

    /**
     * 含 .. 路径段（含编码与 matrix 参数变形）的请求应直接拒绝，不得绕过排除路径或进入后续匹配
     */
    @Test
    public void shouldRejectPathTraversalEvenWithExcludePrefix() {
        TestUrlPermissionFilter filter = new TestUrlPermissionFilter(() -> {
            throw new IllegalStateException("load failed");
        });
        filter.setExcludePaths(Collections.singletonList("^~ /eureka/"));

        String[] bypassUris = new String[]{
                "/eureka/../admin/application/getPageInfo",
                "/eureka/%2e%2e/admin/application/getPageInfo",
                "/eureka/..;a=1/admin/application/getPageInfo",
                "/eureka/..",
                "/../admin/save"
        };
        for (String bypassUri : bypassUris) {
            ErrorCodeException exception = Assertions.assertThrows(ErrorCodeException.class,
                    () -> filter.preHandle(UrlPermissionFilterTest.request(bypassUri),
                            UrlPermissionFilterTest.response()),
                    "URI should be rejected directly: " + bypassUri);
            Assertions.assertEquals(EzSecurityContent.getErrorConstantHolder().getUnAuthorized(),
                    exception.getErrorCode());
        }
    }

    /**
     * 包含路径参数、重复斜杠、单点目录及上下文路径的请求应规范化后再匹配动态路由权限规则
     */
    @Test
    public void shouldNormalizePathBeforeMatchingDynamicRules() {
        PathPermissionDef protectedDef = new PathPermissionDef()
                .setPath("= /admin/application/save")
                .setNeedLogin(true)
                .setPermissions(Collections.singleton("app:save"));
        TestUrlPermissionFilter filter = new TestUrlPermissionFilter(() -> new PathPermissionInfo()
                .setVersion("v1")
                .setDefs(Collections.singletonList(protectedDef)));
        filter.init();

        ThreadContext.bind(UrlPermissionFilterTest.unauthenticatedSubject());
        try {
            ServletRequest[] requests = new ServletRequest[]{
                    UrlPermissionFilterTest.request("/admin;a=1/application/save;jsessionid=123"),
                    UrlPermissionFilterTest.request("/admin//application///save"),
                    UrlPermissionFilterTest.request("/admin/./application/save"),
                    UrlPermissionFilterTest.request("/ctx/admin/application/save", "/ctx"),
                    UrlPermissionFilterTest.request("/ctx/admin;x=1//./application/save;v=1", "/ctx")
            };
            for (ServletRequest req : requests) {
                ErrorCodeException exception = Assertions.assertThrows(ErrorCodeException.class,
                        () -> filter.preHandle(req, UrlPermissionFilterTest.response()));
                Assertions.assertEquals(EzSecurityContent.getErrorConstantHolder().getUnAuthenticated(),
                        exception.getErrorCode());
            }
        } finally {
            ThreadContext.unbindSubject();
        }
    }

    /**
     * 配置上下文路径时应剥离上下文路径后再命中本地排除规则
     */
    @Test
    public void shouldStripContextPathBeforeExcludeCheck() {
        TestUrlPermissionFilter filter = new TestUrlPermissionFilter(() -> {
            throw new IllegalStateException("load failed");
        });
        filter.setExcludePaths(Collections.singletonList("^~ /api/public/"));

        Assertions.assertTrue(filter.preHandle(
                UrlPermissionFilterTest.request("/app/api/public/ping", "/app"),
                UrlPermissionFilterTest.response()));
    }

    /**
     * 含编码分隔符、反斜杠、非法百分号编码或越过根路径/上下文路径的请求应直接拒绝
     */
    @Test
    public void shouldRejectIllegalOrEscapingPaths() {
        TestUrlPermissionFilter filter = new TestUrlPermissionFilter(() -> {
            throw new IllegalStateException("load failed");
        });
        filter.setExcludePaths(Collections.singletonList("^~ /eureka/"));

        ServletRequest[] illegalRequests = new ServletRequest[]{
                UrlPermissionFilterTest.request("/eureka/%2f../admin/save"),
                UrlPermissionFilterTest.request("/eureka/%5c../admin/save"),
                UrlPermissionFilterTest.request("/eureka/\\../admin/save"),
                UrlPermissionFilterTest.request("/../admin/save"),
                UrlPermissionFilterTest.request("/api/%ZZ"),
                UrlPermissionFilterTest.request("/app/../other", "/app")
        };
        for (ServletRequest req : illegalRequests) {
            ErrorCodeException exception = Assertions.assertThrows(ErrorCodeException.class,
                    () -> filter.preHandle(req, UrlPermissionFilterTest.response()));
            Assertions.assertEquals(EzSecurityContent.getErrorConstantHolder().getUnAuthorized(),
                    exception.getErrorCode());
        }
    }

    /**
     * 百分比解码路径段时应保留加号字面量并正确解码 UTF-8 字符
     */
    @Test
    public void shouldPreservePlusAndDecodeUtf8InPathSegment() {
        PathPermissionDef utf8Def = new PathPermissionDef()
                .setPath("= /api/a+b/中文")
                .setNeedLogin(true)
                .setPermissions(Collections.singleton("perm:read"));
        TestUrlPermissionFilter filter = new TestUrlPermissionFilter(() -> new PathPermissionInfo()
                .setVersion("v1")
                .setDefs(Collections.singletonList(utf8Def)));
        filter.init();

        ThreadContext.bind(UrlPermissionFilterTest.unauthenticatedSubject());
        try {
            ErrorCodeException exception = Assertions.assertThrows(ErrorCodeException.class,
                    () -> filter.preHandle(UrlPermissionFilterTest.request("/api/a+b/%E4%B8%AD%E6%96%87"),
                            UrlPermissionFilterTest.response()));
            Assertions.assertEquals(EzSecurityContent.getErrorConstantHolder().getUnAuthenticated(),
                    exception.getErrorCode());
        } finally {
            ThreadContext.unbindSubject();
        }
    }

    /**
     * 销毁过滤器时应与初始化使用同一把锁保护刷新任务
     *
     * @throws NoSuchMethodException 方法不存在
     */
    @Test
    public void destroyShouldBeSynchronizedWithInitialization() throws NoSuchMethodException {
        Method destroyMethod = UrlPermissionFilter.class.getMethod("destroy");

        Assertions.assertTrue(Modifier.isSynchronized(destroyMethod.getModifiers()));
    }

    /**
     * 匹配结果缓存应使用Caffeine
     *
     * @throws NoSuchFieldException 字段不存在
     */
    @Test
    public void matchCachesShouldUseCaffeine() throws NoSuchFieldException {
        Assertions.assertTrue(Cache.class.isAssignableFrom(UrlPermissionFilter.class.getDeclaredField("matchCache")
                .getType()));
        Assertions.assertTrue(Cache.class.isAssignableFrom(UrlPermissionFilter.class.getDeclaredField(
                "excludeMatchCache").getType()));
    }

    /**
     * 创建请求对象
     *
     * @param requestUri 请求URI
     * @return 请求对象
     */
    private static ServletRequest request(String requestUri) {
        return UrlPermissionFilterTest.request(requestUri, "");
    }

    /**
     * 创建带上下文路径的请求对象
     *
     * @param requestUri  请求URI
     * @param contextPath 上下文路径
     * @return 请求对象
     */
    private static ServletRequest request(String requestUri, String contextPath) {
        return (ServletRequest) Proxy.newProxyInstance(UrlPermissionFilterTest.class.getClassLoader(),
                new Class[]{HttpServletRequest.class}, (proxy, method, args) -> {
                    if ("getRequestURI".equals(method.getName())) {
                        return requestUri;
                    }
                    if ("getContextPath".equals(method.getName())) {
                        return contextPath;
                    }
                    if (method.getReturnType().equals(Boolean.TYPE)) {
                        return false;
                    }
                    if (method.getReturnType().equals(Integer.TYPE)) {
                        return 0;
                    }
                    if ("toString".equals(method.getName())) {
                        return requestUri;
                    }
                    return null;
                });
    }

    /**
     * 创建未认证主体代理对象
     *
     * @return 未认证的 Shiro Subject
     */
    private static Subject unauthenticatedSubject() {
        return (Subject) Proxy.newProxyInstance(UrlPermissionFilterTest.class.getClassLoader(),
                new Class[]{Subject.class}, (proxy, method, args) -> {
                    if (method.getReturnType().equals(Boolean.TYPE)) {
                        return false;
                    }
                    return null;
                });
    }

    /**
     * 创建响应对象
     *
     * @return 响应对象
     */
    private static ServletResponse response() {
        return (ServletResponse) Proxy.newProxyInstance(UrlPermissionFilterTest.class.getClassLoader(),
                new Class[]{ServletResponse.class}, (proxy, method, args) -> null);
    }

    /**
     * 测试用URL权限拦截器
     */
    private static class TestUrlPermissionFilter extends UrlPermissionFilter {
        /**
         * 构造函数
         *
         * @param pathPermissionProvider 路径权限提供者
         */
        public TestUrlPermissionFilter(PathPermissionProvider pathPermissionProvider) {
            super(pathPermissionProvider);
        }

        /**
         * 请求前置处理
         *
         * @param request  请求
         * @param response 响应
         * @return 是否继续处理
         */
        @Override
        public boolean preHandle(ServletRequest request, ServletResponse response) {
            return super.preHandle(request, response);
        }
    }

    /**
     * 可切换失败状态的路径权限提供者
     */
    private static class SwitchablePathPermissionProvider implements PathPermissionProvider {
        private boolean fail;

        /**
         * 设置是否失败
         *
         * @param fail 是否失败
         */
        public void setFail(boolean fail) {
            this.fail = fail;
        }

        /**
         * 获取路径权限信息
         *
         * @return 路径权限信息
         */
        @Override
        public PathPermissionInfo getPathInfo() {
            if (this.fail) {
                throw new IllegalStateException("refresh failed");
            }
            PathPermissionDef def = new PathPermissionDef()
                    .setPath("= /secure")
                    .setNeedLogin(false)
                    .setPermissions(Collections.emptySet());
            return new PathPermissionInfo()
                    .setVersion("v1")
                    .setDefs(Collections.singletonList(def));
        }
    }
}
