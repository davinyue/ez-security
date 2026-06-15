package org.rdlinux.ezsecurity.shiro.security.filter.urlp;

import com.github.benmanes.caffeine.cache.Cache;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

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
        return (ServletRequest) Proxy.newProxyInstance(UrlPermissionFilterTest.class.getClassLoader(),
                new Class[]{HttpServletRequest.class}, (proxy, method, args) -> {
                    if ("getRequestURI".equals(method.getName())) {
                        return requestUri;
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
