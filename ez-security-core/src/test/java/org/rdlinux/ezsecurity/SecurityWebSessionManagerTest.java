package org.rdlinux.ezsecurity;

import org.apache.shiro.subject.Subject;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.rdlinux.ezsecurity.shiro.security.client.AuthClient;
import org.rdlinux.ezsecurity.shiro.security.client.ClientHolder;
import org.rdlinux.ezsecurity.shiro.security.profile.SubjectProfile;
import org.rdlinux.ezsecurity.shiro.security.session.SecurityWebSessionManager;
import org.rdlinux.ezsecurity.shiro.security.session.SessionKeyStore;

import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;
import java.lang.reflect.Proxy;
import java.io.Serializable;
import java.util.concurrent.TimeUnit;

/**
 * 安全Web会话管理器测试
 */
public class SecurityWebSessionManagerTest {
    /**
     * 关闭会话校验调度器时仍应读取SessionKeyStore映射
     */
    @Test
    public void shouldReadSessionKeyStoreWhenSessionValidationSchedulerDisabled() {
        TestSessionKeyStore sessionKeyStore = new TestSessionKeyStore();
        TestAuthClient authClient = new TestAuthClient();
        TestSecurityWebSessionManager sessionManager = new TestSecurityWebSessionManager(sessionKeyStore,
                new ClientHolder(authClient));
        sessionManager.setEnableSession(true);
        sessionManager.setSessionValidationSchedulerEnabled(false);

        Serializable sessionId = sessionManager.resolveSessionId(SecurityWebSessionManagerTest.emptyRequest(),
                SecurityWebSessionManagerTest.emptyResponse());

        Assertions.assertEquals("session-1", sessionId);
    }

    /**
     * 禁用会话时不应读取SessionKeyStore映射
     */
    @Test
    public void shouldNotReadSessionKeyStoreWhenSessionDisabled() {
        TestSessionKeyStore sessionKeyStore = new TestSessionKeyStore();
        TestAuthClient authClient = new TestAuthClient();
        TestSecurityWebSessionManager sessionManager = new TestSecurityWebSessionManager(sessionKeyStore,
                new ClientHolder(authClient));
        sessionManager.setEnableSession(false);
        sessionManager.setSessionValidationSchedulerEnabled(false);

        Serializable sessionId = sessionManager.resolveSessionId(SecurityWebSessionManagerTest.emptyRequest(),
                SecurityWebSessionManagerTest.emptyResponse());

        Assertions.assertNull(sessionId);
        Assertions.assertEquals(0, sessionKeyStore.getReadCount());
    }

    /**
     * 启用会话但未配置SessionKeyStore时不应报错
     */
    @Test
    public void shouldNotFailWhenSessionKeyStoreMissing() {
        TestAuthClient authClient = new TestAuthClient();
        TestSecurityWebSessionManager sessionManager = new TestSecurityWebSessionManager(null,
                new ClientHolder(authClient));
        sessionManager.setEnableSession(true);
        sessionManager.setSessionValidationSchedulerEnabled(false);

        Serializable sessionId = sessionManager.resolveSessionId(SecurityWebSessionManagerTest.emptyRequest(),
                SecurityWebSessionManagerTest.emptyResponse());

        Assertions.assertNull(sessionId);
    }

    /**
     * 创建空请求对象
     *
     * @return 空请求对象
     */
    private static ServletRequest emptyRequest() {
        return (ServletRequest) Proxy.newProxyInstance(SecurityWebSessionManagerTest.class.getClassLoader(),
                new Class[]{ServletRequest.class}, (proxy, method, args) -> null);
    }

    /**
     * 创建空响应对象
     *
     * @return 空响应对象
     */
    private static ServletResponse emptyResponse() {
        return (ServletResponse) Proxy.newProxyInstance(SecurityWebSessionManagerTest.class.getClassLoader(),
                new Class[]{ServletResponse.class}, (proxy, method, args) -> null);
    }

    /**
     * 测试用安全Web会话管理器
     */
    private static class TestSecurityWebSessionManager extends SecurityWebSessionManager {
        /**
         * 构造函数
         *
         * @param sessionKeyStore 会话映射存储器
         * @param clientHolder    认证客户端持有对象
         */
        public TestSecurityWebSessionManager(SessionKeyStore sessionKeyStore, ClientHolder clientHolder) {
            super(sessionKeyStore, clientHolder);
        }

        /**
         * 解析会话ID
         *
         * @param request  请求
         * @param response 响应
         * @return 会话ID
         */
        public Serializable resolveSessionId(ServletRequest request, ServletResponse response) {
            return this.getSessionId(request, response);
        }
    }

    /**
     * 测试用会话映射存储器
     */
    private static class TestSessionKeyStore implements SessionKeyStore {
        private int readCount;

        /**
         * 获取读取次数
         *
         * @return 读取次数
         */
        public int getReadCount() {
            return this.readCount;
        }

        /**
         * 根据映射key获取会话ID
         *
         * @param key 映射key
         * @return 会话ID
         */
        @Override
        public String getSessionIdByKey(String key) {
            this.readCount++;
            if ("client-key".equals(key)) {
                return "session-1";
            }
            return null;
        }

        /**
         * 添加映射
         *
         * @param key       映射key
         * @param sessionId 会话ID
         * @param timeout   过期时间
         * @param timeUnit  时间单位
         */
        @Override
        public void addMap(String key, String sessionId, long timeout, TimeUnit timeUnit) {
        }

        /**
         * 根据会话ID删除映射
         *
         * @param sessionId 会话ID
         */
        @Override
        public void deleteMapBySessionId(String sessionId) {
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
            return "test";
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
            return "client-key";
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
         * 是否允许访问
         *
         * @param subject 当前主体
         * @return 是否允许访问
         */
        @Override
        public boolean isAccessAllowed(Subject subject) {
            return false;
        }

        /**
         * 是否启用Cookie会话ID
         *
         * @return 是否启用
         */
        @Override
        public boolean enableCookieSessionId() {
            return false;
        }
    }
}
