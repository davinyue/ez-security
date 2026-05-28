package org.rdlinux.ezsecurity.shiro.security.realm;

import org.apache.shiro.authz.AuthorizationInfo;
import org.apache.shiro.subject.PrincipalCollection;
import org.apache.shiro.subject.SimplePrincipalCollection;
import org.apache.shiro.subject.Subject;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.rdlinux.ezsecurity.shiro.content.EzSecurityContent;
import org.rdlinux.ezsecurity.shiro.security.client.AuthClient;
import org.rdlinux.ezsecurity.shiro.security.profile.SubjectProfile;

import javax.servlet.ServletRequest;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

/**
 * 安全Realm测试
 */
public class SecurityRealmTest {
    /**
     * 无当前请求认证客户端时应按主体认证类型获取授权信息
     */
    @Test
    public void shouldResolveAuthClientByPrincipalAuthTypeWithoutCurrentClient() {
        EzSecurityContent.clean();
        TestSecurityRealm realm = new TestSecurityRealm(null);
        realm.setAuthClients(Arrays.asList(new TestAuthClient("admin"), new TestAuthClient("user")));
        SubjectProfile profile = new SubjectProfile("1001", "user");
        PrincipalCollection principals = new SimplePrincipalCollection(profile, realm.getName());

        AuthorizationInfo authorizationInfo = realm.loadAuthorizationInfo(principals);

        Assertions.assertTrue(authorizationInfo.getRoles().contains("user-role"));
        Assertions.assertTrue(authorizationInfo.getStringPermissions().contains("user-permission"));
    }

    /**
     * 测试用安全Realm
     */
    private static class TestSecurityRealm extends SecurityRealm {
        /**
         * 构造函数
         *
         * @param cachePrefix 缓存前缀
         */
        public TestSecurityRealm(String cachePrefix) {
            super(cachePrefix);
        }

        /**
         * 加载授权信息
         *
         * @param principals 主体集合
         * @return 授权信息
         */
        public AuthorizationInfo loadAuthorizationInfo(PrincipalCollection principals) {
            return this.doGetAuthorizationInfo(principals);
        }
    }

    /**
     * 测试用认证客户端
     */
    private static class TestAuthClient implements AuthClient {
        private final String authType;

        /**
         * 构造函数
         *
         * @param authType 认证类型
         */
        public TestAuthClient(String authType) {
            this.authType = authType;
        }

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
            return this.authType;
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
         * 获取角色
         *
         * @param profile 主体属性
         * @return 角色集合
         */
        @Override
        public Set<String> getRoles(SubjectProfile profile) {
            return new HashSet<>(Collections.singletonList(this.authType + "-role"));
        }

        /**
         * 获取权限
         *
         * @param profile 主体属性
         * @return 权限集合
         */
        @Override
        public Set<String> getPermissions(SubjectProfile profile) {
            return new HashSet<>(Collections.singletonList(this.authType + "-permission"));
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
