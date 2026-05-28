package org.rdlinux.ezsecurity.shiro.security.client.impl.oauth2;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.rdlinux.ezsecurity.constant.AuthConstant;
import org.rdlinux.ezsecurity.oauth2.constants.OAuthConstants;
import org.rdlinux.ezsecurity.oauth2.service.impl.DefaultOauth2Service;
import org.rdlinux.ezsecurity.shiro.security.client.impl.oauth2.state.JvmOauth2StateStore;
import org.rdlinux.ezsecurity.shiro.security.profile.SubjectProfile;

import javax.servlet.ServletRequest;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.UnsupportedEncodingException;
import java.lang.reflect.Proxy;
import java.net.URLDecoder;
import java.util.HashMap;
import java.util.Map;

/**
 * OAuth2客户端测试
 */
public class Oauth2ClientTest {
    /**
     * 授权地址应使用一次性随机state而不是固定客户端标识
     */
    @Test
    public void shouldCreateRandomStateForAuthorizationUrl() {
        Oauth2Client client = this.createClient();
        String authorizationUrl = client.getAuthUrl(Oauth2ClientTest.request("/orders", "id=1"));
        Map<String, String> params = Oauth2ClientTest.queryParams(authorizationUrl);

        Assertions.assertNotNull(params.get(OAuthConstants.STATE));
        Assertions.assertNotEquals(client.getName(), params.get(OAuthConstants.STATE));
        Assertions.assertEquals("https://app.example.com/callback", params.get(OAuthConstants.REDIRECT_URI));
        Assertions.assertFalse(params.get(OAuthConstants.REDIRECT_URI).contains(AuthConstant.REQUEST_URL_PARAM));
        Assertions.assertTrue(client.isSupportByName(Oauth2ClientTest.callbackRequest(params.get(OAuthConstants.STATE),
                null)));
    }

    /**
     * 无请求登录地址也应走统一授权地址构建逻辑
     */
    @Test
    public void shouldBuildAuthUrlWithoutRequestWithRandomState() {
        Oauth2Client client = this.createClient();
        String loginUrl = client.getAuthUrl(null);
        Map<String, String> params = Oauth2ClientTest.queryParams(loginUrl);

        Assertions.assertNotNull(params.get(OAuthConstants.STATE));
        Assertions.assertNotEquals(client.getName(), params.get(OAuthConstants.STATE));
        Assertions.assertTrue(client.isSupportByName(Oauth2ClientTest.callbackRequest(params.get(OAuthConstants.STATE),
                null)));
    }

    /**
     * 默认应使用JVM内存state存储
     */
    @Test
    public void shouldUseJvmStateStoreByDefault() {
        Oauth2Client client = this.createClient();

        Assertions.assertTrue(client.getOauth2StateStore() instanceof JvmOauth2StateStore);
    }

    /**
     * 登录成功后应使用state中保存的站内地址并忽略回调参数中的外部地址
     */
    @Test
    public void shouldRedirectToStoredRequestUrlAndIgnoreCallbackRequestUrl() {
        Oauth2Client client = this.createClient();
        String authorizationUrl = client.getAuthUrl(Oauth2ClientTest.request("/orders", "id=1"));
        String state = Oauth2ClientTest.queryParams(authorizationUrl).get(OAuthConstants.STATE);
        HttpServletRequest callbackRequest = Oauth2ClientTest.callbackRequest(state, "https://evil.example.com");
        RedirectHolder redirectHolder = new RedirectHolder();
        HttpServletResponse response = Oauth2ClientTest.response(redirectHolder);

        SubjectProfile profile = client.getSubjectProfile(callbackRequest);
        client.signInAfter(profile, callbackRequest, response);

        Assertions.assertEquals("/orders?id=1", redirectHolder.getRedirectUrl());
    }

    /**
     * state应只能消费一次
     */
    @Test
    public void shouldRejectReplayedState() {
        Oauth2Client client = this.createClient();
        String authorizationUrl = client.getAuthUrl(Oauth2ClientTest.request("/orders", "id=1"));
        String state = Oauth2ClientTest.queryParams(authorizationUrl).get(OAuthConstants.STATE);
        client.getSubjectProfile(Oauth2ClientTest.callbackRequest(state, null));

        IllegalArgumentException exception = Assertions.assertThrows(IllegalArgumentException.class,
                () -> client.getSubjectProfile(Oauth2ClientTest.callbackRequest(state, null)));

        Assertions.assertTrue(exception.getMessage().contains("Invalid oauth2 state"));
    }

    /**
     * 创建OAuth2客户端
     *
     * @return OAuth2客户端
     */
    private Oauth2Client createClient() {
        DefaultOauth2Service oauth2Service = new DefaultOauth2Service();
        oauth2Service.setClientId("client-id");
        oauth2Service.setAuthorizationBaseUrl("https://oauth.example.com/authorize");
        oauth2Service.setRedirectUri("https://app.example.com/callback");
        oauth2Service.setScope("base");
        oauth2Service.setState("oauth2");

        Oauth2Client client = new Oauth2Client(oauth2Service, "/callback", "code");
        client.setName("oauth2");
        client.setHomePage("/home");
        client.setProfileCreator(credentials -> new SubjectProfile("user-1"));
        return client;
    }

    /**
     * 创建普通请求
     *
     * @param requestUri  请求URI
     * @param queryString 查询字符串
     * @return 请求对象
     */
    private static HttpServletRequest request(String requestUri, String queryString) {
        return Oauth2ClientTest.request(requestUri, queryString, new HashMap<>());
    }

    /**
     * 创建回调请求
     *
     * @param state      state参数
     * @param requestUrl 回调参数中的请求地址
     * @return 请求对象
     */
    private static HttpServletRequest callbackRequest(String state, String requestUrl) {
        Map<String, String> params = new HashMap<>();
        params.put(OAuthConstants.STATE, state);
        params.put("code", "auth-code");
        if (requestUrl != null) {
            params.put(AuthConstant.REQUEST_URL_PARAM, requestUrl);
        }
        return Oauth2ClientTest.request("/callback", null, params);
    }

    /**
     * 创建请求对象
     *
     * @param requestUri  请求URI
     * @param queryString 查询字符串
     * @param params      参数
     * @return 请求对象
     */
    private static HttpServletRequest request(String requestUri, String queryString, Map<String, String> params) {
        Map<String, Object> attributes = new HashMap<>();
        return (HttpServletRequest) Proxy.newProxyInstance(Oauth2ClientTest.class.getClassLoader(),
                new Class[]{HttpServletRequest.class}, (proxy, method, args) -> {
                    String methodName = method.getName();
                    if ("getRequestURI".equals(methodName)) {
                        return requestUri;
                    }
                    if ("getQueryString".equals(methodName)) {
                        return queryString;
                    }
                    if ("getParameter".equals(methodName)) {
                        return params.get(args[0]);
                    }
                    if ("getHeader".equals(methodName)) {
                        return null;
                    }
                    if ("setAttribute".equals(methodName)) {
                        attributes.put((String) args[0], args[1]);
                        return null;
                    }
                    if ("getAttribute".equals(methodName)) {
                        return attributes.get(args[0]);
                    }
                    if (method.getReturnType().equals(Boolean.TYPE)) {
                        return false;
                    }
                    if (method.getReturnType().equals(Integer.TYPE)) {
                        return 0;
                    }
                    return null;
                });
    }

    /**
     * 创建响应对象
     *
     * @param redirectHolder 重定向地址持有对象
     * @return 响应对象
     */
    private static HttpServletResponse response(RedirectHolder redirectHolder) {
        return (HttpServletResponse) Proxy.newProxyInstance(Oauth2ClientTest.class.getClassLoader(),
                new Class[]{HttpServletResponse.class}, (proxy, method, args) -> {
                    if ("sendRedirect".equals(method.getName())) {
                        redirectHolder.setRedirectUrl((String) args[0]);
                    }
                    return null;
                });
    }

    /**
     * 解析URL查询参数
     *
     * @param url URL
     * @return 查询参数
     */
    private static Map<String, String> queryParams(String url) {
        Map<String, String> params = new HashMap<>();
        String query = url.substring(url.indexOf('?') + 1);
        for (String pair : query.split("&")) {
            String[] keyValue = pair.split("=", 2);
            params.put(keyValue[0], Oauth2ClientTest.decode(keyValue[1]));
        }
        return params;
    }

    /**
     * URL解码
     *
     * @param value 参数值
     * @return 解码后的参数值
     */
    private static String decode(String value) {
        try {
            return URLDecoder.decode(value, "utf-8");
        } catch (UnsupportedEncodingException e) {
            throw new RuntimeException(e);
        }
    }

    /**
     * 重定向地址持有对象
     */
    private static class RedirectHolder {
        private String redirectUrl;

        /**
         * 获取重定向地址
         *
         * @return 重定向地址
         */
        public String getRedirectUrl() {
            return this.redirectUrl;
        }

        /**
         * 设置重定向地址
         *
         * @param redirectUrl 重定向地址
         */
        public void setRedirectUrl(String redirectUrl) {
            this.redirectUrl = redirectUrl;
        }
    }
}
