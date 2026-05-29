package org.rdlinux.ezsecurity.shiro.security.client.impl.oauth2;

import java.security.SecureRandom;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import org.apache.shiro.subject.Subject;
import org.apache.shiro.util.Assert;
import org.rdlinux.ErrorCodeException;
import org.rdlinux.ezsecurity.constant.AuthConstant;
import org.rdlinux.ezsecurity.oauth2.constants.OAuthConstants;
import org.rdlinux.ezsecurity.oauth2.service.Oauth2Service;
import org.rdlinux.ezsecurity.shiro.content.EzSecurityContent;
import org.rdlinux.ezsecurity.shiro.holder.ErrorConstantHolder;
import org.rdlinux.ezsecurity.shiro.security.client.impl.BaseClient;
import org.rdlinux.ezsecurity.shiro.security.client.impl.oauth2.state.JvmOauth2StateStore;
import org.rdlinux.ezsecurity.shiro.security.client.impl.oauth2.state.Oauth2StateContext;
import org.rdlinux.ezsecurity.shiro.security.client.impl.oauth2.state.Oauth2StateStore;
import org.rdlinux.ezsecurity.shiro.security.credentials.extractor.impl.ParamCredentialsExtractor;
import org.rdlinux.ezsecurity.shiro.security.profile.SubjectProfile;
import org.rdlinux.ezsecurity.shiro.utils.ServletUtils;
import org.rdlinux.luava.servlet.HttpServletUtils;

import lombok.Getter;
import lombok.Setter;

@Getter
@Setter
public class Oauth2Client extends BaseClient {
    /**
     * 默认授权码名称
     */
    private static final String DEFAULT_AUTH_CODE_NAME = "code";
    /**
     * 默认回调地址
     */
    private static final String DEFAULT_REDIRECT_API = "/callback";
    /**
     * OAuth2 state上下文请求属性名
     */
    protected static final String OAUTH2_STATE_CONTEXT_ATTRIBUTE = Oauth2Client.class.getName() + ".stateContext";
    /**
     * 安全随机数
     */
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private Oauth2Service oauth2Service;
    /**
     * oauth2回调api
     */
    private String redirectApi;
    /**
     * oauth2回调地址
     */
    private String redirectUrl;
    /**
     * 授权码名称
     */
    private String authCodeName;
    /**
     * 会话id cookie名称
     */
    public String sessionIdName = AuthConstant.SESSION_ID_COOKIE_NAME;
    /**
     * 授权域
     */
    private String scope;
    /**
     * OAuth2 state有效期
     */
    private long stateTimeout = TimeUnit.MINUTES.toMillis(5);
    /**
     * OAuth2 state上下文缓存
     */
    private Oauth2StateStore oauth2StateStore = new JvmOauth2StateStore();

    public Oauth2Client() {
        this(null, DEFAULT_REDIRECT_API, DEFAULT_AUTH_CODE_NAME);
    }

    public Oauth2Client(Oauth2Service oauth2Service, String redirectApi, String authCodeName) {
        this.setCredentialsExtractor(new ParamCredentialsExtractor(authCodeName));
        this.setLazyAuth(true);
        this.oauth2Service = oauth2Service;
        this.redirectApi = redirectApi;
        this.authCodeName = authCodeName;
    }

    @Override
    public String getAuthUrl(ServletRequest request) {
        String requestUrl = this.getSafeRequestUrl(request);
        return this.buildAuthorizationUrl(requestUrl, null);
    }

    /**
     * 指定请求地址和回调地址构建认证url
     *
     * @param redirectUri 回调地址
     * @param requestUrl  请求地址，用于登录成功后跳转
     *
     */
    public String getAuthUrl(String redirectUri, String requestUrl) {
        return this.buildAuthorizationUrl(requestUrl, redirectUri);
    }

    /**
     * 构建OAuth2登录地址
     *
     * @param requestUrl 请求地址
     * @return OAuth2登录地址
     */
    private String buildAuthorizationUrl(String requestUrl, String redirectUri) {
        Oauth2StateContext stateContext = this.createStateContext(requestUrl);
        Map<String, String> customParam = new HashMap<>();
        if (redirectUri != null && !redirectUri.isEmpty()) {
            customParam.put(OAuthConstants.REDIRECT_URI, redirectUri);
        } else {
            customParam.put(OAuthConstants.REDIRECT_URI, this.oauth2Service.getRedirectUri());
        }
        customParam.put(OAuthConstants.STATE, stateContext.getState());
        return this.oauth2Service.getAuthorizationUrl(customParam);
    }

    @Override
    public void init() {
        Assert.notNull(this.oauth2Service, "oauth2Service can not be null");
        if (this.getProfileCreator() == null) {
            this.setProfileCreator(new Oauth2ProfileCreator(this.oauth2Service));
        }
        super.init();
    }

    @Override
    public boolean isSupportByName(ServletRequest request) {
        boolean ret = super.isSupportByName(request);
        if (!ret) {
            String state = request.getParameter(OAuthConstants.STATE);
            ret = this.hasValidState(state);
        }
        return ret;
    }

    @Override
    public boolean isSupportByToken(ServletRequest request) {
        return false;
    }

    @Override
    public SubjectProfile getSubjectProfile(ServletRequest request) {
        Oauth2StateContext stateContext = this.consumeStateContext(request);
        request.setAttribute(OAUTH2_STATE_CONTEXT_ATTRIBUTE, stateContext);
        return super.getSubjectProfile(request);
    }

    @Override
    public void onOtherUnAuthorized(ServletRequest request, ServletResponse response) {
        String loginUrl = this.getAuthUrl(request);
        if (loginUrl != null && !loginUrl.isEmpty()) {
            ServletUtils.redirect(loginUrl, (HttpServletRequest) request, (HttpServletResponse) response);
        }
    }

    @Override
    public String getSessionIdKey(ServletRequest request) {
        return HttpServletUtils.getCookieValue((HttpServletRequest) request, this.sessionIdName);
    }

    @Override
    public boolean signInAfter(SubjectProfile profile, ServletRequest request, ServletResponse response) {
        HttpServletRequest servletRequest = (HttpServletRequest) request;
        String requestUrl = this.getRedirectUrlFromState(servletRequest);
        String reqUrlLc = requestUrl.toLowerCase();
        if (reqUrlLc.contains("login") || reqUrlLc.contains("signin") || reqUrlLc.contains("signout")
                || reqUrlLc.contains("signup") || reqUrlLc.contains("logout")) {
            requestUrl = this.defaultRedirectUrl();
        }
        if (requestUrl.isEmpty()) {
            requestUrl = this.defaultRedirectUrl();
        }
        if (!requestUrl.isEmpty()) {
            ServletUtils.redirect(requestUrl, servletRequest, (HttpServletResponse) response);
        }
        return false;
    }

    @Override
    public boolean isAccessAllowed(Subject subject) {
        HttpServletRequest request = EzSecurityContent.getRequest();
        if (request.getRequestURI().equals(this.redirectApi)) {
            if (subject.isAuthenticated()) {
                subject.logout();
            }
            return false;
        }
        return super.isAccessAllowed(subject);
    }

    @Override
    public boolean enableCookieSessionId() {
        return true;
    }

    /**
     * 创建OAuth2 state上下文
     *
     * @param requestUrl 请求地址
     * @return OAuth2 state上下文
     */
    public Oauth2StateContext createStateContext(String requestUrl) {
        long expiresAt = System.currentTimeMillis() + this.stateTimeout;
        Oauth2StateContext oauth2StateContext = new Oauth2StateContext(this.createState(), requestUrl, expiresAt);
        this.oauth2StateStore.save(oauth2StateContext, this.stateTimeout, TimeUnit.MILLISECONDS);
        return oauth2StateContext;
    }

    /**
     * 创建随机state
     *
     * @return 随机state
     */
    private String createState() {
        byte[] bytes = new byte[16];
        SECURE_RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    /**
     * 获取安全请求地址
     *
     * @param request 请求对象
     * @return 安全请求地址
     */
    private String getSafeRequestUrl(ServletRequest request) {
        if (!(request instanceof HttpServletRequest)) {
            return this.defaultRedirectUrl();
        }
        HttpServletRequest httpServletRequest = (HttpServletRequest) request;
        String requestUri = httpServletRequest.getRequestURI();
        String queryString = httpServletRequest.getQueryString();
        String requestUrl = requestUri;
        if (queryString != null && !queryString.isEmpty()) {
            requestUrl = requestUrl + "?" + queryString;
        }
        if (!this.isSafeRedirectUrl(requestUrl)) {
            return this.defaultRedirectUrl();
        }
        return requestUrl;
    }

    /**
     * 判断回跳地址是否安全
     *
     * @param redirectUrl 回跳地址
     * @return 是否安全
     */
    private boolean isSafeRedirectUrl(String redirectUrl) {
        if (redirectUrl == null || redirectUrl.isEmpty()) {
            return false;
        }
        if (!redirectUrl.startsWith("/") || redirectUrl.startsWith("//")) {
            return false;
        }
        for (int i = 0; i < redirectUrl.length(); i++) {
            if (Character.isISOControl(redirectUrl.charAt(i))) {
                return false;
            }
        }
        return true;
    }

    /**
     * 判断state是否有效
     *
     * @param state state
     * @return 是否有效
     */
    private boolean hasValidState(String state) {
        if (state == null || state.isEmpty()) {
            return false;
        }
        return this.oauth2StateStore.get(state) != null;
    }

    /**
     * 消费OAuth2 state上下文
     *
     * @param request 请求对象
     * @return OAuth2 state上下文
     */
    private Oauth2StateContext consumeStateContext(ServletRequest request) {
        String state = request.getParameter(OAuthConstants.STATE);
        Oauth2StateContext stateContext = this.oauth2StateStore.consume(state);
        if (stateContext == null) {
            ErrorConstantHolder errorConstantHolder = EzSecurityContent.getErrorConstantHolder();
            int code = errorConstantHolder.getInvalidOauth2State();
            throw new ErrorCodeException(code, errorConstantHolder.getErrorMsg(code));
        }
        return stateContext;
    }

    /**
     * 从state上下文获取回跳地址
     *
     * @param request 请求对象
     * @return 回跳地址
     */
    protected String getRedirectUrlFromState(HttpServletRequest request) {
        Object stateContextObject = request.getAttribute(OAUTH2_STATE_CONTEXT_ATTRIBUTE);
        if (stateContextObject instanceof Oauth2StateContext) {
            String requestUrl = ((Oauth2StateContext) stateContextObject).getRequestUrl();
            if (this.isSafeRedirectUrl(requestUrl)) {
                return requestUrl;
            }
        }
        return this.defaultRedirectUrl();
    }

    /**
     * 获取默认回跳地址
     *
     * @return 默认回跳地址
     */
    private String defaultRedirectUrl() {
        String homePage = this.getHomePage();
        if (homePage == null) {
            return "";
        }
        if (!this.isSafeRedirectUrl(homePage)) {
            return "";
        }
        return homePage;
    }

}
