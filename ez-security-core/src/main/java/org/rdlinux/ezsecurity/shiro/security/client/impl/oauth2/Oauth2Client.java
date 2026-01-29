package org.rdlinux.ezsecurity.shiro.security.client.impl.oauth2;


import lombok.Getter;
import lombok.Setter;
import org.apache.shiro.subject.Subject;
import org.apache.shiro.util.Assert;
import org.rdlinux.ezsecurity.constant.AuthConstant;
import org.rdlinux.ezsecurity.oauth2.constants.OAuthConstants;
import org.rdlinux.ezsecurity.oauth2.service.Oauth2Service;
import org.rdlinux.ezsecurity.shiro.content.EzSecurityContent;
import org.rdlinux.ezsecurity.shiro.security.client.impl.BaseClient;
import org.rdlinux.ezsecurity.shiro.security.credentials.extractor.impl.ParamCredentialsExtractor;
import org.rdlinux.ezsecurity.shiro.security.profile.SubjectProfile;
import org.rdlinux.ezsecurity.shiro.utils.ServletUtils;
import org.rdlinux.luava.servlet.HttpServletUtils;

import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.util.HashMap;
import java.util.Map;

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
        String requestUrl = ((HttpServletRequest) request).getRequestURI();
        String queryString = ((HttpServletRequest) request).getQueryString();
        if (queryString != null && !queryString.isEmpty()) {
            requestUrl = requestUrl + "?" + queryString;
        }
        String callback = this.oauth2Service.getRedirectUri();
        if (callback.contains("?")) {
            callback = callback + "&" + AuthConstant.REQUEST_URL_PARAM + "=" + requestUrl;
        } else {
            callback = callback + "?" + AuthConstant.REQUEST_URL_PARAM + "=" + requestUrl;
        }
        Map<String, String> customParam = new HashMap<>();
        customParam.put(OAuthConstants.REDIRECT_URI, callback);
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
            ret = this.getName().equals(state);
        }
        return ret;
    }

    @Override
    public boolean isSupportByToken(ServletRequest request) {
        return false;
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
    public String getLoginUrl() {
        return this.getOauth2Service().getAuthorizationUrl();
    }

    @Override
    public boolean signInAfter(SubjectProfile profile, ServletRequest request, ServletResponse response) {
        HttpServletRequest servletRequest = (HttpServletRequest) request;
        String requestUrl = servletRequest.getParameter(AuthConstant.REQUEST_URL_PARAM);
        if (requestUrl == null) {
            requestUrl = "";
        }
        String reqUrlLc = requestUrl.toLowerCase();
        if (reqUrlLc.contains("login") || reqUrlLc.contains("signin") || reqUrlLc.contains("signout")
                || reqUrlLc.contains("signup") || reqUrlLc.contains("logout")) {
            requestUrl = this.getHomePage();
        }
        if (requestUrl.isEmpty()) {
            requestUrl = this.getHomePage();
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
}
