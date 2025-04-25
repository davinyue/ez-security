package org.rdlinux.ezsecurity.shiro.security.client.impl;

import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import org.apache.commons.codec.digest.DigestUtils;
import org.apache.shiro.subject.Subject;
import org.apache.shiro.util.Assert;
import org.rdlinux.ezsecurity.constant.AuthConstant;
import org.rdlinux.ezsecurity.shiro.security.client.AuthClient;
import org.rdlinux.ezsecurity.shiro.security.credentials.Credentials;
import org.rdlinux.ezsecurity.shiro.security.credentials.extractor.CredentialsExtractor;
import org.rdlinux.ezsecurity.shiro.security.profile.ProfileCreator;
import org.rdlinux.ezsecurity.shiro.security.profile.SubjectProfile;
import org.rdlinux.ezsecurity.shiro.utils.ServletUtils;

import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

@Setter
@Getter
@NoArgsConstructor
public abstract class BaseClient implements AuthClient {
    private CredentialsExtractor credentialsExtractor;
    private ProfileCreator profileCreator;
    private boolean lazyAuth = false;
    private String signOutAfterUrl = "/";
    private String homePage;
    private String name;
    private String loginUrl;
    /**
     * 匹配顺序, 越小优先级越高
     */
    private int order;

    public BaseClient(CredentialsExtractor credentialsExtractor, ProfileCreator profileCreator) {
        this.credentialsExtractor = credentialsExtractor;
        this.profileCreator = profileCreator;
    }

    @Override
    public SubjectProfile getSubjectProfile(ServletRequest request) {
        Credentials credentials = this.credentialsExtractor.extract(request);
        if (credentials == null) {
            return null;
        }
        SubjectProfile subjectProfile = this.profileCreator.create(credentials);
        if (subjectProfile != null) {
            subjectProfile.setAuthType(this.getAuthType());
        }
        return subjectProfile;
    }


    @Override
    public void init() {
        Assert.notNull(this.credentialsExtractor, "credentialsExtractor can not be null");
        Assert.notNull(this.profileCreator, "profileCreator can not be null");
        Assert.notNull(this.name, "name can not be null");
    }

    @Override
    public boolean isSupportByName(ServletRequest request) {
        String clientName = request.getParameter(AuthConstant.AUTH_TYPE_PARAM);
        return clientName != null && clientName.equals(this.getAuthType());
    }

    @Override
    public boolean isSupportByToken(ServletRequest request) {
        return this.getCredentialsExtractor().extract(request) != null;
    }

    @Override
    public String getSessionIdKey(ServletRequest request) {
        Credentials credentials = this.getCredentialsExtractor().extract(request);
        if (credentials != null && !credentials.getCredentialsValue().isEmpty()) {
            return DigestUtils.md5Hex(credentials.get());
        } else {
            return null;
        }
    }

    @Override
    public boolean lazyAuth() {
        return this.lazyAuth;
    }

    @Override
    public void onOtherSignOutAfter(SubjectProfile subjectProfile, ServletRequest request, ServletResponse response) {
        if (this.signOutAfterUrl != null && !this.signOutAfterUrl.isEmpty()) {
            ServletUtils.redirect(this.signOutAfterUrl, (HttpServletRequest) request, (HttpServletResponse) response);
        }
    }

    @Override
    public String getAuthType() {
        return this.name;
    }

    @Override
    public String getAuthUrl(ServletRequest request) {
        return this.loginUrl;
    }

    @Override
    public void onOtherUnAuthorized(ServletRequest request, ServletResponse response) {
        String authUrl = this.getAuthUrl(request);
        if (authUrl != null && !authUrl.isEmpty()) {
            ServletUtils.redirect(authUrl, (HttpServletRequest) request, (HttpServletResponse) response);
        } else {
            this.onAjaxUnAuthorized(request, response);
        }
    }

    @Override
    public boolean isAccessAllowed(Subject subject) {
        return subject.isAuthenticated() && this.lazyAuth();
    }

    @Override
    public boolean enableCookieSessionId() {
        return false;
    }
}
