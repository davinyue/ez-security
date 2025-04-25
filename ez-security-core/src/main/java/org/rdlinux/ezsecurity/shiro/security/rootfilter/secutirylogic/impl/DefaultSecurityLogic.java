package org.rdlinux.ezsecurity.shiro.security.rootfilter.secutirylogic.impl;

import lombok.Getter;
import lombok.Setter;
import lombok.extern.slf4j.Slf4j;
import org.apache.shiro.session.Session;
import org.apache.shiro.subject.Subject;
import org.rdlinux.ezsecurity.shiro.content.EzSecurityContent;
import org.rdlinux.ezsecurity.shiro.security.authc.SecurityToken;
import org.rdlinux.ezsecurity.shiro.security.client.AuthClient;
import org.rdlinux.ezsecurity.shiro.security.client.ClientHolder;
import org.rdlinux.ezsecurity.shiro.security.profile.SubjectProfile;
import org.rdlinux.ezsecurity.shiro.security.rootfilter.secutirylogic.SecurityLogic;
import org.rdlinux.ezsecurity.shiro.security.session.SessionKeyStore;
import org.rdlinux.ezsecurity.shiro.utils.SubjectUtils;

import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;
import java.util.concurrent.TimeUnit;

@Getter
@Setter
@Slf4j
public class DefaultSecurityLogic implements SecurityLogic {
    private static final String SUBJECT_PROFILE_KEY = "subjectProfile";
    /**
     * client 持有对象
     */
    private ClientHolder clientHolder;
    /**
     * session key store 存储key与sessionId的映射
     */
    private SessionKeyStore sessionKeyStore;
    /**
     * 是否启用session
     */
    private boolean enableSession = true;

    @Override
    public boolean logic(ServletRequest request, ServletResponse response, Subject subject) {
        AuthClient currentClient = this.clientHolder.find(request);
        EzSecurityContent.setCurrentClient(currentClient);
        boolean access = currentClient.isAccessAllowed(subject);
        boolean ret = true;
        try {
            //执行自动登录
            if (!access) {
                ret = this.executeAutoLogin(request, response, subject);
            } else {
                currentClient.onAuthorized(request);
            }
        } catch (Throwable e) {
            currentClient.onAutoAuthorizedException(e, request, response);
            log.error("执行登录失败", e);
            EzSecurityContent.setException(e);
        }
        return ret;
    }

    /**
     * 当不允许访问时-->执行登录
     */
    protected boolean executeAutoLogin(ServletRequest request, ServletResponse response, Subject subject) {
        AuthClient currentClient = EzSecurityContent.getCurrentClient();
        SubjectProfile subjectProfile = currentClient.getSubjectProfile(request);
        if (subjectProfile != null) {
            request.setAttribute(SUBJECT_PROFILE_KEY, subjectProfile);
            return this.executeLogin(request, response, subject, subjectProfile);
        }
        //当凭证解析失败, 并且没有开启惰性认证并且当前subject是登录的时候, 登出subject防止请求通过
        else if (!currentClient.lazyAuth() && subject.isAuthenticated()) {
            log.info("认证凭证解析失败, {}认证未开启惰性认证且当前会话已登录, 执行退出登录", currentClient.getAuthType());
            subject.logout();
        }
        return true;
    }

    /**
     * 执行登录操作
     */
    protected boolean executeLogin(ServletRequest request, ServletResponse response, Subject subject,
                                   SubjectProfile subjectProfile) {
        boolean ret = true;
        AuthClient currentClient = EzSecurityContent.getCurrentClient();
        if (!currentClient.lazyAuth() || !subject.isAuthenticated()) {
            SecurityToken token = new SecurityToken(subjectProfile);
            ret = currentClient.signInBefore(subjectProfile, request, response);
            if (ret) {
                if (subject.isAuthenticated()) {
                    SubjectProfile authProfile = SubjectUtils.getSessionProfileWithAuth();
                    if (!authProfile.getAuthType().equals(subjectProfile.getAuthType()) ||
                            !authProfile.getId().equals(subjectProfile.getId())) {
                        //前置会话和当前会话不是同一个对象
                        log.info("当前访问对象与已登录对象不是同一个对象, 执行退出登录");
                        subject.logout();
                    }
                }
                if (!subject.isAuthenticated()) {
                    subject.login(token);
                }
                ret = currentClient.signInAfter(subjectProfile, request, response);
            }
        }
        if (this.enableSession) {
            // 更新key与sessionId的映射
            try {
                Session session = subject.getSession();
                if (this.sessionKeyStore != null) {
                    this.sessionKeyStore.addMap(currentClient.getSessionIdKey(request), session.getId().toString(),
                            session.getTimeout(), TimeUnit.MILLISECONDS);
                }
            } catch (Exception ignored) {
            }
        }
        currentClient.onAuthorized(request);
        return ret;
    }
}
