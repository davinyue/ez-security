package org.rdlinux.ezsecurity.shiro.utils;

import org.apache.shiro.SecurityUtils;
import org.apache.shiro.subject.Subject;
import org.rdlinux.ErrorCodeException;
import org.rdlinux.ezsecurity.shiro.content.EzSecurityContent;
import org.rdlinux.ezsecurity.shiro.holder.ErrorConstantHolder;
import org.rdlinux.ezsecurity.shiro.security.authc.SecurityToken;
import org.rdlinux.ezsecurity.shiro.security.profile.SubjectProfile;
import org.rdlinux.ezsecurity.utils.Assert;

public class SubjectUtils {
    /**
     * 获取当前会话对象的配置
     */
    public static SubjectProfile getSessionProfile() {
        Subject subject = SecurityUtils.getSubject();
        if (subject.isAuthenticated()) {
            return (SubjectProfile) subject.getPrincipal();
        }
        return null;
    }

    /**
     * 获取当前会话对象的配置
     */
    public static SubjectProfile getSessionProfileWithAuth() {
        SubjectProfile ret = getSessionProfile();
        if (ret == null) {
            ErrorConstantHolder errorConstantHolder = EzSecurityContent.getErrorConstantHolder();
            throw new ErrorCodeException(errorConstantHolder.getUnAuthenticated(),
                    errorConstantHolder.getErrorMsg(errorConstantHolder.getUnAuthenticated()));
        }
        return ret;
    }

    /**
     * 获取当前会话对象
     */
    public static Subject getSessionSubject() {
        return SecurityUtils.getSubject();
    }

    /**
     * 根据对象的profile登录，但是无法触发authClient的相关事件, 一般用于异步线程登录
     */
    public static void loginByProfile(SubjectProfile subjectProfile) {
        Assert.notNull(subjectProfile, "subjectProfile must not be null");
        SecurityToken token = new SecurityToken(subjectProfile);
        Subject subject = SecurityUtils.getSubject();
        subject.logout();
        subject.login(token);
    }
}
