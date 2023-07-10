package org.rdlinux.ezsecurity.shiro.security.client;

import org.rdlinux.Ret;
import org.rdlinux.ezsecurity.shiro.content.EzSecurityContent;
import org.rdlinux.ezsecurity.shiro.security.profile.SubjectProfile;
import org.rdlinux.luava.servlet.HttpServletUtils;

import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public interface SignOutAdvice {
    /**
     * 用户登出前自定义逻辑, 返回false将不继续执行后续操作
     */
    default void onSignOutBefore(SubjectProfile subjectProfile, ServletRequest request, ServletResponse response) throws Exception {
    }

    /**
     * 当是ajax请求登出时
     */
    default void onAjaxSignOutAfter(SubjectProfile subjectProfile, ServletRequest request, ServletResponse response) {
        HttpServletUtils.responseJson((HttpServletRequest) request, (HttpServletResponse) response,
                EzSecurityContent.getResponseRetConvert().convert(Ret.success(null), (HttpServletRequest) request));
    }

    /**
     * 当是ajax请求登出时
     */
    default void onOtherSignOutAfter(SubjectProfile subjectProfile, ServletRequest request, ServletResponse response) {
        this.onAjaxSignOutAfter(subjectProfile, request, response);
    }

    /**
     * 用户登出后自定义逻辑
     */
    default void onSignOutAfter(SubjectProfile subjectProfile, ServletRequest request, ServletResponse response) throws Exception {
        if (HttpServletUtils.isAjax((HttpServletRequest) request)) {
            this.onAjaxSignOutAfter(subjectProfile, request, response);
        } else {
            this.onOtherSignOutAfter(subjectProfile, request, response);
        }
    }
}
