package org.rdlinux.ezsecurity.shiro.security.client;

import org.rdlinux.ezsecurity.shiro.security.profile.SubjectProfile;

import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;

/**
 * 登陆前后处理
 */
public interface SignInAdvice {
    /**
     * 登陆前,返回true继续执行后续操作
     */
    default boolean signInBefore(SubjectProfile profile, ServletRequest request, ServletResponse response) {
        return true;
    }

    /**
     * 登陆后,返回true继续执行后续操作
     */
    default boolean signInAfter(SubjectProfile profile, ServletRequest request, ServletResponse response) {
        return true;
    }
}
