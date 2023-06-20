package org.rdlinux.ezsecurity.shiro.security.rootfilter.secutirylogic;

import org.apache.shiro.subject.Subject;

import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;

/**
 * 安全逻辑
 */
public interface SecurityLogic {
    /**
     * 返回true将继续执行拦截器, 返回false不执行
     */
    boolean logic(ServletRequest request, ServletResponse response, Subject subject) throws Exception;
}
