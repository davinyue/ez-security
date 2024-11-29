package org.rdlinux.ezsecurity.shiro.security.filter;

import org.apache.shiro.subject.Subject;
import org.apache.shiro.util.StringUtils;
import org.apache.shiro.web.filter.authz.PermissionsAuthorizationFilter;
import org.apache.shiro.web.util.WebUtils;
import org.rdlinux.Ret;
import org.rdlinux.ezsecurity.shiro.content.EzSecurityContent;
import org.rdlinux.ezsecurity.shiro.holder.ErrorConstantHolder;
import org.rdlinux.luava.servlet.HttpServletUtils;

import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;
import java.io.IOException;

public class CustomPermissionsAuthorizationFilter extends PermissionsAuthorizationFilter {
    @Override
    protected boolean onAccessDenied(ServletRequest request, ServletResponse response) throws IOException {
        Subject subject = this.getSubject(request, response);
        if (subject.getPrincipal() == null) {
            this.saveRequestAndRedirectToLogin(request, response);
        } else {
            String unauthorizedUrl = this.getUnauthorizedUrl();
            if (StringUtils.hasText(unauthorizedUrl)) {
                WebUtils.issueRedirect(request, response, unauthorizedUrl);
            } else {
                ErrorConstantHolder errorConstantHolder = EzSecurityContent.getErrorConstantHolder();
                int errorCode = errorConstantHolder.getUnAuthorized();
                String errorMsg = errorConstantHolder.getErrorMsg(errorCode);
                Ret<Object> fail = Ret.fail(errorCode, errorMsg);
                Object ret = EzSecurityContent.getResponseRetConvert().convert(fail, EzSecurityContent.getRequest());
                HttpServletUtils.responseJson(EzSecurityContent.getRequest(), EzSecurityContent.getResponse(), ret);
            }
        }
        return false;
    }
}
