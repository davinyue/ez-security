package org.rdlinux.ezsecurity.shiro.security.filter;

import org.apache.shiro.web.filter.authc.FormAuthenticationFilter;
import org.rdlinux.ezsecurity.shiro.content.ClientContent;
import org.rdlinux.ezsecurity.shiro.content.ServletContent;
import org.rdlinux.ezsecurity.shiro.security.client.AuthClient;
import org.rdlinux.ezsecurity.shiro.utils.SubjectUtils;

import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;

public class CustomFormAuthenticationFilter extends FormAuthenticationFilter {
    @Override
    protected boolean isAccessAllowed(ServletRequest request, ServletResponse response, Object mappedValue) {
        AuthClient currentClient = ClientContent.getCurrentClient();
        if (currentClient == null) {
            return false;
        }
        boolean superResult = super.isAccessAllowed(request, response, mappedValue);
        if (currentClient.lazyAuth()) {
            return superResult;
        } else {
            return superResult && SubjectUtils.getSessionProfile() != null;
        }
    }

    @Override
    protected boolean onAccessDenied(ServletRequest request, ServletResponse response) throws Exception {
        AuthClient currentClient = ClientContent.getCurrentClient();
        currentClient.onUnauthorized(ServletContent.getRequest(), ServletContent.getResponse());
        return false;
    }
}
