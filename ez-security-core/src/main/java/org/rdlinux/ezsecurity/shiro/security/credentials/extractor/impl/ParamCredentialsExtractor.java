package org.rdlinux.ezsecurity.shiro.security.credentials.extractor.impl;

import org.rdlinux.ezsecurity.shiro.security.credentials.Credentials;
import org.rdlinux.ezsecurity.shiro.security.credentials.extractor.CredentialsExtractor;
import org.apache.shiro.util.Assert;

import javax.servlet.ServletRequest;

public class ParamCredentialsExtractor implements CredentialsExtractor {
    private String paramName;

    public ParamCredentialsExtractor(String paramName) {
        Assert.notNull(paramName, "paramName can not be null");
        this.paramName = paramName;
    }

    @Override
    public Credentials extract(ServletRequest request) {
        String paramValue = request.getParameter(this.paramName);
        if (paramValue != null && !paramValue.isEmpty()) {
            return new Credentials(paramValue);
        }
        return null;
    }
}
