package org.rdlinux.ezsecurity.shiro.security.credentials.extractor;

import org.rdlinux.ezsecurity.shiro.security.credentials.Credentials;

import javax.servlet.ServletRequest;

public interface CredentialsExtractor {
    Credentials extract(ServletRequest request);
}
