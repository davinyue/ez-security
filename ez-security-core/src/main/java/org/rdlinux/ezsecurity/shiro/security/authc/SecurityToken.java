package org.rdlinux.ezsecurity.shiro.security.authc;

import org.apache.shiro.authc.AuthenticationToken;
import org.rdlinux.ezsecurity.shiro.security.profile.SubjectProfile;

public class SecurityToken implements AuthenticationToken {
    private static final long serialVersionUID = 216609319386173039L;
    private SubjectProfile profile;


    public SecurityToken(SubjectProfile profile) {
        this.profile = profile;
    }

    @Override
    public Object getPrincipal() {
        return this.profile;
    }

    @Override
    public Object getCredentials() {
        return this.profile.hashCode();
    }
}
