package org.rdlinux.ezsecurity.shiro.auth;

import org.rdlinux.ezsecurity.shiro.security.profile.SubjectProfile;

import java.util.Set;

public interface ClientAuthorizationInfo {
    Set<String> getRoles(SubjectProfile profile);

    Set<String> getPermissions(SubjectProfile profile);
}
