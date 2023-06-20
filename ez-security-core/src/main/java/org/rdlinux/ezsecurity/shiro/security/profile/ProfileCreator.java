package org.rdlinux.ezsecurity.shiro.security.profile;

import org.rdlinux.ezsecurity.shiro.security.credentials.Credentials;

public interface ProfileCreator {
    SubjectProfile create(Credentials credentials);
}
