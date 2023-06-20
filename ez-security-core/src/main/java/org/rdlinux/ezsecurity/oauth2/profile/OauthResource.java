package org.rdlinux.ezsecurity.oauth2.profile;

import java.io.Serializable;
import java.util.Map;

public interface OauthResource extends Serializable {
    Map<String, Object> getAttributes();
}
