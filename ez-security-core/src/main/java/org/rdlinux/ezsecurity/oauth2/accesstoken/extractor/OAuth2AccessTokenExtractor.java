package org.rdlinux.ezsecurity.oauth2.accesstoken.extractor;

import org.rdlinux.ezsecurity.oauth2.accesstoken.OAuth2AccessToken;
import org.apache.http.HttpResponse;

public interface OAuth2AccessTokenExtractor {
    OAuth2AccessToken extract(HttpResponse response);
}
