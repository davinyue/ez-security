package org.rdlinux.ezsecurity.oauth2.profile.extractor;

import org.apache.http.HttpResponse;
import org.rdlinux.ezsecurity.oauth2.profile.OauthResource;

public interface OAuth2ProfileExtractor<P extends OauthResource> {
    P extract(HttpResponse response);
}
