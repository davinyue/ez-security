package org.rdlinux.ezsecurity.shiro.security.client.impl.eaoauth2;


import lombok.Getter;
import lombok.Setter;
import org.apache.shiro.SecurityUtils;
import org.apache.shiro.subject.Subject;
import org.apache.shiro.util.Assert;
import org.rdlinux.ezsecurity.oauth2.accesstoken.OAuth2AccessToken;
import org.rdlinux.ezsecurity.oauth2.service.Oauth2Service;
import org.rdlinux.ezsecurity.shiro.security.credentials.Credentials;
import org.rdlinux.ezsecurity.shiro.security.profile.ProfileCreator;
import org.rdlinux.ezsecurity.shiro.security.profile.SubjectProfile;
import org.rdlinux.ezsecurity.shiro.utils.SubjectUtils;

@Getter
@Setter
public class EzOauth2ProfileCreator implements ProfileCreator {
    private Oauth2Service oauth2Service;

    public EzOauth2ProfileCreator(Oauth2Service oauth2Service) {
        this.oauth2Service = oauth2Service;
    }


    @Override
    public SubjectProfile create(Credentials credentials) {
        Assert.notNull(this.oauth2Service, "oauth2Service can not be null");
        SubjectProfile subjectProfile = null;
        Subject subject = SecurityUtils.getSubject();
        // 会话对象未认证
        if (!subject.isAuthenticated()) {
            // 如果有回调凭证码
            if (credentials != null && credentials.getCredentialsValue() != null) {
                OAuth2AccessToken accessToken;
                try {
                    accessToken = this.oauth2Service.getAccessToken(credentials.get());
                } catch (Exception e) {
                    throw new RuntimeException(e);
                }
                subjectProfile = new SubjectProfile();
                EzOauth2Resource oauthResource = (EzOauth2Resource) this.oauth2Service.getOauthResource(accessToken);
                subjectProfile.getAttributes().putAll(oauthResource.getAttributes());
                subjectProfile.setId(oauthResource.getUserId());
            }
        } else {
            subjectProfile = SubjectUtils.getSessionProfile();
        }
        return subjectProfile;
    }
}
