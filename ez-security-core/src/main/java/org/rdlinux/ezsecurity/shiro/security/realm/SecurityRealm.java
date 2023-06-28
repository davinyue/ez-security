package org.rdlinux.ezsecurity.shiro.security.realm;

import org.apache.shiro.authc.AuthenticationException;
import org.apache.shiro.authc.AuthenticationInfo;
import org.apache.shiro.authc.AuthenticationToken;
import org.apache.shiro.authc.SimpleAuthenticationInfo;
import org.apache.shiro.authz.AuthorizationInfo;
import org.apache.shiro.authz.SimpleAuthorizationInfo;
import org.apache.shiro.realm.AuthorizingRealm;
import org.apache.shiro.subject.PrincipalCollection;
import org.apache.shiro.subject.SimplePrincipalCollection;
import org.rdlinux.ezsecurity.shiro.content.EzSecurityContent;
import org.rdlinux.ezsecurity.shiro.security.authc.SecurityToken;
import org.rdlinux.ezsecurity.shiro.security.client.AuthClient;
import org.rdlinux.ezsecurity.shiro.security.profile.SubjectProfile;
import org.rdlinux.ezsecurity.shiro.utils.SubjectUtils;

public class SecurityRealm extends AuthorizingRealm {
    /**
     * 自定义缓存前缀
     */
    private String cachePrefix;

    public SecurityRealm(String cachePrefix) {
        if (cachePrefix != null) {
            cachePrefix = cachePrefix.trim();
            if (!cachePrefix.isEmpty()) {
                this.cachePrefix = cachePrefix;
            }
        }
    }


    @Override
    protected AuthorizationInfo doGetAuthorizationInfo(PrincipalCollection principals) {
        AuthClient currentClient = EzSecurityContent.getCurrentClient();
        SubjectProfile profile = (SubjectProfile) principals.getPrimaryPrincipal();
        SimpleAuthorizationInfo authorizationInfo = new SimpleAuthorizationInfo();
        authorizationInfo.setRoles(currentClient.getRoles(profile));
        authorizationInfo.setStringPermissions(currentClient.getPermissions(profile));
        return authorizationInfo;
    }

    @Override
    protected AuthenticationInfo doGetAuthenticationInfo(AuthenticationToken token) throws AuthenticationException {
        SecurityToken securityToken = (SecurityToken) token;
        return new SimpleAuthenticationInfo(securityToken.getPrincipal(), securityToken.getCredentials(),
                this.getName());
    }

    @Override
    public boolean supports(AuthenticationToken token) {
        return SecurityToken.class.isAssignableFrom(token.getClass());
    }

    @Override
    public String getAuthorizationCacheName() {
        return "securityRealm";
    }

    /**
     * 获取用户授权信息
     */
    public AuthorizationInfo getAuthorizationInfo() {
        SimplePrincipalCollection simplePrincipalCollection = new SimplePrincipalCollection(
                SubjectUtils.getSessionProfile(), this.getName());
        return this.getAuthorizationInfo(simplePrincipalCollection);
    }

    /**
     * 获取授权缓存信息的key
     */
    @Override
    protected Object getAuthorizationCacheKey(PrincipalCollection principals) {
        SubjectProfile subjectProfile = (SubjectProfile) principals.getPrimaryPrincipal();
        if (this.cachePrefix != null) {
            return this.cachePrefix + ":" + subjectProfile.getAuthType() + ":" + subjectProfile.getId();
        } else {
            return subjectProfile.getAuthType() + ":" + subjectProfile.getId();
        }
    }
}
