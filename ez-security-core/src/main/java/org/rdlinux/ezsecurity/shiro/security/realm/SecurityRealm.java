package org.rdlinux.ezsecurity.shiro.security.realm;

import org.apache.shiro.authc.AuthenticationException;
import org.apache.shiro.authc.AuthenticationInfo;
import org.apache.shiro.authc.AuthenticationToken;
import org.apache.shiro.authc.SimpleAuthenticationInfo;
import org.apache.shiro.authz.AuthorizationException;
import org.apache.shiro.authz.AuthorizationInfo;
import org.apache.shiro.authz.SimpleAuthorizationInfo;
import org.apache.shiro.realm.AuthorizingRealm;
import org.apache.shiro.subject.PrincipalCollection;
import org.apache.shiro.subject.SimplePrincipalCollection;
import org.rdlinux.ezsecurity.shiro.security.authc.SecurityToken;
import org.rdlinux.ezsecurity.shiro.security.client.AuthClient;
import org.rdlinux.ezsecurity.shiro.security.profile.SubjectProfile;
import org.rdlinux.ezsecurity.shiro.utils.SubjectUtils;
import org.rdlinux.ezsecurity.utils.Assert;

import java.util.Collection;
import java.util.Collections;
import java.util.stream.Collectors;

public class SecurityRealm extends AuthorizingRealm {
    /**
     * 自定义缓存前缀
     */
    private String cachePrefix;
    /**
     * 已注册认证客户端
     */
    private Collection<AuthClient> authClients = Collections.emptyList();

    public SecurityRealm(String cachePrefix) {
        if (cachePrefix != null) {
            cachePrefix = cachePrefix.trim();
            if (!cachePrefix.isEmpty()) {
                this.cachePrefix = cachePrefix;
            }
        }
    }

    /**
     * 设置已注册认证客户端
     *
     * @param authClients 认证客户端集合
     */
    public void setAuthClients(Collection<AuthClient> authClients) {
        if (authClients == null) {
            this.authClients = Collections.emptyList();
        } else {
            this.authClients = authClients;
        }
    }


    @Override
    protected AuthorizationInfo doGetAuthorizationInfo(PrincipalCollection principals) {
        SubjectProfile profile = (SubjectProfile) principals.getPrimaryPrincipal();
        AuthClient authClient = this.getAuthClient(profile.getAuthType());
        SimpleAuthorizationInfo authorizationInfo = new SimpleAuthorizationInfo();
        authorizationInfo.setRoles(authClient.getRoles(profile));
        authorizationInfo.setStringPermissions(authClient.getPermissions(profile));
        return authorizationInfo;
    }

    /**
     * 根据认证类型获取认证客户端
     *
     * @param authType 认证类型
     * @return 认证客户端
     */
    private AuthClient getAuthClient(String authType) {
        if (authType == null || authType.trim().isEmpty()) {
            throw new AuthorizationException("authType can not be empty");
        }
        for (AuthClient authClient : this.authClients) {
            if (authType.equals(authClient.getAuthType())) {
                return authClient;
            }
        }
        throw new AuthorizationException("AuthClient not found for authType: " + authType);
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
     * 清理指定主体在所有已注册认证类型下的授权缓存
     *
     * @param subjectId 主体ID
     */
    public void clearAuthorizationCache(String subjectId) {
        Assert.notEmpty(subjectId, "subjectId can not be null");
        for (String authType : this.authClients.stream()
                .map(AuthClient::getAuthType)
                .filter(authType -> authType != null && !authType.trim().isEmpty())
                .distinct()
                .collect(Collectors.toList())) {
            this.clearAuthorizationCache(authType, subjectId);
        }
    }

    /**
     * 清理指定主体在指定认证类型下的授权缓存
     *
     * @param authType  认证类型
     * @param subjectId 主体ID
     */
    public void clearAuthorizationCache(String authType, String subjectId) {
        Assert.notEmpty(authType, "authType can not be null");
        Assert.notEmpty(subjectId, "subjectId can not be null");
        SubjectProfile profile = new SubjectProfile(subjectId, authType);
        SimplePrincipalCollection simplePrincipalCollection = new SimplePrincipalCollection(profile, this.getName());
        this.clearCachedAuthorizationInfo(simplePrincipalCollection);
    }

    /**
     * 清空当前Realm的全部授权缓存
     */
    public void clearAuthorizationCache() {
        if (this.getAuthorizationCache() != null) {
            this.getAuthorizationCache().clear();
        }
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
