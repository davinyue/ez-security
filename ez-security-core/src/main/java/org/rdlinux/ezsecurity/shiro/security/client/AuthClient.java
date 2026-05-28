package org.rdlinux.ezsecurity.shiro.security.client;

import org.apache.shiro.subject.Subject;
import org.rdlinux.ezsecurity.shiro.security.profile.SubjectProfile;

import javax.servlet.ServletRequest;
import java.util.HashSet;
import java.util.Set;

/**
 * 认证终端
 * <p>
 * 认证流程说明<br/>
 * 1. client初始化<br/>
 * 2. 通过isSupport来判断当前请求是否被支持<br/>
 * 3. 通过isAccessAllowed来判断是否允许当前请求访问, 如果不允许, 需要执行登录逻辑
 * 4. 通过getSubjectProfile来解析用户的认证信息<br/>
 * 5. 如果4解析失败, 则获取登录地址返回给用户去登录, 登录成功后再执行1到4<br/>
 * eg. oauth2登录时, 用户第一次请求时是获取不到用户信息的, 这个时候应该是返回登录地址给用户进行oauth2认证
 */
public interface AuthClient extends SignInAdvice, SignOutAdvice, AuthorizedAdvice {
    /**
     * 初始化
     */
    void init();

    /**
     * 认证类型, 通过url获取authType参数, 来确定是否支持请求的认证
     */
    String getAuthType();

    /**
     * 根据认证类型名称判断当前请求是否支持该client
     */
    boolean isSupportByName(ServletRequest request);

    /**
     * 根据token判断当前请求是否支持该client
     */
    boolean isSupportByToken(ServletRequest request);

    /**
     * 根据request解析请求方属性
     */
    SubjectProfile getSubjectProfile(ServletRequest request);

    /**
     * 根据请求对象获取登录地址
     */
    String getAuthUrl(ServletRequest request);

    /**
     * 获取sessionId映射key
     *
     * @return null或者key
     */
    String getSessionIdKey(ServletRequest request);

    /**
     * 惰性认证, 例如jwt作为首次认证, 后续用session认证, 这个时候jwt只需要认证一次, 而后续的请求则使用session认证
     */
    boolean lazyAuth();

    /**
     * 获取会话对象角色
     */
    default Set<String> getRoles(SubjectProfile profile) {
        return new HashSet<>();
    }

    /**
     * 获取会话对象权限
     */
    default Set<String> getPermissions(SubjectProfile profile) {
        return new HashSet<>();
    }

    /**
     * 获取匹配顺序, 越小优先级越高
     */
    default int getOrder() {
        return 0;
    }

    /**
     * 判断当前subject是否允许访问
     */
    boolean isAccessAllowed(Subject subject);

    /**
     * 当找不到sessionId的时候, 是否启用从cookie中获取sessionId
     */
    boolean enableCookieSessionId();
}
