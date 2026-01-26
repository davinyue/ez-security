package org.rdlinux.ezsecurity.shiro.security.filter.urlp;

import lombok.Getter;
import lombok.Setter;
import lombok.experimental.Accessors;

import java.util.Set;

/**
 * 路径认证定义
 */
@Getter
@Setter
@Accessors(chain = true)
public class PathPermissionDef {
    /**
     * 路径规则, 需要完全兼容nginx的配置规则
     */
    private String path;
    /**
     * 需要登录时才校验权限
     */
    private boolean needLogin;
    /**
     * 满足一个权限即可访问
     */
    private Set<String> permissions;
}
