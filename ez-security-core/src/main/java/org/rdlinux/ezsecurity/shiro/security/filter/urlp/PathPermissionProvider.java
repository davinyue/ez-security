package org.rdlinux.ezsecurity.shiro.security.filter.urlp;

/**
 * 路径权限提供者接口
 * 用于提供URL路径的权限配置信息，支持类似nginx的路径匹配规则
 */
public interface PathPermissionProvider {
    /**
     * 获取路径权限信息
     *
     * @return 路径权限信息对象，包含版本号和路径权限定义列表
     */
    PathPermissionInfo getPathInfo();
}
