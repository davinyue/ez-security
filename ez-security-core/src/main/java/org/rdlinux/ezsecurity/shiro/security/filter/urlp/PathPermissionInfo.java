package org.rdlinux.ezsecurity.shiro.security.filter.urlp;

import lombok.Getter;
import lombok.Setter;
import lombok.experimental.Accessors;

import java.util.List;

@Getter
@Setter
@Accessors(chain = true)
public class PathPermissionInfo {
    /**
     * 版本号
     */
    private String version;
    /**
     * 路径权限定义列表
     */
    private List<PathPermissionDef> defs;
}
