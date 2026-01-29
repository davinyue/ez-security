package org.rdlinux.ezsecurity.spring.boot.autoconfig;

/**
 * 自定义配置
 */
public interface EzSecurityPropertiesCustomizer {
    void customize(EzSecurityProperties properties);
}
