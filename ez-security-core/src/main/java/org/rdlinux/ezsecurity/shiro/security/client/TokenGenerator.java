package org.rdlinux.ezsecurity.shiro.security.client;

import org.rdlinux.ezsecurity.shiro.security.profile.SubjectProfile;

/**
 * 生成token
 */
public interface TokenGenerator {
    /**
     * 生成token
     *
     * @param expiresIn 有效期, 单位秒
     * @param profile   配置
     */
    String generate(long expiresIn, SubjectProfile profile);
}
