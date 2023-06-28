package org.rdlinux.ezsecurity.shiro.holder;

/**
 * 错误常量持有类
 */
public interface ErrorConstantHolder {
    /**
     * 获取未认证错误码
     */
    default int getUnAuthenticated() {
        return 1203;
    }

    /**
     * 获取未授权错误码
     */
    default int getUnAuthorized() {
        return 1403;
    }

    /**
     * 获取错误信息
     */
    default String getErrorMsg(int code) {
        if (code == this.getUnAuthenticated()) {
            return "未认证";
        } else if (code == this.getUnAuthorized()) {
            return "未授权";
        } else {
            throw new IllegalArgumentException("There is currently no relevant error code information available");
        }
    }
}
