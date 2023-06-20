package org.rdlinux.ezsecurity.constant;

import java.util.HashMap;
import java.util.Map;

/**
 * 错误码常量
 */
public class ErrorConstant {
    /**
     * 未认证
     */
    public static final int UN_AUTHENTICATED = 1203;
    /**
     * 未授权
     */
    public static final int UN_AUTHORIZED = 1403;
    /**
     * 错误信息
     */
    private static final Map<Integer, String> MSG = new HashMap<>();

    static {
        MSG.put(UN_AUTHENTICATED, "未认证");
        MSG.put(UN_AUTHORIZED, "未授权");
    }

    public static String getMsg(int code) {
        return MSG.get(code);
    }
}
